export const nodeKey = (kind, id) => `${kind}:${id}`

export const connectionArrow = { size: 11, shaftOverlap: 2 }

const width = { group: 220, domain: 344, peer: 320, remote: 260, egress: 260 }
const height = { group: 68, domain: 94, peer: 64, remote: 68, egress: 68 }
const bridgeLaneCount = 5
const bridgeLaneY = (index) => 4 - (index % bridgeLaneCount) * 9
const crossesDomainColumn = (from, to) =>
  from?.kind === 'group' && to?.kind === 'remote' && to.x > 0
const inDomains = (node) => node.kind === 'domain' || node.kind === 'peer'
const sharesColumn = (from, to) =>
  (inDomains(from) && inDomains(to)) || (from.kind === 'group' && to.kind === 'group')
const sorted = (items) =>
  [...items].sort((a, b) => a.label.localeCompare(b.label) || a.key.localeCompare(b.key))

export function buildTopology(
  { domains, clients, groups, remoteSubnets, outboundVPNs = [] },
  expandedDomains = new Set(),
) {
  const nodes = new Map()
  const edges = []
  const edgeKeys = new Set()

  const add = (kind, entry, label) => {
    const key = nodeKey(kind, entry.id)
    const node = { key, kind, entry, label, width: width[kind], height: height[kind] }
    nodes.set(key, node)
    return node
  }

  domains.forEach((domain) => add('domain', domain, domain.name))
  clients.forEach((client) => add('peer', client, client.hostname || client.id))
  groups
    .filter((group) => group.type !== 'domain')
    .forEach((group) => add('group', group, group.name))
  remoteSubnets.forEach((subnet) => add('remote', subnet, subnet.name))
  outboundVPNs.forEach((vpn) => add('egress', vpn, vpn.name))

  const connect = (from, to, kind, inactive = false) => {
    if (from === to || !nodes.has(from) || !nodes.has(to)) return
    const key = JSON.stringify([from, to, kind])
    if (edgeKeys.has(key)) return
    edgeKeys.add(key)
    edges.push({ key, from, to, kind, inactive })
  }

  const groupSources = new Map(groups.map((group) => [group.id, nodeKey('group', group.id)]))
  // Remote-subnet ACLs represent a whole domain by its built-in group ID.
  domains.forEach((domain) => groupSources.set(`domain:${domain.id}`, nodeKey('domain', domain.id)))

  for (const domain of domains) {
    const target = nodeKey('domain', domain.id)
    const access = domain.access || {}
    for (const id of access.domain_ids || []) connect(nodeKey('domain', id), target, 'grant')
    for (const id of access.group_ids || []) connect(groupSources.get(id), target, 'grant')
    for (const id of access.client_ids || []) {
      const source = nodeKey('peer', id)
      connect(source, target, 'grant', peerDisabled(nodes.get(source)?.entry))
    }

    if (domain.outbound_vpn_id) connect(target, nodeKey('egress', domain.outbound_vpn_id), 'egress')
  }

  for (const subnet of remoteSubnets) {
    const target = nodeKey('remote', subnet.id)
    for (const id of subnet.group_ids || [])
      connect(groupSources.get(id), target, 'grant', !subnet.enabled)
    for (const id of subnet.client_ids || []) {
      const source = nodeKey('peer', id)
      connect(source, target, 'grant', !subnet.enabled || peerDisabled(nodes.get(source)?.entry))
    }
  }

  for (const client of clients) {
    const source = nodeKey('peer', client.id)
    if (client.outbound_vpn_id) {
      connect(source, nodeKey('egress', client.outbound_vpn_id), 'egress', peerDisabled(client))
    }

    for (const id of client.remote_subnet_ids || []) {
      const target = nodes.get(nodeKey('remote', id))
      if (target)
        connect(source, target.key, 'grant', !target.entry.enabled || peerDisabled(client))
    }
  }

  for (const group of groups) {
    if (group.built_in || group.type === 'domain') continue

    const members = new Set([
      ...(group.client_ids || []).map((id) => nodeKey('peer', id)),
      ...(group.group_ids || []).map((id) => groupSources.get(id)),
    ])
    for (const member of members) connect(member, nodeKey('group', group.id), 'membership')
  }

  const linked = new Set(edges.flatMap(({ from, to }) => [from, to]))
  const byKind = (kind) => sorted([...nodes.values()].filter((node) => node.kind === kind))
  const visible = new Map()
  const place = (node, x, y) => visible.set(node.key, { ...node, x, y })
  const clusters = []

  const groupNodes = byKind('group').filter(
    ({ entry, key }) =>
      !entry.built_in || linked.has(key) || (entry.id === 'all' && remoteSubnets.length > 0),
  )
  const groupX = -336
  groupNodes.forEach((node, i) => place(node, groupX, 64 + i * (node.height + 20)))

  const domainX = 0
  const domainNodes = byKind('domain')
  const peersByDomain = new Map()
  for (const peer of byKind('peer')) {
    const id = nodes.has(nodeKey('domain', peer.entry.domain_id)) ? peer.entry.domain_id : ''
    if (!peersByDomain.has(id)) peersByDomain.set(id, [])
    peersByDomain.get(id).push(peer)
  }

  let y = 64
  for (const node of domainNodes) {
    const members = peersByDomain.get(node.entry.id) || []
    const linkedMembers = members.filter((peer) => linked.has(peer.key))
    const expanded = expandedDomains.has(node.entry.id)
    const shown = expanded
      ? [...linkedMembers, ...members.filter((peer) => !linked.has(peer.key))]
      : linkedMembers
    place(
      { ...node, members, expanded, extraCount: members.length - linkedMembers.length },
      domainX,
      y,
    )

    for (const [i, peer] of shown.entries()) {
      place(peer, domainX + 12, y + node.height + 12 + i * (peer.height + 8))
    }

    const clusterHeight = node.height + (shown.length ? 16 + shown.length * (height.peer + 8) : 0)
    clusters.push({ key: node.key, x: domainX, y, width: node.width, height: clusterHeight })
    y += clusterHeight + 24
  }

  for (const peer of peersByDomain.get('') || []) {
    place(peer, domainX + 12, y)
    y += peer.height + 8
  }

  // Align destinations to their sources. An exit follows its domain; a shared network
  // sits near the middle of its granting sources rather than at the top of the canvas.
  const targetAnchors = new Map()
  for (const { from, to } of edges) {
    const target = nodes.get(to)
    const source = visible.get(from)
    if (!source || (target.kind !== 'remote' && target.kind !== 'egress')) continue
    if (!targetAnchors.has(to)) targetAnchors.set(to, [])
    targetAnchors.get(to).push(source.y + source.height / 2 - target.height / 2)
  }

  const targets = sorted([...byKind('remote'), ...byKind('egress')]).map((node) => {
    const anchors = targetAnchors.get(node.key)?.sort((a, b) => a - b)
    const middle = Math.floor((anchors?.length || 0) / 2)
    const anchor = anchors
      ? (anchors[middle] + anchors[Math.floor((anchors.length - 1) / 2)]) / 2
      : 64
    return { node, anchor }
  })
  const targetX = domainNodes.length || peersByDomain.has('') ? 460 : 0
  y = 64
  for (const { node, anchor } of targets.sort((a, b) => a.anchor - b.anchor)) {
    y = Math.max(y, anchor)
    place(node, targetX, y)
    y += node.height + 20
  }

  const columns = categoryFrames(visible, clusters)
  const inputs = new Map()
  for (const edge of edges) {
    const side = connectionInputSide(visible.get(edge.from), visible.get(edge.to))
    const key = `${edge.to}:${side}`
    if (!inputs.has(key)) inputs.set(key, [])
    inputs.get(key).push(edge)
  }

  // Keep the tips of several arrows into the same card distinguishable.
  for (const incoming of inputs.values()) {
    incoming.sort((a, b) => visible.get(a.from).y - visible.get(b.from).y)
    const step = Math.min(12, 24 / Math.max(1, incoming.length - 1))
    incoming.forEach((edge, index) => {
      edge.inputOffset = (index - (incoming.length - 1) / 2) * step
    })
  }

  const top = edges.reduce(
    (top, { from, to }, index) =>
      crossesDomainColumn(visible.get(from), visible.get(to))
        ? Math.min(top, bridgeLaneY(index) - 24)
        : top,
    Math.min(0, ...columns.map(({ y }) => y - 16)),
  )
  let bounds = null
  for (const node of visible.values()) {
    bounds = {
      left: Math.min(bounds?.left ?? Infinity, node.x - 80),
      right: Math.max(bounds?.right ?? -Infinity, node.x + node.width + 80),
      top,
      bottom: Math.max(bounds?.bottom || 0, node.y + node.height + 64),
    }
  }

  return { nodes, visible, columns, clusters, bounds, edges }
}

function categoryFrames(visible, clusters) {
  const clusterByKey = new Map(clusters.map((cluster) => [cluster.key, cluster]))
  const category = {
    group: 'group',
    domain: 'domain',
    peer: 'domain',
    remote: 'remote',
    egress: 'remote',
  }
  const extents = new Map()

  for (const node of visible.values()) {
    const kind = category[node.kind]
    const { x, y, width, height } = clusterByKey.get(node.key) || node
    const frame = extents.get(kind)
    extents.set(kind, {
      left: Math.min(frame?.left ?? Infinity, x),
      top: Math.min(frame?.top ?? Infinity, y),
      right: Math.max(frame?.right ?? -Infinity, x + width),
      bottom: Math.max(frame?.bottom ?? -Infinity, y + height),
    })
  }

  return [...extents].map(([kind, { left, top, right, bottom }]) => ({
    kind,
    x: left - 18,
    y: top - 40,
    width: right - left + 36,
    height: bottom - top + 58,
  }))
}

export function connectionInputSide(from, to) {
  return !sharesColumn(from, to) && from.x > to.x ? 'right' : 'left'
}

function connectionInputY(node, side, offset) {
  // On the right, land below the output socket, not on it.
  return node.y + node.height / 2 + (side === 'right' ? 18 + offset / 2 : offset)
}

export function connectionPath(from, to, index, { inputOffset = 0, withArrow = false } = {}) {
  const inputSide = connectionInputSide(from, to)
  const endRight = inputSide === 'right'
  const direction = endRight ? -1 : 1
  const tx = to.x + (endRight ? to.width : 0)
  const ty = connectionInputY(to, inputSide, inputOffset)
  const tip = tx - direction * 6
  // Retract the line against travel, leaving only a small overlap with the arrow base.
  const inset = withArrow ? connectionArrow.size - connectionArrow.shaftOverlap : 0
  const tail = tip - direction * inset

  // Keep group-to-network grants in sight by going around the domain cards.
  if (crossesDomainColumn(from, to)) {
    const sx = from.x + from.width
    const sy = from.y + from.height / 2
    const left = sx + 32 + (index % bridgeLaneCount) * 9
    const right = tip - 32 - (index % bridgeLaneCount) * 9
    const top = bridgeLaneY(index)
    const corner = 12

    return [
      `M ${sx} ${sy} H ${left - corner} Q ${left} ${sy} ${left} ${sy - corner}`,
      `V ${top + corner} Q ${left} ${top} ${left + corner} ${top}`,
      `H ${right - corner} Q ${right} ${top} ${right} ${top + corner}`,
      `V ${ty - corner} Q ${right} ${ty} ${right + corner} ${ty} H ${tail}`,
    ].join(' ')
  }

  const sameColumn = sharesColumn(from, to)
  const startRight = !sameColumn && from.x < to.x
  const sx = from.x + (startRight ? from.width : 0)
  const sy = from.y + from.height / 2
  const rail = sameColumn
    ? (inDomains(from) ? 0 : from.x) - 30 - (index % 5) * 9
    : (sx + tx) / 2 + ((index % 5) - 2) * 9
  const approach = tip - direction * 12
  const turn = Math.min(12, Math.abs(ty - sy) / 2)
  const toward = Math.sign(ty - sy)

  return `M ${sx} ${sy} C ${rail} ${sy}, ${rail} ${sy}, ${rail} ${sy + toward * turn} V ${ty - toward * turn} C ${rail} ${ty}, ${rail} ${ty}, ${approach} ${ty} H ${tail}`
}

export function searchTopology(nodes, query) {
  const term = query.trim().toLocaleLowerCase()
  if (!term) return []

  return [...nodes.values()]
    .filter(({ kind, label, entry }) => {
      if (kind === 'group' && entry.id === 'all') return false
      return [
        label,
        entry.domain_name,
        entry.search_domain,
        entry.wg_cidr,
        entry.wg_ipv6_cidr,
        entry.ip,
        entry.ipv6,
        ...(entry.subnets || []),
        ...(entry.local_search_domains || []),
      ].some((value) => typeof value === 'string' && value.toLocaleLowerCase().includes(term))
    })
    .sort(
      (a, b) =>
        Number(!a.label.toLocaleLowerCase().startsWith(term)) -
          Number(!b.label.toLocaleLowerCase().startsWith(term)) || a.label.localeCompare(b.label),
    )
}

export const peerDisabled = (peer) => peer?.enabled === false || peer?.disabled === true

const clampZoom = (value) => Math.min(1.6, Math.max(0.14, value))

export function zoomAt(view, factor, x, y) {
  const scale = clampZoom(view.scale * factor)
  const ratio = scale / view.scale
  return { x: x - (x - view.x) * ratio, y: y - (y - view.y) * ratio, scale }
}

export function focusView(view, node, width, height, revealOnly) {
  if (width <= 0 || height <= 0) return view

  const margin = 12
  const scale = Math.min(
    revealOnly ? view.scale : Math.max(view.scale, 0.9),
    Math.max(1, width - 2 * margin) / node.width,
    Math.max(1, height - 2 * margin) / node.height,
  )

  if (!revealOnly || scale !== view.scale) {
    return {
      x: width / 2 - (node.x + node.width / 2) * scale,
      y: height / 2 - (node.y + node.height / 2) * scale,
      scale,
    }
  }

  const left = view.x + node.x * scale
  const top = view.y + node.y * scale
  const dx = Math.min(0, width - margin - left - node.width * scale) + Math.max(0, margin - left)
  const dy = Math.min(0, height - margin - top - node.height * scale) + Math.max(0, margin - top)
  return dx || dy ? { x: view.x + dx, y: view.y + dy, scale } : view
}

export function fitView(bounds, width, height) {
  const scale = clampZoom(
    Math.min(1, width / (bounds.right - bounds.left), height / (bounds.bottom - bounds.top)),
  )
  return {
    x: width / 2 - ((bounds.left + bounds.right) * scale) / 2,
    y: height / 2 - ((bounds.top + bounds.bottom) * scale) / 2,
    scale,
  }
}
