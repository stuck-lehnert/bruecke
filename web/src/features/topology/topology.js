export const nodeKey = (kind, id) => `${kind}:${id}`

const width = { group: 220, domain: 344, peer: 320, remote: 260, egress: 260 }
const height = { group: 68, domain: 94, peer: 64, remote: 68, egress: 68 }
const bridgeLaneCount = 5
const bridgeLaneY = (index) => 4 - (index % bridgeLaneCount) * 9
const crossesDomainColumn = (from, to) =>
  from?.kind === 'group' && to?.kind === 'remote' && to.x > 0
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
    for (const id of client.remote_subnet_ids || []) {
      const target = nodes.get(nodeKey('remote', id))
      if (target)
        connect(
          nodeKey('peer', client.id),
          target.key,
          'grant',
          !target.entry.enabled || peerDisabled(client),
        )
    }
  }

  const memberships = new Map()
  for (const group of groups) {
    if (group.built_in || group.type === 'domain') continue

    const members = new Set([
      ...(group.client_ids || []).map((id) => nodeKey('peer', id)),
      ...(group.group_ids || []).map((id) => groupSources.get(id)),
    ])
    memberships.set(
      nodeKey('group', group.id),
      [...members].filter((key) => nodes.has(key)),
    )
  }

  const linked = new Set(edges.flatMap(({ from, to }) => [from, to]))
  const byKind = (kind) => sorted([...nodes.values()].filter((node) => node.kind === kind))
  const visible = new Map()
  const place = (node, x, y) => visible.set(node.key, { ...node, x, y })
  const columns = []
  const clusters = []

  const groupNodes = byKind('group').filter(({ entry, key }) => !entry.built_in || linked.has(key))
  const groupX = -336
  if (groupNodes.length) columns.push({ kind: 'group', x: groupX })
  groupNodes.forEach((node, i) => place(node, groupX, 64 + i * (node.height + 20)))

  const domainX = 0
  const domainNodes = byKind('domain')
  const peersByDomain = new Map()
  for (const peer of byKind('peer')) {
    const id = nodes.has(nodeKey('domain', peer.entry.domain_id)) ? peer.entry.domain_id : ''
    if (!peersByDomain.has(id)) peersByDomain.set(id, [])
    peersByDomain.get(id).push(peer)
  }

  if (domainNodes.length || peersByDomain.has('')) columns.push({ kind: 'domain', x: domainX })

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
  if (targets.length) columns.push({ kind: 'remote', x: targetX })
  y = 64
  for (const { node, anchor } of targets.sort((a, b) => a.anchor - b.anchor)) {
    y = Math.max(y, anchor)
    place(node, targetX, y)
    y += node.height + 20
  }

  const top = edges.reduce(
    (top, { from, to }, index) =>
      crossesDomainColumn(visible.get(from), visible.get(to))
        ? Math.min(top, bridgeLaneY(index) - 24)
        : top,
    0,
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

  return { nodes, visible, columns, clusters, bounds, edges, memberships }
}

export function connectionPath(from, to, index) {
  // Keep group-to-network grants in sight by going around the domain cards.
  if (crossesDomainColumn(from, to)) {
    const sx = from.x + from.width
    const sy = from.y + from.height / 2
    const tx = to.x - 6
    const ty = to.y + to.height / 2
    const left = sx + 32 + (index % bridgeLaneCount) * 9
    const right = tx - 32 - (index % bridgeLaneCount) * 9
    const top = bridgeLaneY(index)
    const corner = 12

    return [
      `M ${sx} ${sy} H ${left - corner} Q ${left} ${sy} ${left} ${sy - corner}`,
      `V ${top + corner} Q ${left} ${top} ${left + corner} ${top}`,
      `H ${right - corner} Q ${right} ${top} ${right} ${top + corner}`,
      `V ${ty - corner} Q ${right} ${ty} ${right + corner} ${ty} H ${tx}`,
    ].join(' ')
  }

  const sameColumn = ['domain', 'peer'].includes(from.kind) && ['domain', 'peer'].includes(to.kind)
  const startRight = !sameColumn && from.x < to.x
  const endRight = sameColumn ? false : !startRight
  const sx = from.x + (startRight ? from.width : 0)
  const sy = from.y + from.height / 2
  const tx = to.x + (endRight ? to.width : 0)
  const ty = to.y + to.height / 2
  const rail = sameColumn
    ? Math.min(sx, tx) - 26 - (index % 5) * 9
    : (sx + tx) / 2 + ((index % 5) - 2) * 9
  const tail = tx + (endRight ? 6 : -6)

  return `M ${sx} ${sy} C ${rail} ${sy}, ${rail} ${sy}, ${rail} ${(sy + ty) / 2} S ${rail} ${ty}, ${tail} ${ty}`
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
