import assert from 'node:assert/strict'
import test from 'node:test'
import { changeConnection } from './features/topology/connections.js'
import {
  buildTopology,
  connectionArrow,
  connectionInputSide,
  connectionPath,
  fitView,
  nodeKey,
  searchTopology,
  zoomAt,
} from './features/topology/topology.js'

const fixture = {
  domains: [
    { id: 'home', name: 'Home', wg_cidr: '10.44.8.0/24', outbound_vpn_id: 'swiss' },
    {
      id: 'office',
      name: 'Office',
      local_search_domains: ['web.internal'],
      access: { domain_ids: ['home', 'missing', 'office'], client_ids: ['workstation'] },
    },
    { id: 'isolated', name: 'Isolated' },
  ],
  clients: [
    { id: 'workstation', hostname: 'Workstation', domain_id: 'home', enabled: false },
    {
      id: 'router',
      domain_id: 'home',
      remote_subnet_ids: ['lan'],
      ip: '10.44.8.2',
      ipv6: 'fd00::2',
    },
    { id: 'laptop', hostname: 'Laptop', domain_id: 'home' },
    { id: 'tablet', hostname: 'Tablet', domain_id: 'office' },
  ],
  groups: [
    { id: 'all', name: 'All', built_in: true },
    { id: 'domain:home', name: 'Home', type: 'domain', built_in: true },
    { id: 'ops', name: 'Ops', client_ids: ['router'], group_ids: ['domain:home'] },
  ],
  remoteSubnets: [
    {
      id: 'lan',
      name: 'Office LAN',
      subnets: ['192.168.10.0/24'],
      enabled: false,
      client_ids: ['router'],
      group_ids: ['domain:home', 'ops'],
    },
  ],
  outboundVPNs: [
    { id: 'swiss', name: 'Swiss exit', ipv4: true },
    { id: 'unused', name: 'Spare exit', ipv4: true, ipv6: true },
  ],
}

test('models directional grants and VPN exits, not implicit cross-domain routes', () => {
  const { edges, visible } = buildTopology(fixture)
  assert.ok(visible.has('egress:unused'))

  assert.deepEqual(
    edges.map(({ from, to, kind, inactive }) => [from, to, kind, inactive]),
    [
      ['domain:home', 'egress:swiss', 'egress', false],
      ['domain:home', 'domain:office', 'grant', false],
      ['peer:workstation', 'domain:office', 'grant', true],
      ['domain:home', 'remote:lan', 'grant', true],
      ['group:ops', 'remote:lan', 'grant', true],
      ['peer:router', 'remote:lan', 'grant', true],
      ['peer:router', 'group:ops', 'membership', false],
      ['domain:home', 'group:ops', 'membership', false],
    ],
  )
})

test('allows removing a legacy-only direct remote grant through its edge', () => {
  const remoteSubnets = fixture.remoteSubnets.map((subnet) => ({ ...subnet, client_ids: [] }))
  const { nodes, edges } = buildTopology({ ...fixture, remoteSubnets })
  const router = nodes.get('peer:router')
  const lan = nodes.get('remote:lan')

  assert.ok(edges.some(({ from, to }) => from === router.key && to === lan.key))
  assert.equal(changeConnection(router, lan), null)
  assert.deepEqual(changeConnection(router, lan, true), {
    path: '/api/admin/remote-subnets/lan',
    body: { grant: { kind: 'peer', id: 'router', remove: true } },
  })
})

test('allows a new remote grant from the built-in all-devices group', () => {
  const { visible } = buildTopology(fixture)
  const all = visible.get('group:all')
  const lan = visible.get('remote:lan')

  assert.deepEqual(changeConnection(all, lan), {
    path: '/api/admin/remote-subnets/lan',
    body: { grant: { kind: 'group', id: 'all', remove: false } },
  })
})

test('creates and removes directed connections without rewriting unrelated grants', () => {
  const { nodes } = buildTopology(fixture)
  const home = nodes.get('domain:home')
  const office = nodes.get('domain:office')
  const laptop = nodes.get('peer:laptop')
  const lan = nodes.get('remote:lan')
  const exit = nodes.get('egress:swiss')
  const spare = nodes.get('egress:unused')

  assert.equal(changeConnection(home, office), null)
  assert.deepEqual(changeConnection(home, office, true), {
    path: '/api/admin/domains/office',
    body: { grant: { kind: 'domain', id: 'home', remove: true } },
  })
  assert.deepEqual(changeConnection(office, lan), {
    path: '/api/admin/remote-subnets/lan',
    body: { grant: { kind: 'group', id: 'domain:office', remove: false } },
  })
  assert.deepEqual(changeConnection(laptop, office), {
    path: '/api/admin/domains/office',
    body: { grant: { kind: 'peer', id: 'laptop', remove: false } },
  })
  assert.equal(changeConnection(laptop, home), null)
  assert.equal(changeConnection(exit, home), null)

  assert.deepEqual(changeConnection(home, spare), {
    path: '/api/admin/domains/home',
    body: { outbound_vpn_id: 'unused', previous_outbound_vpn_id: 'swiss' },
  })
  assert.deepEqual(changeConnection(home, exit, true), {
    path: '/api/admin/domains/home',
    body: { outbound_vpn_id: '', previous_outbound_vpn_id: 'swiss' },
  })
})

test('allows an explicit device exit independently of the inherited domain exit', () => {
  const { nodes } = buildTopology(fixture)
  const spare = nodes.get('egress:unused')
  const laptop = nodes.get('peer:laptop')

  assert.deepEqual(changeConnection(laptop, spare), {
    path: '/api/admin/clients/laptop',
    body: { outbound_vpn_id: 'unused', previous_outbound_vpn_id: '' },
  })
  assert.equal(
    changeConnection({ ...laptop, entry: { ...laptop.entry, type: 'ssh' } }, spare),
    null,
  )

  const assigned = buildTopology({
    ...fixture,
    clients: fixture.clients.map((client) =>
      client.id === 'laptop' ? { ...client, outbound_vpn_id: 'unused' } : client,
    ),
  })
  assert.ok(assigned.visible.has('peer:laptop'))
  assert.ok(assigned.edges.some(({ from, to }) => from === 'peer:laptop' && to === spare.key))
  assert.deepEqual(changeConnection(assigned.nodes.get(laptop.key), spare, true), {
    path: '/api/admin/clients/laptop',
    body: { outbound_vpn_id: '', previous_outbound_vpn_id: 'unused' },
  })
})

test('edits direct membership while representing a domain by its existing canvas card', () => {
  const { nodes } = buildTopology({
    ...fixture,
    groups: [...fixture.groups, { id: 'maintainers', name: 'Maintainers' }],
  })
  const ops = nodes.get('group:ops')
  const maintainers = nodes.get('group:maintainers')

  assert.deepEqual(changeConnection(nodes.get('domain:home'), ops, true), {
    path: '/api/admin/groups/ops',
    body: { member: { kind: 'group', id: 'domain:home', remove: true } },
  })
  assert.deepEqual(changeConnection(nodes.get('peer:laptop'), ops), {
    path: '/api/admin/groups/ops',
    body: { member: { kind: 'peer', id: 'laptop', remove: false } },
  })
  assert.deepEqual(changeConnection(ops, maintainers), {
    path: '/api/admin/groups/maintainers',
    body: { member: { kind: 'group', id: 'ops', remove: false } },
  })
  assert.equal(changeConnection(ops, nodes.get('group:all')), null)
  assert.equal(changeConnection(ops, ops), null)
})

test('keeps linked devices visible and expands other devices within their domain', () => {
  const home = nodeKey('domain', 'home')
  const laptop = nodeKey('peer', 'laptop')
  const collapsed = buildTopology(fixture)
  const expanded = buildTopology(fixture, new Set(['home', 'office']))
  const officeOnly = buildTopology(fixture, new Set(['office']))

  assert.equal(collapsed.visible.get(home).members.length, 3)
  assert.equal(collapsed.visible.get(home).extraCount, 1)
  assert.ok(collapsed.visible.has('peer:router'))
  assert.ok(!collapsed.visible.has(laptop))
  assert.ok(!collapsed.nodes.has('group:domain:home'))

  const cluster = expanded.clusters.find(({ key }) => key === home)
  assert.ok(expanded.visible.get(laptop).y < cluster.y + cluster.height)
  assert.ok(expanded.visible.get('domain:office').y > cluster.y + cluster.height)
  assert.ok(expanded.visible.has('peer:tablet'))
  assert.ok(officeOnly.visible.has('peer:tablet'))
  assert.ok(!officeOnly.visible.has(laptop))
  assert.equal(expanded.visible.get('peer:router').y, collapsed.visible.get('peer:router').y)
  assert.equal(expanded.visible.get('domain:home').y, collapsed.visible.get('domain:home').y)
})

test('finds hidden devices, network prefixes and DNS suffixes', () => {
  const { nodes } = buildTopology(fixture)

  for (const [query, expected] of [
    [' LAPTOP ', 'peer:laptop'],
    ['FD00::2', 'peer:router'],
    ['192.168.10.0/24', 'remote:lan'],
    ['web.internal', 'domain:office'],
    ['spare exit', 'egress:unused'],
  ]) {
    assert.deepEqual(
      searchTopology(nodes, query).map(({ key }) => key),
      [expected],
    )
  }
  assert.deepEqual(searchTopology(nodes, '  '), [])
})

test('an empty network has no map bounds', () => {
  const { bounds, columns } = buildTopology({
    domains: [],
    clients: [],
    groups: [],
    remoteSubnets: [],
  })

  assert.equal(bounds, null)
  assert.deepEqual(columns, [])
})

test('each category frame hugs its visible cards or domain clusters', () => {
  const { columns, clusters, visible } = buildTopology(fixture, new Set(['home', 'office']))
  const cards = [...visible.values()]
  const categories = {
    group: cards.filter(({ kind }) => kind === 'group'),
    domain: clusters,
    remote: cards.filter(({ kind }) => kind === 'remote' || kind === 'egress'),
  }

  for (const { kind, x, y, width, height } of columns) {
    const items = categories[kind]
    assert.equal(x + 18, Math.min(...items.map((item) => item.x)))
    assert.equal(y + 40, Math.min(...items.map((item) => item.y)))
    assert.equal(x + width - 18, Math.max(...items.map((item) => item.x + item.width)))
    assert.equal(y + height - 18, Math.max(...items.map((item) => item.y + item.height)))
  }
})

test('fans incoming edges instead of stacking arrowheads and uses the facing side', () => {
  const { edges, visible } = buildTopology(fixture)
  const ops = visible.get('group:ops')
  const home = visible.get('domain:home')
  const intoLan = edges.filter(({ to }) => to === 'remote:lan')

  assert.equal(intoLan.length, 3)
  assert.equal(new Set(intoLan.map(({ inputOffset }) => inputOffset)).size, intoLan.length)
  assert.equal(connectionInputSide(home, ops), 'right')
  assert.ok(connectionPath(home, ops, 0).endsWith(`H ${ops.x + ops.width + 6}`))
})

test('routes group-to-network grants around the domain column within the fit bounds', () => {
  const { bounds, edges, visible } = buildTopology(fixture)
  const group = visible.get('group:ops')
  const remote = visible.get('remote:lan')
  const domain = visible.get('domain:home')
  const index = edges.findIndex(({ from, to }) => from === group.key && to === remote.key)

  assert.notEqual(index, -1)
  const path = connectionPath(group, remote, index)
  const [, left, top, right] = /Q (-?\d+) (-?\d+) -?\d+ -?\d+ H (-?\d+) Q/.exec(path)

  assert.ok(Number(left) < domain.x)
  assert.ok(Number(right) > domain.x + domain.width)
  assert.ok(Number(top) < domain.y && Number(top) > bounds.top)
  assert.ok(path.endsWith(`H ${remote.x - 6}`))
})

test('positions directional paths and preserves the zoom anchor', () => {
  const { visible } = buildTopology(fixture)
  const home = visible.get('domain:home')
  const office = visible.get('domain:office')
  const lan = visible.get('remote:lan')

  assert.ok(connectionPath(home, office, 0).endsWith(`H ${office.x - 6}`))
  assert.ok(connectionPath(home, lan, 1).startsWith(`M ${home.x + home.width} `))

  const view = fitView({ left: -100, right: 100, top: 0, bottom: 200 }, 100, 200)
  assert.deepEqual(view, { x: 50, y: 50, scale: 0.5 })
  assert.deepEqual(zoomAt(view, 2, 60, 70), { x: 40, y: 30, scale: 1 })
})

test('ends each arrow shaft near the marker base without moving its tip', () => {
  const { visible } = buildTopology(fixture)
  const home = visible.get('domain:home')
  const ops = visible.get('group:ops')
  const lan = visible.get('remote:lan')
  const inset = connectionArrow.size - connectionArrow.shaftOverlap

  for (const [from, to, tip, direction] of [
    [home, lan, lan.x - 6, 1],
    [home, ops, ops.x + ops.width + 6, -1],
    [ops, lan, lan.x - 6, 1],
  ]) {
    const inputOffset = 12
    const fullPath = connectionPath(from, to, 0, { inputOffset })
    const shaft = connectionPath(from, to, 0, { inputOffset, withArrow: true })

    assert.ok(fullPath.endsWith(`H ${tip}`))
    assert.equal(shaft, fullPath.replace(/H \S+$/, `H ${tip - direction * inset}`))
  }
})
