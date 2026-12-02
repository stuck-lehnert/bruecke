import assert from 'node:assert/strict'
import test from 'node:test'
import {
  buildTopology,
  connectionPath,
  fitView,
  nodeKey,
  searchTopology,
  zoomAt,
} from './features/topology/topology.js'

const fixture = {
  domains: [
    { id: 'home', name: 'Home', wg_cidr: '10.44.8.0/24', outbound_vpn_enabled: true },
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
}

test('models directional grants and VPN exits, not implicit cross-domain routes', () => {
  const { edges } = buildTopology(fixture)

  assert.deepEqual(
    edges.map(({ from, to, kind, inactive }) => [from, to, kind, inactive]),
    [
      ['domain:home', 'egress:home', 'egress', false],
      ['domain:home', 'domain:office', 'grant', false],
      ['peer:workstation', 'domain:office', 'grant', true],
      ['domain:home', 'remote:lan', 'grant', true],
      ['group:ops', 'remote:lan', 'grant', true],
      ['peer:router', 'remote:lan', 'grant', true],
    ],
  )
})

test('keeps linked devices visible and expands other devices within their domain', () => {
  const home = nodeKey('domain', 'home')
  const laptop = nodeKey('peer', 'laptop')
  const collapsed = buildTopology(fixture)
  const expanded = buildTopology(fixture, 'home')

  assert.equal(collapsed.visible.get(home).members.length, 3)
  assert.equal(collapsed.visible.get(home).extraCount, 1)
  assert.ok(collapsed.visible.has('peer:router'))
  assert.ok(!collapsed.visible.has(laptop))
  assert.ok(!collapsed.nodes.has('group:domain:home'))
  assert.deepEqual(collapsed.memberships.get('group:ops'), ['peer:router', home])

  const cluster = expanded.clusters.find(({ key }) => key === home)
  assert.ok(expanded.visible.get(laptop).y < cluster.y + cluster.height)
  assert.ok(expanded.visible.get('domain:office').y > cluster.y + cluster.height)
})

test('finds hidden devices, network prefixes and DNS suffixes', () => {
  const { nodes } = buildTopology(fixture)

  for (const [query, expected] of [
    [' LAPTOP ', 'peer:laptop'],
    ['FD00::2', 'peer:router'],
    ['192.168.10.0/24', 'remote:lan'],
    ['web.internal', 'domain:office'],
  ]) {
    assert.deepEqual(
      searchTopology(nodes, query).map(({ key }) => key),
      [expected],
    )
  }
  assert.deepEqual(searchTopology(nodes, '  '), [])
})

test('an empty network has no map bounds', () => {
  const { bounds } = buildTopology({ domains: [], clients: [], groups: [], remoteSubnets: [] })

  assert.equal(bounds, null)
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

  assert.ok(
    connectionPath(home, office, 0).endsWith(`${office.x - 6} ${office.y + office.height / 2}`),
  )
  assert.ok(connectionPath(home, lan, 1).startsWith(`M ${home.x + home.width} `))

  const view = fitView({ left: -100, right: 100, top: 0, bottom: 200 }, 100, 200)
  assert.deepEqual(view, { x: 50, y: 50, scale: 0.5 })
  assert.deepEqual(zoomAt(view, 2, 60, 70), { x: 40, y: 30, scale: 1 })
})
