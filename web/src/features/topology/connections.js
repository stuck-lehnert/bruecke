export function connectionAllowed(source, target) {
  if (!source || !target || source.key === target.key) return false
  if (target.kind === 'egress') {
    return source.kind === 'domain' || (source.kind === 'peer' && source.entry.type !== 'ssh')
  }
  if (target.kind === 'group') {
    return (
      !target.entry.built_in &&
      (['peer', 'domain'].includes(source.kind) ||
        (source.kind === 'group' && !source.entry.built_in))
    )
  }
  if (!['domain', 'remote'].includes(target.kind)) return false
  if (!['peer', 'group', 'domain'].includes(source.kind)) return false
  if (target.kind === 'remote') return true
  if (source.kind === 'group') return !source.entry.built_in
  return (
    source.kind !== 'peer' ||
    (Boolean(source.entry.domain_id) && source.entry.domain_id !== target.entry.id)
  )
}

export function changeConnection(source, target, remove = false) {
  if (!connectionAllowed(source, target)) return null
  const { entry } = target
  if (target.kind === 'egress') {
    const assigned = source.entry.outbound_vpn_id
    if (remove ? assigned !== entry.id : assigned === entry.id) return null
    const resource = source.kind === 'peer' ? 'clients' : 'domains'
    return {
      path: `/api/admin/${resource}/${encodeURIComponent(source.entry.id)}`,
      body: { outbound_vpn_id: remove ? '' : entry.id, previous_outbound_vpn_id: assigned || '' },
    }
  }

  const access = target.kind === 'domain' ? entry.access || {} : entry
  const field =
    source.kind === 'peer'
      ? 'client_ids'
      : source.kind === 'domain' && target.kind === 'domain'
        ? 'domain_ids'
        : 'group_ids'
  const id =
    source.kind === 'domain' && target.kind !== 'domain'
      ? `domain:${source.entry.id}`
      : source.entry.id
  const current = access[field] || []
  const legacyGrant =
    target.kind === 'remote' &&
    source.kind === 'peer' &&
    source.entry.remote_subnet_ids?.includes(entry.id)

  if (Boolean(current.includes(id) || legacyGrant) === !remove) return null

  const resources = { remote: 'remote-subnets', domain: 'domains', group: 'groups' }
  const kind = field === 'group_ids' ? 'group' : source.kind
  const change = { kind, id, remove }
  return {
    path: `/api/admin/${resources[target.kind]}/${encodeURIComponent(entry.id)}`,
    body: target.kind === 'group' ? { member: change } : { grant: change },
  }
}
