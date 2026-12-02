export function connectionAllowed(source, target) {
  if (!source || !target || source.key === target.key) return false
  if (target.kind === 'egress') return source.kind === 'domain'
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
  const url = `/api/admin/${target.kind === 'remote' ? 'remote-subnets' : 'domains'}`
  const path = `${url}/${encodeURIComponent(entry.id)}`

  if (target.kind === 'egress') {
    const assigned = source.entry.outbound_vpn_id
    if (remove ? assigned !== entry.id : assigned === entry.id) return null
    return {
      path: `/api/admin/domains/${encodeURIComponent(source.entry.id)}`,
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
    source.kind === 'domain' && target.kind === 'remote'
      ? `domain:${source.entry.id}`
      : source.entry.id
  const current = access[field] || []

  if (current.includes(id) === !remove) return null
  if (
    !remove &&
    target.kind === 'remote' &&
    source.kind === 'peer' &&
    source.entry.remote_subnet_ids?.includes(entry.id)
  )
    return null

  return {
    path,
    body: { grant: { kind: field === 'group_ids' ? 'group' : source.kind, id, remove } },
  }
}
