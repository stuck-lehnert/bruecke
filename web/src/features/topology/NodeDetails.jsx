import React from 'react'
import { t, tr, formatDate } from '../../i18n.jsx'
import { clientRemoteSubnets, groupLabel, remoteAccessSummary } from '../../helpers.js'
import { DetailGrid, InfoDisclosure, Pill, PillList } from '../../components/details.jsx'
import { domainLocalNetworks, localNetworkSummary } from '../domains/domainHelpers.js'

function PeerDetails({ client, remoteSubnets, groups }) {
  const isSSH = client.type === 'ssh'
  const allowedSubnets = clientRemoteSubnets(client, remoteSubnets)
  const status = client.enabled ? (client.connected ? 'connected' : 'offline') : 'disabled'

  return (
    <>
      <PillList>
        <Pill>{t(`ui.${status}`)}</Pill>
        {client.domain_name && <Pill>{client.domain_name}</Pill>}
      </PillList>
      <DetailGrid>
        <dt>{t('ssh.client_type')}</dt>
        <dd>{isSSH ? 'SSH' : 'WireGuard'}</dd>
        <dt>{t('ui.ipv4_ipv6')}</dt>
        <dd className="detail-addresses">
          {client.ip && <code>{client.ip}</code>}
          {client.ipv6 && <code>{client.ipv6}</code>}
          {!client.ip && !client.ipv6 && '—'}
        </dd>
        {!isSSH && (
          <>
            <dt>{t('ui.certificate')}</dt>
            <dd>{client.certificate_serial || t('ui.unknown')}</dd>
          </>
        )}
        <dt>{t('ui.last_handshake')}</dt>
        <dd>{client.latest_handshake ? formatDate(client.latest_handshake) : t('ui.never')}</dd>
        <dt>{t('ui.updated')}</dt>
        <dd>{client.updated_at ? formatDate(client.updated_at) : '—'}</dd>
        <dt>{t('ui.groups')}</dt>
        <dd>
          {client.group_ids?.length
            ? client.group_ids.map((id) => groupLabel(groups, id)).join(', ')
            : t('ui.none')}
        </dd>
        <dt>{t('ui.remote_subnets_b72ae0')}</dt>
        <dd>
          {allowedSubnets.length
            ? allowedSubnets.map((subnet) => subnet.name).join(', ')
            : t('ui.none')}
        </dd>
        <dt className="detail-wide">{t('ui.public_key')}</dt>
        <dd className="detail-wide detail-key">
          {client.public_key ? <code>{client.public_key}</code> : t('ui.unknown')}
        </dd>
        {isSSH && (
          <>
            <dt className="detail-wide">{t('ssh.fingerprint')}</dt>
            <dd className="detail-wide detail-key">
              {client.ssh_fingerprint ? <code>{client.ssh_fingerprint}</code> : t('ui.unknown')}
            </dd>
          </>
        )}
      </DetailGrid>
    </>
  )
}

function DomainDetails({ domain }) {
  const localNetworks = domainLocalNetworks(domain)

  return (
    <>
      <PillList>
        <Pill>{tr(domain.certificate ? 'CA present' : 'manual only')}</Pill>
        <Pill>
          {tr(domain.auto_enroll_enabled ? 'auto enrollment active' : 'auto enrollment inactive')}
        </Pill>
      </PillList>
      <DetailGrid>
        <dt>{t('ui.dns')}</dt>
        <dd>{domain.dns_servers?.length ? domain.dns_servers.join(', ') : t('ui.none')}</dd>
        <dt>{t('ui.search_domain')}</dt>
        <dd>{domain.search_domain || t('ui.none')}</dd>
        <dt>{t('ui.local_search_domains')}</dt>
        <dd>{domain.local_search_domains?.join(', ') || t('ui.none')}</dd>
        <dt>{t('ui.outbound_vpn')}</dt>
        <dd>{t(domain.outbound_vpn_enabled ? 'ui.outbound_vpn_configured' : 'ui.none')}</dd>
        <dt>{t('ui.local_networks')}</dt>
        <dd>
          {localNetworks.length === 0 ? (
            t('ui.none')
          ) : (
            <ol className="local-network-summary-list">
              {localNetworks.map((network, index) => (
                <li key={`${network.type}-${index}`}>
                  <strong>
                    {network.name ||
                      `${tr(network.type === 'wifi' ? 'Wi-Fi' : 'Ethernet')} ${index + 1}`}
                  </strong>
                  <span>{localNetworkSummary(network) || t('ui.no_criteria')}</span>
                </li>
              ))}
            </ol>
          )}
        </dd>
      </DetailGrid>
      <InfoDisclosure title={t('ui.generated_addresses_and_ca_metadata')}>
        <DetailGrid>
          <dt>{t('ui.ca_subject_issuer')}</dt>
          <dd>
            {domain.certificate
              ? `${domain.certificate.subject} / ${domain.certificate.issuer}`
              : t('ui.none')}
          </dd>
          <dt>{t('ui.ipv4_pool_gateway')}</dt>
          <dd>
            {domain.wg_cidr} / {domain.wg_server_ip}
          </dd>
          <dt>{t('ui.ipv6_pool_gateway')}</dt>
          <dd>
            {domain.wg_ipv6_cidr} / {domain.wg_ipv6_server_ip}
          </dd>
        </DetailGrid>
      </InfoDisclosure>
    </>
  )
}

export function NodeDetails({ node, clients, remoteSubnets, groups }) {
  const { entry, kind } = node

  if (kind === 'peer')
    return <PeerDetails client={entry} remoteSubnets={remoteSubnets} groups={groups} />
  if (kind === 'domain') return <DomainDetails domain={entry} />

  if (kind === 'remote') {
    return (
      <DetailGrid>
        <dt>{t('ui.enabled')}</dt>
        <dd>{tr(entry.enabled ? 'active' : 'inactive')}</dd>
        <dt>{t('ui.remote_cidrs')}</dt>
        <dd>{entry.subnets.join(', ')}</dd>
        <dt>{t('ui.config')}</dt>
        <dd>
          {[entry.config_type?.toUpperCase(), entry.source_filename].filter(Boolean).join(' / ')}
        </dd>
        <dt>{t('ui.access')}</dt>
        <dd>{remoteAccessSummary(entry, groups, clients)}</dd>
      </DetailGrid>
    )
  }

  if (kind === 'group') {
    return (
      <>
        {entry.built_in && <p className="muted">{t('ui.members_are_managed_automatically')}</p>}
        <DetailGrid>
          <dt>{t('ui.clients')}</dt>
          <dd>{entry.client_ids?.length || 0}</dd>
          <dt>{t('ui.child_groups')}</dt>
          <dd>{entry.group_ids?.length || 0}</dd>
        </DetailGrid>
      </>
    )
  }

  if (kind === 'egress') {
    return (
      <DetailGrid>
        <dt>{t('ui.config')}</dt>
        <dd>WireGuard</dd>
        <dt>{t('ui.ipv4_ipv6')}</dt>
        <dd>{[entry.ipv4 && 'IPv4', entry.ipv6 && 'IPv6'].filter(Boolean).join(' / ') || '—'}</dd>
      </DetailGrid>
    )
  }

  return null
}
