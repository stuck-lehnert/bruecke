import React, { useMemo, useState } from 'react'
import { PeersPanel } from './features/peers/PeersPanel.jsx'
import { api } from './api.js'
import { useAdminData } from './hooks/useAdminData.js'
import { t } from './i18n.jsx'
import { clientLabel, upsertClient } from './helpers.js'
import { Shell } from './layout.jsx'
import { Button } from './components/forms.jsx'
import { Notice } from './components/Notice.jsx'
import { ActionMenu } from './components/ActionMenu.jsx'
import { ConfirmModal } from './components/ConfirmModal.jsx'
import { WikiPanel } from './features/WikiPanel.jsx'
import { VPNActivityPanel } from './features/operations/VPNActivityPanel.jsx'
import { BootstrapLogsPanel } from './features/operations/BootstrapLogsPanel.jsx'
import { RemoteSubnetsPanel } from './features/remote-subnets/RemoteSubnetsPanel.jsx'
import { GroupsPanel } from './features/groups/GroupsPanel.jsx'
import { ManualEnrollment } from './features/enrollment/ManualEnrollment.jsx'
import { SSHClientEnrollment } from './features/enrollment/SSHClientEnrollment.jsx'
import { DomainsPanel } from './features/domains/DomainsPanel.jsx'
import { MapIcon, nodeTitle, TopologyCanvas } from './features/topology/TopologyCanvas.jsx'
import { MapInspector, MapSearch } from './features/topology/MapControls.jsx'
import { buildTopology, nodeKey } from './features/topology/topology.js'
import { changeConnection } from './features/topology/connections.js'
import { OutboundVPNPanel } from './features/topology/OutboundVPNPanel.jsx'
import './features/topology/topology.css'

const operationTitles = {
  logs: 'ui.bootstrap_logs',
  activity: 'ui.vpn_activity',
  wiki: 'ui.wiki',
  manual: 'ui.manual_enrollment',
  ssh: 'ssh.enrollment_title',
  'create-domain': 'ui.create_domain',
  'create-group': 'ui.create_group',
  'create-remote': 'ui.add_remote_subnet',
  'create-egress': 'map.vpn_create',
}

export function Dashboard({ onLogout }) {
  const {
    clients,
    setClients,
    remoteSubnets,
    setRemoteSubnets,
    groups,
    setGroups,
    domains,
    setDomains,
    outboundVPNs,
    setOutboundVPNs,
    statusError,
    configReady,
    error,
    setError,
    load,
    loadClients,
    loadAdminConfig,
  } = useAdminData()
  const [busyHost, setBusyHost] = useState('')
  const [busyDomain, setBusyDomain] = useState('')
  const [panel, setPanel] = useState(null)
  const [expandedDomains, setExpandedDomains] = useState(() => new Set())
  const [centerRequest, setCenterRequest] = useState(null)
  const [clientToRemove, setClientToRemove] = useState(null)
  const [connection, setConnection] = useState(null)
  const [connectionBusy, setConnectionBusy] = useState(false)

  const map = useMemo(
    () => buildTopology({ clients, domains, groups, remoteSubnets, outboundVPNs }, expandedDomains),
    [clients, domains, groups, remoteSubnets, outboundVPNs, expandedDomains],
  )
  const selected = map.nodes.get(panel?.key)
  const focusedEdge = panel?.edge && map.edges.find((edge) => edge.key === panel.edge)
  const mode = panel?.mode

  const expandDomain = (id) => setExpandedDomains((current) => new Set(current).add(id))
  const toggleDomain = (id) => {
    setExpandedDomains((current) => {
      const next = new Set(current)
      if (!next.delete(id)) next.add(id)
      return next
    })
  }

  const select = (key, center = false, action, edge) => {
    const node = map.nodes.get(key)
    if (node?.kind === 'peer' && !map.visible.has(key)) expandDomain(node.entry.domain_id)
    setPanel({ key, action, edge })
    setCenterRequest({ key, revealOnly: !center })
  }

  const open = (nextMode, context = '') => setPanel({ mode: nextMode, context })
  const chooseCreated = (kind) => (entry) => select(nodeKey(kind, entry.id), true)

  const saveVPN = (vpn) => {
    setOutboundVPNs((current) => [...current.filter((item) => item.id !== vpn.id), vpn])
    if (mode === 'create-egress') chooseCreated('egress')(vpn)
  }

  const connectionSource = map.nodes.get(connection?.from)
  const connectionTarget = map.nodes.get(connection?.to)
  let connectionAction = connection?.remove ? 'remove' : 'create'
  if (connectionTarget?.kind === 'group') {
    connectionAction = connection?.remove ? 'remove_member' : 'add_member'
  } else if (
    !connection?.remove &&
    connectionTarget?.kind === 'egress' &&
    connectionSource?.entry.outbound_vpn_id
  ) {
    connectionAction = 'replace'
  }

  const saveConnection = async () => {
    if (!connection || connectionBusy) return

    const change = changeConnection(connectionSource, connectionTarget, connection.remove)
    if (!change) {
      setConnection(null)
      return
    }

    setConnectionBusy(true)
    setError('')
    try {
      const updated = await api(change.path, { method: 'PATCH', body: JSON.stringify(change.body) })
      const update = (current) => current.map((item) => (item.id === updated.id ? updated : item))
      if (connectionTarget.kind === 'remote') setRemoteSubnets(update)
      else if (connectionTarget.kind === 'group') setGroups(update)
      else if (connectionTarget.kind === 'egress' && connectionSource.kind === 'peer')
        setClients(update)
      else setDomains(update)
    } catch (err) {
      setError(err.message)
      await loadAdminConfig().catch(() => {})
    } finally {
      setConnection(null)
      setConnectionBusy(false)
    }
  }

  const enroll = (client) => {
    setClients((current) => upsertClient(current, client))
    expandDomain(client.domain_id)
    setCenterRequest({ key: nodeKey('peer', client.id) })
  }

  const toggleClient = async (client) => {
    setBusyHost(client.id)
    setError('')
    try {
      const updated = await api(`/api/admin/clients/${encodeURIComponent(client.id)}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !client.enabled }),
      })
      setClients((current) => current.map((item) => (item.id === updated.id ? updated : item)))
    } catch (err) {
      setError(err.message)
    } finally {
      setBusyHost('')
    }
  }

  const removeClient = async (client) => {
    setBusyHost(client.id)
    setError('')
    try {
      await api(`/api/admin/clients/${encodeURIComponent(client.id)}`, { method: 'DELETE' })
      setClients((current) => current.filter((item) => item.id !== client.id))
      await loadAdminConfig()
      setClientToRemove(null)
    } catch (err) {
      setError(err.message)
    } finally {
      setBusyHost('')
    }
  }

  const logout = async () => {
    await api('/api/admin/logout', { method: 'POST', body: '{}' }).catch(() => {})
    onLogout()
  }

  const domainProps = {
    domains,
    clients,
    groups,
    busyDomain,
    setBusyDomain,
    onChange: setDomains,
    onRefresh: () => loadAdminConfig().catch((err) => setError(err.message)),
    onError: setError,
    onCreated: chooseCreated('domain'),
  }
  const groupProps = {
    groups,
    clients,
    onChange: setGroups,
    onClientsReload: loadClients,
    onAdminConfigReload: loadAdminConfig,
    onError: setError,
    onCreated: chooseCreated('group'),
  }
  const remoteProps = {
    subnets: remoteSubnets,
    clients,
    groups,
    onChange: setRemoteSubnets,
    onError: setError,
    onCreated: chooseCreated('remote'),
  }

  const tools = [
    { label: t('ui.refresh'), onAction: load },
    { label: t('ui.bootstrap_logs'), onAction: () => open('logs') },
    { label: t('ui.vpn_activity'), onAction: () => open('activity') },
    {
      label: t('ui.download_gpo_startup_script'),
      onAction: () => {
        window.location.href = '/api/admin/windows-bootstrap.ps1'
      },
    },
    { label: t('ui.wiki'), onAction: () => open('wiki') },
  ]
  const createItems = [
    { label: t('ui.create_domain'), onAction: () => open('create-domain') },
    { label: t('ui.add_remote_subnet'), onAction: () => open('create-remote') },
    { label: t('map.vpn_create'), onAction: () => open('create-egress') },
    { label: t('ui.create_group'), onAction: () => open('create-group') },
    { label: t('ui.issue_config'), disabled: !domains.length, onAction: () => open('manual') },
    { label: t('ssh.add_client'), disabled: !domains.length, onAction: () => open('ssh') },
  ]

  return (
    <Shell
      canvas
      action={
        <Button className="ghost" onClick={logout}>
          {t('ui.logout')}
        </Button>
      }
    >
      <div className="map-workspace">
        <div className="map-toolbar">
          <div className="map-heading">
            <MapIcon name="map" />
            <h1>{t('map.title')}</h1>
          </div>
          <MapSearch nodes={map.nodes} onSelect={(key) => select(key, true)} />
          <div className="map-tools">
            <ActionMenu label={t('map.tools')} trigger={t('map.tools')} items={tools} />
            <ActionMenu
              label={t('map.add')}
              trigger={
                <>
                  <MapIcon name="plus" />
                  {t('map.add')}
                </>
              }
              primary
              items={createItems}
            />
          </div>
        </div>
        {statusError && (
          <Notice status="warning">
            {t('ui.wireguard_status_unavailable_spaced')}
            {statusError}
          </Notice>
        )}
        {error && <Notice status="danger">{error}</Notice>}
        <div className="map-body">
          <TopologyCanvas
            map={map}
            ready={configReady}
            selected={selected?.key}
            focusedEdge={focusedEdge?.key}
            centerRequest={centerRequest}
            onSelect={(key) => select(key)}
            onEdge={(edge) => select(edge.to, false, undefined, edge.key)}
            onExpand={toggleDomain}
            onCreate={() => open('create-domain')}
            onConnect={(from, to) => setConnection({ from, to })}
          />
          {(selected || mode) && (
            <MapInspector
              key={mode || selected.key}
              title={selected ? nodeTitle(selected) : t(operationTitles[mode])}
              node={selected}
              map={map}
              focusedEdge={focusedEdge}
              onClose={() => setPanel(null)}
              onSelect={select}
              onDisconnect={(edge) => setConnection({ ...edge, remove: true })}
            >
              {selected?.kind === 'domain' && (
                <>
                  <div className="map-context-actions">
                    <Button onClick={() => open('manual', selected.entry.id)}>
                      {t('ui.issue_config')}
                    </Button>
                    <Button className="ghost" onClick={() => open('ssh', selected.entry.id)}>
                      {t('ssh.add_client')}
                    </Button>
                    <Button className="ghost" onClick={() => select(selected.key, false, 'access')}>
                      {t('domain.access_edit')}
                    </Button>
                  </div>
                  <DomainsPanel
                    key={panel.action || 'inspect'}
                    {...domainProps}
                    selection={selected.entry}
                    launch={panel.action}
                  />
                </>
              )}
              {selected?.kind === 'egress' && (
                <OutboundVPNPanel
                  vpn={selected.entry}
                  inUse={[...domains, ...clients].some(
                    (entry) => entry.outbound_vpn_id === selected.entry.id,
                  )}
                  onSave={saveVPN}
                  onDelete={(id) => {
                    setOutboundVPNs((current) => current.filter((vpn) => vpn.id !== id))
                    setPanel(null)
                  }}
                />
              )}
              {mode === 'create-egress' && <OutboundVPNPanel onSave={saveVPN} />}
              {selected?.kind === 'peer' && (
                <PeersPanel
                  selection={selected.entry}
                  clients={clients}
                  visibleClients={clients}
                  remoteSubnets={remoteSubnets}
                  groups={groups}
                  busyHost={busyHost}
                  toggleClient={toggleClient}
                  setClientToRemove={setClientToRemove}
                  onShowLogs={(id) => open('logs', id)}
                  onShowVPNActivity={(id) => open('activity', id)}
                />
              )}
              {selected?.kind === 'remote' && (
                <RemoteSubnetsPanel {...remoteProps} selection={selected.entry} />
              )}
              {selected?.kind === 'group' && (
                <GroupsPanel {...groupProps} selection={selected.entry} />
              )}
              {mode === 'create-domain' && (
                <DomainsPanel {...domainProps} selection={null} launch="create" />
              )}
              {mode === 'create-group' && (
                <GroupsPanel {...groupProps} selection={null} launch="create" />
              )}
              {mode === 'create-remote' && (
                <RemoteSubnetsPanel {...remoteProps} selection={null} launch="create" />
              )}
              {mode === 'logs' && (
                <BootstrapLogsPanel
                  clients={clients}
                  filterClientID={panel.context}
                  onClearFilter={() => open('logs')}
                  onError={setError}
                />
              )}
              {mode === 'activity' && (
                <VPNActivityPanel
                  clients={clients}
                  filterClientID={panel.context}
                  onClearFilter={() => open('activity')}
                  onError={setError}
                />
              )}
              {mode === 'manual' && (
                <ManualEnrollment
                  domains={domains}
                  onEnroll={enroll}
                  onError={setError}
                  initialDomain={panel.context}
                  openOnMount
                />
              )}
              {mode === 'ssh' && (
                <SSHClientEnrollment
                  domains={domains}
                  onEnroll={enroll}
                  initialDomain={panel.context}
                  openOnMount
                />
              )}
              {mode === 'wiki' && <WikiPanel />}
            </MapInspector>
          )}
        </div>
      </div>
      <ConfirmModal
        open={Boolean(connectionSource && connectionTarget)}
        title={t(`map.connection_${connectionAction}`)}
        message={t(`map.connection_${connectionAction}_confirm`, {
          source: connectionSource?.label,
          target: connectionTarget?.label,
        })}
        confirmLabel={t(`map.connection_${connectionAction}`)}
        busy={connectionBusy}
        onClose={() => !connectionBusy && setConnection(null)}
        onConfirm={saveConnection}
      />
      <ConfirmModal
        open={Boolean(clientToRemove)}
        title={t('ui.remove_peer')}
        message={
          clientToRemove
            ? clientToRemove.type === 'ssh'
              ? t('ssh.remove_confirmation', { name: clientLabel(clientToRemove) })
              : `Remove ${clientLabel(clientToRemove)} and its WireGuard key? This cannot be undone.`
            : ''
        }
        confirmLabel="Remove peer"
        busy={busyHost === clientToRemove?.id}
        onClose={() => setClientToRemove(null)}
        onConfirm={() => removeClient(clientToRemove)}
      />
    </Shell>
  )
}
