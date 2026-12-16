import React, { useMemo, useState } from 'react'
import { api } from './api.js'
import { useAdminData } from './hooks/useAdminData.js'
import { t } from './i18n.jsx'
import { clientLabel, upsertClient } from './helpers.js'
import { Modal, Shell } from './layout.jsx'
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
import { NodeDetails } from './features/topology/NodeDetails.jsx'
import './features/topology/topology.css'

const operationTitles = {
  logs: 'ui.bootstrap_logs',
  activity: 'ui.vpn_activity',
  wiki: 'ui.wiki',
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
  const [operation, setOperation] = useState(null)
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
  const mode = operation?.mode
  const actionNode = map.nodes.get(operation?.context)

  const expandDomain = (id) => setExpandedDomains((current) => new Set(current).add(id))
  const toggleDomain = (id) => {
    setExpandedDomains((current) => {
      const next = new Set(current)
      if (!next.delete(id)) next.add(id)
      return next
    })
  }

  const select = (key, center = false, edge) => {
    const node = map.nodes.get(key)
    if (node?.kind === 'peer' && !map.visible.has(key)) expandDomain(node.entry.domain_id)
    setPanel({ key, edge })
    setCenterRequest({ key, revealOnly: !center })
  }

  const open = (mode, context = '') => {
    setError('')
    setOperation({ mode, context })
  }
  const closeOperation = () => setOperation(null)
  const chooseCreated = (kind) => (entry) => {
    closeOperation()
    select(nodeKey(kind, entry.id), true)
  }

  const saveVPN = (vpn) => {
    setOutboundVPNs((current) => [...current.filter((item) => item.id !== vpn.id), vpn])
    if (mode === 'create-egress') chooseCreated('egress')(vpn)
    else closeOperation()
  }

  const vpnInUse = (id) => [...domains, ...clients].some((entry) => entry.outbound_vpn_id === id)

  const removeVPN = async (vpn) => {
    setBusyHost(vpn.id)
    setError('')

    try {
      await api(`/api/admin/outbound-vpns/${encodeURIComponent(vpn.id)}`, { method: 'DELETE' })
      setOutboundVPNs((current) => current.filter((entry) => entry.id !== vpn.id))
    } catch (err) {
      setError(err.message)
    } finally {
      setBusyHost('')
      closeOperation()
    }
  }

  const connectionSource = map.nodes.get(connection?.from)
  const connectionTarget = map.nodes.get(connection?.to)
  let connectionAction = 'create'
  if (connectionTarget?.kind === 'group') {
    connectionAction = 'add_member'
  } else if (connectionTarget?.kind === 'egress' && connectionSource?.entry.outbound_vpn_id) {
    connectionAction = 'replace'
  }

  const saveConnection = async (edge, remove = false) => {
    if (!edge || connectionBusy) return

    const source = map.nodes.get(edge.from)
    const target = map.nodes.get(edge.to)
    const change = changeConnection(source, target, remove)
    if (!change) return

    setConnectionBusy(true)
    setError('')
    try {
      const updated = await api(change.path, { method: 'PATCH', body: JSON.stringify(change.body) })
      const update = (current) => current.map((item) => (item.id === updated.id ? updated : item))
      if (target.kind === 'remote') {
        setRemoteSubnets(update)
        if (
          remove &&
          source.kind === 'peer' &&
          source.entry.remote_subnet_ids?.includes(updated.id)
        ) {
          await loadClients()
        }
      } else if (target.kind === 'group') setGroups(update)
      else if (target.kind === 'egress' && source.kind === 'peer') setClients(update)
      else setDomains(update)

      if (remove) {
        setPanel((current) => (current?.edge === edge.key ? { key: current.key } : current))
      }
    } catch (err) {
      setError(err.message)
      await Promise.allSettled([loadAdminConfig(), loadClients()])
    } finally {
      if (!remove) setConnection(null)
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
    busyDomain,
    setBusyDomain,
    onChange: setDomains,
    onRefresh: () => loadAdminConfig().catch((err) => setError(err.message)),
    onError: setError,
    onCreated: chooseCreated('domain'),
    onClose: closeOperation,
  }
  const groupProps = {
    onChange: setGroups,
    onClientsReload: loadClients,
    onAdminConfigReload: loadAdminConfig,
    onError: setError,
    onCreated: chooseCreated('group'),
    onClose: closeOperation,
  }
  const remoteProps = {
    subnets: remoteSubnets,
    onChange: setRemoteSubnets,
    onError: setError,
    onCreated: chooseCreated('remote'),
    onClose: closeOperation,
  }

  const toggleRemote = async (entry) => {
    setBusyHost(entry.id)
    setError('')
    try {
      const updated = await api(`/api/admin/remote-subnets/${encodeURIComponent(entry.id)}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !entry.enabled }),
      })
      setRemoteSubnets((current) =>
        current.map((item) => (item.id === updated.id ? updated : item)),
      )
    } catch (err) {
      setError(err.message)
    } finally {
      setBusyHost('')
    }
  }

  const nodeActions = ({ key, kind, entry }) => {
    const disabled = Boolean(busyHost || connectionBusy)
    const command = (label, onAction, danger = false) => ({
      label: t(label),
      onAction,
      disabled,
      danger,
    })
    const launch = (label, mode, danger) => command(label, () => open(mode, key), danger)

    switch (kind) {
      case 'peer': {
        const toggle =
          entry.type === 'ssh'
            ? entry.enabled
              ? 'ssh.disable_access'
              : 'ssh.enable_access'
            : entry.enabled
              ? 'ui.disable_vpn'
              : 'ui.enable_vpn'

        return [
          command(toggle, () => toggleClient(entry)),
          command('ui.bootstrap_logs', () => open('logs', entry.id)),
          command('ui.vpn_activity', () => open('activity', entry.id)),
          command('ui.remove_peer', () => setClientToRemove(entry), true),
        ]
      }
      case 'domain':
        return [
          launch('ui.edit_domain', 'edit-domain'),
          command('ui.issue_config', () => open('manual', entry.id)),
          command('ssh.add_client', () => open('ssh', entry.id)),
          launch('ui.delete_domain', 'delete-domain', true),
        ]
      case 'remote':
        return [
          launch('map.edit_remote', 'edit-remote'),
          command(entry.enabled ? 'map.disable_remote' : 'map.enable_remote', () =>
            toggleRemote(entry),
          ),
          launch('ui.delete_remote_subnet', 'delete-remote', true),
        ]
      case 'egress':
        return [
          launch('map.vpn_edit', 'edit-egress'),
          {
            ...launch('map.vpn_delete', 'delete-egress', true),
            disabled: disabled || vpnInUse(entry.id),
          },
        ]
      case 'group':
        return entry.built_in
          ? []
          : [
              launch('map.edit_group', 'edit-group'),
              launch('ui.delete_group', 'delete-group', true),
            ]
      default:
        return []
    }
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
            <ActionMenu
              label={t('map.tools')}
              trigger={t('map.tools')}
              items={tools}
              popoverClassName="map-menu-popover"
            />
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
              popoverClassName="map-menu-popover"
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
            onEdge={(edge) => setPanel({ key: edge.to, edge: edge.key })}
            onRemoveEdge={(edge) => saveConnection(edge, true)}
            onClearSelection={() => setPanel(null)}
            connectionBusy={connectionBusy}
            nodeActions={nodeActions}
            onExpand={toggleDomain}
            onCreate={() => open('create-domain')}
            onConnect={(from, to) => setConnection({ from, to })}
          />
          {selected && (
            <MapInspector
              key={selected.key}
              title={nodeTitle(selected)}
              node={selected}
              map={map}
              focusedEdge={focusedEdge}
              onClose={() => setPanel(null)}
            >
              <NodeDetails
                node={selected}
                clients={clients}
                remoteSubnets={remoteSubnets}
                groups={groups}
              />
            </MapInspector>
          )}
        </div>
      </div>
      {(mode === 'create-domain' ||
        (mode?.endsWith('-domain') && actionNode?.kind === 'domain')) && (
        <DomainsPanel
          key={mode}
          {...domainProps}
          selection={actionNode?.entry}
          launch={mode.split('-')[0]}
        />
      )}
      {(mode === 'create-group' || (mode?.endsWith('-group') && actionNode?.kind === 'group')) && (
        <GroupsPanel
          key={mode}
          {...groupProps}
          selection={actionNode?.entry}
          launch={mode.split('-')[0]}
        />
      )}
      {(mode === 'create-remote' ||
        (mode?.endsWith('-remote') && actionNode?.kind === 'remote')) && (
        <RemoteSubnetsPanel
          key={mode}
          {...remoteProps}
          selection={actionNode?.entry}
          launch={mode.split('-')[0]}
        />
      )}
      {(mode === 'create-egress' || (mode === 'edit-egress' && actionNode?.kind === 'egress')) && (
        <Modal
          open
          title={t(mode === 'create-egress' ? 'map.vpn_create' : 'map.vpn_edit')}
          onClose={closeOperation}
        >
          <OutboundVPNPanel vpn={actionNode?.entry} onSave={saveVPN} />
        </Modal>
      )}
      {mode === 'delete-egress' && actionNode?.kind === 'egress' && (
        <ConfirmModal
          open
          title={t('map.vpn_delete')}
          message={t('map.vpn_delete_confirm', { name: actionNode.label })}
          confirmLabel={t('ui.remove')}
          busy={busyHost === actionNode.entry.id}
          onClose={() => busyHost !== actionNode.entry.id && closeOperation()}
          onConfirm={() => removeVPN(actionNode.entry)}
        />
      )}
      {operationTitles[mode] && (
        <Modal key={mode} open title={t(operationTitles[mode])} onClose={closeOperation}>
          {mode === 'logs' && (
            <BootstrapLogsPanel
              clients={clients}
              filterClientID={operation.context}
              onClearFilter={() => open('logs')}
              onError={setError}
            />
          )}
          {mode === 'activity' && (
            <VPNActivityPanel
              clients={clients}
              filterClientID={operation.context}
              onClearFilter={() => open('activity')}
              onError={setError}
            />
          )}
          {mode === 'wiki' && <WikiPanel />}
        </Modal>
      )}
      {mode === 'manual' && (
        <ManualEnrollment
          domains={domains}
          onEnroll={enroll}
          initialDomain={operation.context}
          onClose={closeOperation}
        />
      )}
      {mode === 'ssh' && (
        <SSHClientEnrollment
          domains={domains}
          onEnroll={enroll}
          initialDomain={operation.context}
          onClose={closeOperation}
        />
      )}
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
        onConfirm={() => saveConnection(connection)}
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
