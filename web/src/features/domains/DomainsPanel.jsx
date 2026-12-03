import React, { useState } from 'react'
import { api } from '../../api.js'
import { t } from '../../i18n.jsx'
import { Modal } from '../../layout.jsx'
import { Button, Input } from '../../components/forms.jsx'
import { Notice } from '../../components/Notice.jsx'
import { DomainForm } from './DomainForm.jsx'
import { DomainEditModal } from './DomainEditModal.jsx'
import { createEmptyDraft, dnsList, domainDraft } from './domainHelpers.js'

export function DomainsPanel({
  domains,
  clients,
  busyDomain,
  setBusyDomain,
  onChange,
  onRefresh,
  onError,
  selection,
  launch,
  onCreated,
  onClose,
}) {
  const [deletePassword, setDeletePassword] = useState('')
  const [deleteError, setDeleteError] = useState('')
  const deletingDomain = launch === 'delete' ? selection : null
  const [draft, setDraft] = useState(createEmptyDraft)

  const updateDraft = (field, value) => setDraft((current) => ({ ...current, [field]: value }))
  const create = async (event) => {
    event.preventDefault()
    setBusyDomain('new')
    onError('')
    try {
      const created = await api('/api/admin/domains', {
        method: 'POST',
        body: JSON.stringify({
          name: draft.name,
          dns_servers: dnsList(draft.dns_servers),
          search_domain: draft.search_domain,
          local_search_domains: dnsList(draft.local_search_domains),
          pem: draft.pem,
          auto_enroll_enabled: draft.auto_enroll_enabled,
          local_networks: draft.local_networks,
        }),
      })
      onChange([...domains, created].sort((a, b) => a.name.localeCompare(b.name)))
      onCreated?.(created)
      await onRefresh?.()
    } catch (err) {
      onError(err.message)
    } finally {
      setBusyDomain('')
    }
  }

  const save = async (domain, nextDraft) => {
    setBusyDomain(domain.id)
    onError('')
    try {
      const updated = await api(`/api/admin/domains/${encodeURIComponent(domain.id)}`, {
        method: 'PATCH',
        body: JSON.stringify({
          name: nextDraft.name,
          dns_servers: dnsList(nextDraft.dns_servers),
          search_domain: nextDraft.search_domain,
          local_search_domains: dnsList(nextDraft.local_search_domains),
          pem: nextDraft.pem,
          auto_enroll_enabled: nextDraft.auto_enroll_enabled,
          local_networks: nextDraft.local_networks,
        }),
      })
      onChange(
        domains
          .map((item) => (item.id === updated.id ? updated : item))
          .sort((a, b) => a.name.localeCompare(b.name)),
      )
      onClose()
      await onRefresh?.()
    } catch (err) {
      onError(err.message)
    } finally {
      setBusyDomain('')
    }
  }

  const remove = async (event) => {
    event.preventDefault()
    if (!deletingDomain || !deletePassword) return
    const id = deletingDomain.id
    setBusyDomain(id)
    setDeleteError('')
    try {
      await api(`/api/admin/domains/${encodeURIComponent(id)}`, {
        method: 'DELETE',
        body: JSON.stringify({ password: deletePassword }),
      })
      onChange(domains.filter((domain) => domain.id !== id))
      onClose()
      onRefresh?.().catch((err) => onError(err.message))
    } catch (err) {
      if (err.status === 401 && err.message.trim() === 'invalid password') {
        setDeleteError(t('domain.invalid_password'))
      } else if (err.status === 409) {
        setDeleteError(
          t(
            {
              'domain has enrolled clients; remove them first': 'domain.blocked_clients',
              'domain is used by a group; remove the assignment first': 'domain.blocked_group',
              'domain is used by a remote subnet; remove the assignment first':
                'domain.blocked_remote',
              'domain is used by a domain access rule; remove the assignment first':
                'domain.blocked_access',
            }[err.message.trim()] || 'domain.delete_failed',
          ),
        )
      } else {
        setDeleteError(err.message)
      }
    } finally {
      setBusyDomain('')
    }
  }

  return (
    <>
      <Modal title={t('ui.create_domain')} open={launch === 'create'} onClose={onClose}>
        <DomainForm
          draft={draft}
          busy={busyDomain === 'new'}
          submitLabel="Create domain"
          busyLabel="Creating..."
          onChange={updateDraft}
          onCancel={onClose}
          onSubmit={create}
        />
      </Modal>
      <Modal
        title={t('ui.delete_domain')}
        open={Boolean(deletingDomain)}
        onClose={() => busyDomain !== deletingDomain?.id && onClose()}
      >
        <form className="modal-form" onSubmit={remove}>
          <p>{t('domain.delete_description', { name: deletingDomain?.name || '' })}</p>
          {deletingDomain && clients.some((client) => client.domain_id === deletingDomain.id) && (
            <Notice status="warning">
              {t('domain.linked_clients', {
                count: clients.filter((client) => client.domain_id === deletingDomain.id).length,
              })}
            </Notice>
          )}
          <label>
            {t('ui.admin_password')}
            <Input
              type="password"
              value={deletePassword}
              onChange={(event) => setDeletePassword(event.target.value)}
              autoComplete="current-password"
              required
              autoFocus
            />
          </label>
          {deleteError && <Notice status="danger">{deleteError}</Notice>}
          <div className="modal-actions">
            <Button
              className="ghost"
              type="button"
              onClick={onClose}
              disabled={busyDomain === deletingDomain?.id}
            >
              {t('ui.cancel')}
            </Button>
            <Button
              className="danger"
              disabled={
                !deletePassword ||
                busyDomain === deletingDomain?.id ||
                clients.some((client) => client.domain_id === deletingDomain?.id)
              }
            >
              {busyDomain === deletingDomain?.id ? t('domain.deleting') : t('ui.delete_domain')}
            </Button>
          </div>
        </form>
      </Modal>
      <DomainEditModal
        domain={launch === 'edit' ? selection : null}
        busy={busyDomain === selection?.id}
        draftFor={domainDraft}
        onClose={onClose}
        onSave={save}
      />
    </>
  )
}
