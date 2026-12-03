import React, { useState } from 'react'
import { api } from '../../api.js'
import { t } from '../../i18n.jsx'
import { Modal } from '../../layout.jsx'
import { Button, Input } from '../../components/forms.jsx'
import { ConfirmModal } from '../../components/ConfirmModal.jsx'

export function GroupsPanel({
  onChange,
  onClientsReload,
  onAdminConfigReload,
  onError,
  selection,
  launch,
  onCreated,
  onClose,
}) {
  const [name, setName] = useState(selection?.name || '')
  const [busyID, setBusyID] = useState('')
  const groupToRemove = launch === 'delete' ? selection : null

  const reloadGroups = async () => {
    const data = await api('/api/admin/groups')
    onChange(data.groups || [])
  }

  const create = async (event) => {
    event.preventDefault()
    setBusyID('new')
    onError('')
    try {
      const created = await api('/api/admin/groups', {
        method: 'POST',
        body: JSON.stringify({ name }),
      })
      await reloadGroups()
      onCreated?.(created)
    } catch (err) {
      onError(err.message)
    } finally {
      setBusyID('')
    }
  }

  const save = async (event) => {
    event.preventDefault()
    setBusyID(selection.id)
    onError('')
    try {
      await api(`/api/admin/groups/${encodeURIComponent(selection.id)}`, {
        method: 'PATCH',
        body: JSON.stringify({ name }),
      })
      await reloadGroups()
      onClose()
    } catch (err) {
      onError(err.message)
    } finally {
      setBusyID('')
    }
  }

  const remove = async (group) => {
    setBusyID(group.id)
    onError('')
    try {
      await api(`/api/admin/groups/${encodeURIComponent(group.id)}`, { method: 'DELETE' })
      await Promise.all([onAdminConfigReload(), onClientsReload?.()])
      onClose()
    } catch (err) {
      onError(err.message)
    } finally {
      setBusyID('')
    }
  }

  return (
    <>
      <Modal title={t('ui.create_group')} open={launch === 'create'} onClose={onClose}>
        <form className="modal-form" onSubmit={create}>
          <Input
            value={name}
            onChange={(event) => setName(event.target.value)}
            placeholder={t('ui.new_custom_group')}
            required
            autoFocus
          />
          <div className="modal-actions">
            <Button type="button" className="ghost" onClick={onClose}>
              {t('ui.cancel')}
            </Button>
            <Button disabled={busyID === 'new'}>
              {busyID === 'new' ? 'Creating...' : 'Create'}
            </Button>
          </div>
        </form>
      </Modal>
      {launch === 'edit' && (
        <Modal open title={t('ui.edit_named', { name: selection.name })} onClose={onClose}>
          <form className="modal-form" onSubmit={save}>
            <label>
              {t('ui.name_spaced')}
              <Input value={name} onChange={(event) => setName(event.target.value)} required />
            </label>
            <div className="modal-actions">
              <Button type="button" className="ghost" onClick={onClose}>
                {t('ui.cancel')}
              </Button>
              <Button disabled={Boolean(busyID)}>
                {t(busyID ? 'ui.saving' : 'map.save_changes')}
              </Button>
            </div>
          </form>
        </Modal>
      )}
      <ConfirmModal
        open={Boolean(groupToRemove)}
        title={t('ui.delete_group')}
        message={groupToRemove ? `Delete ${groupToRemove.name}? Its clients remain enrolled.` : ''}
        confirmLabel="Delete group"
        busy={busyID === groupToRemove?.id}
        onClose={onClose}
        onConfirm={() => remove(groupToRemove)}
      />
    </>
  )
}
