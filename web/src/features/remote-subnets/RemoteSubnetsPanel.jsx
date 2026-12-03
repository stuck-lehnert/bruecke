import React, { useState } from 'react'
import { api } from '../../api.js'
import { t } from '../../i18n.jsx'
import { mergeRemoteSubnets, splitSubnetText } from '../../helpers.js'
import { Modal } from '../../layout.jsx'
import { SelectField } from '../../select.jsx'
import { Button, Input, TextArea } from '../../components/forms.jsx'
import { ConfirmModal } from '../../components/ConfirmModal.jsx'
import { RemoteSubnetEditModal } from './RemoteSubnetEditModal.jsx'

export function RemoteSubnetsPanel({
  subnets,
  onChange,
  onError,
  selection,
  launch,
  onCreated,
  onClose,
}) {
  const [name, setName] = useState('')
  const [subnetText, setSubnetText] = useState('')
  const [configType, setConfigType] = useState('ovpn')
  const [configText, setConfigText] = useState('')
  const [sourceFilename, setSourceFilename] = useState('')
  const [busyID, setBusyID] = useState('')
  const [uploading, setUploading] = useState(false)
  const editingSubnet = launch === 'edit' ? selection : null
  const subnetToRemove = launch === 'delete' ? selection : null

  const readConfigFile = async (event) => {
    const file = event.target.files?.[0]
    if (!file) return
    setSourceFilename(file.name)
    const ext = file.name.toLowerCase().split('.').pop()
    if (ext === 'apc' || ext === 'ovpn') setConfigType(ext)
    setConfigText(await file.text())
  }

  const create = async (event) => {
    event.preventDefault()
    setUploading(true)
    onError('')
    try {
      const created = await api('/api/admin/remote-subnets', {
        method: 'POST',
        body: JSON.stringify({
          name,
          config_type: configType,
          source_filename: sourceFilename,
          config: configText,
          subnets: splitSubnetText(subnetText),
        }),
      })
      onChange(mergeRemoteSubnets(subnets, created))
      onCreated?.(created)
    } catch (err) {
      onError(err.message)
    } finally {
      setUploading(false)
    }
  }

  const save = async (subnet, patch) => {
    setBusyID(subnet.id)
    onError('')
    try {
      const updated = await api(`/api/admin/remote-subnets/${subnet.id}`, {
        method: 'PATCH',
        body: JSON.stringify(patch),
      })
      onChange(mergeRemoteSubnets(subnets, updated))
      onClose()
    } catch (err) {
      onError(err.message)
    } finally {
      setBusyID('')
    }
  }

  const remove = async (subnet) => {
    setBusyID(subnet.id)
    onError('')
    try {
      await api(`/api/admin/remote-subnets/${subnet.id}`, { method: 'DELETE' })
      onChange(subnets.filter((item) => item.id !== subnet.id))
      onClose()
    } catch (err) {
      onError(err.message)
    } finally {
      setBusyID('')
    }
  }

  return (
    <>
      <Modal title={t('ui.add_remote_subnet')} open={launch === 'create'} onClose={onClose}>
        <form className="modal-form" onSubmit={create}>
          <Input
            value={name}
            onChange={(event) => setName(event.target.value)}
            placeholder={t('ui.name')}
            required
          />
          <TextArea
            value={subnetText}
            onChange={(event) => setSubnetText(event.target.value)}
            placeholder={t('ui.remote_cidrs_e_g_10_10_0_0_24')}
            rows={3}
            required
          />
          <div className="form-row two">
            <SelectField
              label={t('ui.config_type_spaced')}
              value={configType}
              onChange={setConfigType}
              options={[
                { value: 'ovpn', label: t('ui.ovpn') },
                { value: 'apc', label: t('ui.apc') },
              ]}
            />
            <label>
              {t('ui.config_file_spaced')}
              <input type="file" accept=".ovpn,.apc" onChange={readConfigFile} />
            </label>
          </div>
          <TextArea
            value={configText}
            onChange={(event) => setConfigText(event.target.value)}
            placeholder={t('ui.paste_apc_or_ovpn_config')}
            rows={8}
            required
          />
          <div className="modal-actions">
            <Button type="button" className="ghost" onClick={onClose}>
              {t('ui.cancel')}
            </Button>
            <Button disabled={uploading}>{uploading ? 'Uploading...' : 'Create'}</Button>
          </div>
        </form>
      </Modal>
      {editingSubnet && (
        <RemoteSubnetEditModal
          key={editingSubnet.id}
          subnet={editingSubnet}
          busy={busyID === editingSubnet.id}
          onClose={onClose}
          onSave={save}
        />
      )}
      <ConfirmModal
        open={Boolean(subnetToRemove)}
        title={t('ui.delete_remote_subnet')}
        message={
          subnetToRemove
            ? `Delete ${subnetToRemove.name} and stop its site-to-site connection?`
            : ''
        }
        confirmLabel="Delete remote subnet"
        busy={busyID === subnetToRemove?.id}
        onClose={onClose}
        onConfirm={() => remove(subnetToRemove)}
      />
    </>
  )
}
