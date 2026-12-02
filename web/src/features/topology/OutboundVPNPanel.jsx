import React, { useState } from 'react'
import { api } from '../../api.js'
import { Button, Input, TextArea } from '../../components/forms.jsx'
import { ConfirmModal } from '../../components/ConfirmModal.jsx'
import { t } from '../../i18n.jsx'
import { Notice } from '../../components/Notice.jsx'

export function OutboundVPNPanel({ vpn, inUse, onSave, onDelete }) {
  const [name, setName] = useState(vpn?.name || '')
  const [config, setConfig] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [confirm, setConfirm] = useState(false)
  const path = vpn
    ? `/api/admin/outbound-vpns/${encodeURIComponent(vpn.id)}`
    : '/api/admin/outbound-vpns'

  const submit = async (event) => {
    event.preventDefault()
    setBusy(true)
    setError('')

    try {
      const saved = await api(path, {
        method: vpn ? 'PATCH' : 'POST',
        body: JSON.stringify({ name: name.trim(), config: config.trim() || undefined }),
      })
      setName(saved.name)
      setConfig('')
      onSave(saved)
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  const remove = async () => {
    setBusy(true)
    setError('')

    try {
      await api(path, { method: 'DELETE' })
      onDelete(vpn.id)
    } catch (err) {
      setError(err.message)
      setConfirm(false)
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      {error && <Notice status="danger">{error}</Notice>}
      <form className="modal-form" onSubmit={submit}>
        <label>
          {t('ui.name_spaced')}
          <Input value={name} onChange={(event) => setName(event.target.value)} required />
        </label>
        <label>
          {t('ui.outbound_vpn_config')}
          <TextArea
            value={config}
            onChange={(event) => setConfig(event.target.value)}
            placeholder={vpn ? t('map.vpn_keep_config') : '[Interface]'}
            rows={7}
            maxLength={16384}
            autoComplete="off"
            spellCheck={false}
            required={!vpn}
          />
          <small className="muted">{t('map.vpn_config_help')}</small>
        </label>
        <div className="map-context-actions">
          <Button type="submit" disabled={busy || !name.trim() || (!vpn && !config.trim())}>
            {t(vpn ? 'map.vpn_save' : 'map.vpn_create')}
          </Button>
          {vpn && (
            <Button
              type="button"
              className="danger"
              disabled={busy || inUse}
              onClick={() => setConfirm(true)}
            >
              {t('map.vpn_delete')}
            </Button>
          )}
        </div>
        {inUse && <small className="muted">{t('map.vpn_in_use')}</small>}
      </form>
      <ConfirmModal
        open={confirm}
        title={t('map.vpn_delete')}
        message={t('map.vpn_delete_confirm', { name: vpn?.name })}
        confirmLabel={t('ui.remove')}
        busy={busy}
        onClose={() => setConfirm(false)}
        onConfirm={remove}
      />
    </>
  )
}
