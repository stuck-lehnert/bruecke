import React, { useState } from 'react'
import { t } from '../../i18n.jsx'
import { splitSubnetText } from '../../helpers.js'
import { Modal } from '../../layout.jsx'
import { Button, Input, TextArea } from '../../components/forms.jsx'

export function RemoteSubnetEditModal({ subnet, busy, onClose, onSave }) {
  const [name, setName] = useState(subnet.name)
  const [subnetText, setSubnetText] = useState((subnet.subnets || []).join(', '))

  const submit = (event) => {
    event.preventDefault()
    onSave(subnet, {
      name,
      subnets: splitSubnetText(subnetText),
    })
  }

  return (
    <Modal title={t('ui.edit_named', { name: subnet.name })} open onClose={onClose}>
      <form className="modal-form" onSubmit={submit}>
        <Input
          value={name}
          onChange={(event) => setName(event.target.value)}
          placeholder={t('ui.name')}
          required
        />
        <TextArea
          value={subnetText}
          onChange={(event) => setSubnetText(event.target.value)}
          placeholder={t('ui.remote_cidrs')}
          rows={3}
          required
        />
        <div className="modal-actions">
          <Button type="button" className="ghost" onClick={onClose}>
            {t('ui.cancel')}
          </Button>
          <Button disabled={busy}>{t(busy ? 'ui.saving' : 'map.save_changes')}</Button>
        </div>
      </form>
    </Modal>
  )
}
