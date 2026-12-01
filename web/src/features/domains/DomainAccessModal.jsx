import React, { useState } from 'react'
import { t } from '../../i18n.jsx'
import { clientLabel } from '../../helpers.js'
import { Modal } from '../../layout.jsx'
import { Button } from '../../components/forms.jsx'
import { SelectionPicker } from '../../components/SelectionPicker.jsx'

export function DomainAccessModal({ domain, domains, clients, groups, busy, onClose, onSave }) {
  const [domainIDs, setDomainIDs] = useState(domain.access?.domain_ids || [])
  const [groupIDs, setGroupIDs] = useState(domain.access?.group_ids || [])
  const [clientIDs, setClientIDs] = useState(domain.access?.client_ids || [])
  const domainNames = new Map(domains.map(({ id, name }) => [id, name]))

  const submit = (event) => {
    event.preventDefault()
    onSave(domain, { domain_ids: domainIDs, group_ids: groupIDs, client_ids: clientIDs })
  }

  return (
    <Modal title={t('domain.access_title', { name: domain.name })} open onClose={onClose}>
      <form className="modal-form" onSubmit={submit}>
        <p className="muted">{t('domain.access_description')}</p>
        <SelectionPicker
          labelKey="ui.domains"
          options={domains
            .filter((other) => other.id !== domain.id)
            .map(({ id, name }) => ({ id, label: name }))}
          selectedIDs={domainIDs}
          onChange={setDomainIDs}
        />
        <SelectionPicker
          labelKey="ui.groups"
          options={groups
            .filter((group) => group.type === 'custom')
            .map(({ id, name }) => ({ id, label: name }))}
          selectedIDs={groupIDs}
          onChange={setGroupIDs}
        />
        <SelectionPicker
          labelKey="domain.access_devices"
          options={clients
            .filter((client) => client.domain_id !== domain.id)
            .map((client) => ({
              id: client.id,
              label: `${clientLabel(client)} (${domainNames.get(client.domain_id) || client.domain_id})`,
            }))}
          selectedIDs={clientIDs}
          onChange={setClientIDs}
        />
        <div className="modal-actions">
          <Button type="button" className="ghost" onClick={onClose}>
            {t('ui.cancel')}
          </Button>
          <Button disabled={busy}>{t(busy ? 'ui.saving' : 'ui.save_access')}</Button>
        </div>
      </form>
    </Modal>
  )
}
