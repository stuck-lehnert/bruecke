import React, { useEffect, useState } from 'react'
import { api } from '../../api.js'
import { t, tr } from '../../i18n.jsx'
import { Modal } from '../../layout.jsx'
import { SelectField } from '../../select.jsx'
import { Button, Input, TextArea } from '../../components/forms.jsx'
import { ExpandableRow, Pill, PillList } from '../../components/details.jsx'
import { Notice } from '../../components/Notice.jsx'
import { WireGuardQR } from './WireGuardQR.jsx'

export function ManualEnrollment({ domains, onEnroll, initialDomain = '', onClose }) {
  const [hostname, setHostname] = useState('')
  const [domainID, setDomainID] = useState(initialDomain)
  const [result, setResult] = useState(null)
  const [copyState, setCopyState] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [configOpen, setConfigOpen] = useState(false)
  const [qrOpen, setQROpen] = useState(false)
  const [networkManagerDownloaded, setNetworkManagerDownloaded] = useState(false)

  useEffect(() => {
    if (!domains.some((domain) => domain.id === domainID)) setDomainID(domains[0]?.id || '')
  }, [domainID, domains])

  const enroll = async (event) => {
    event.preventDefault()
    if (busy) return

    setBusy(true)
    setError('')
    try {
      const data = await api('/api/admin/manual-enroll', {
        method: 'POST',
        body: JSON.stringify({ hostname, domain_id: domainID }),
      })
      setResult(data)
      if (data.client) onEnroll(data.client)
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  const copyConfig = async () => {
    if (!result?.config) return
    try {
      await navigator.clipboard.writeText(result.config)
      setCopyState('Copied')
    } catch {
      setCopyState('Clipboard unavailable')
    }
  }

  const downloadConfig = (config, name) => {
    if (!config) return
    const blob = new Blob([config], { type: 'text/plain' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `${name}.conf`
    link.click()
    URL.revokeObjectURL(url)
  }

  const downloadNetworkManagerConfig = () => {
    const name = /^[a-z0-9][a-z0-9.-]{0,14}$/.test(result.hostname) ? result.hostname : 'bruecke'
    downloadConfig(result.network_manager_config, name)
    setNetworkManagerDownloaded(true)
  }

  return (
    <Modal title={t('ui.issue_manual_config')} open onClose={() => !busy && onClose()}>
      {result ? (
        <>
          <ExpandableRow
            title={result.hostname}
            expanded={configOpen}
            onExpandedChange={setConfigOpen}
            meta={
              <PillList>
                <Pill>{result.address}</Pill>
              </PillList>
            }
            actions={
              <>
                <Button className="ghost" onClick={copyConfig}>
                  {t('ui.copy')}
                </Button>
                <Button
                  className="ghost"
                  onClick={() => downloadConfig(result.config, result.hostname || 'bruecke')}
                >
                  {t('ui.download_wireguard_config')}
                </Button>
                {result.network_manager_config && (
                  <Button className="ghost" onClick={downloadNetworkManagerConfig}>
                    {t('ui.download_network_manager_config')}
                  </Button>
                )}
                {result.config && (
                  <Button
                    className="ghost"
                    aria-expanded={qrOpen}
                    onClick={() => setQROpen(!qrOpen)}
                  >
                    {t('ui.show_qr_code')}
                  </Button>
                )}
              </>
            }
          >
            {copyState && <p className="copy-state">{tr(copyState)}</p>}
            {configOpen && (
              <div className="accordion-detail">
                <TextArea
                  className="config-output"
                  value={result.config || ''}
                  readOnly
                  rows={12}
                />
              </div>
            )}
          </ExpandableRow>
          {networkManagerDownloaded && (
            <Notice>
              {t('ui.network_manager_dns_priority_help')}{' '}
              <code>
                nmcli connection modify uuid PROFILE_UUID ipv4.dns-priority -2147483648
                ipv6.dns-priority -2147483648
              </code>
            </Notice>
          )}
          {qrOpen && <WireGuardQR config={result.config} />}
        </>
      ) : (
        <form className="modal-form" onSubmit={enroll} aria-busy={busy}>
          {error && <Notice status="danger">{error}</Notice>}
          <label>
            {t('ui.computer_hostname')}
            <Input
              value={hostname}
              onChange={(event) => setHostname(event.target.value)}
              placeholder={t('ui.pc1_example_com')}
              disabled={busy}
              required
              autoFocus
            />
          </label>
          <SelectField
            label={t('ui.domain_spaced')}
            value={domainID}
            onChange={(value) => !busy && setDomainID(value)}
            required
            options={domains.map((domain) => ({ value: domain.id, label: domain.name }))}
          />
          <div className="modal-actions">
            <Button type="button" className="ghost" disabled={busy} onClick={onClose}>
              {t('ui.cancel')}
            </Button>
            <Button disabled={busy || !hostname.trim() || !domainID}>
              {t(busy ? 'ui.issuing' : 'ui.issue_config')}
            </Button>
          </div>
        </form>
      )}
    </Modal>
  )
}
