import React, { useMemo } from 'react'
import { t } from '../../i18n.jsx'
import { encodeWireGuardQR } from './wireguardQR.js'

function renderQR(config) {
  try {
    const { size, data } = encodeWireGuardQR(config)
    const modules = []

    data.forEach((row, y) => {
      row.forEach((dark, x) => {
        if (dark) modules.push(`M${x} ${y}h1v1h-1z`)
      })
    })

    return { size, path: modules.join('') }
  } catch {
    return null
  }
}

export function WireGuardQR({ config }) {
  const qr = useMemo(() => renderQR(config), [config])

  if (!qr) return <p role="alert">{t('ui.wireguard_qr_unavailable')}</p>

  return (
    <div className="wireguard-qr">
      <p>{t('ui.wireguard_qr_instructions')}</p>
      <svg
        role="img"
        aria-label={t('ui.wireguard_qr_code')}
        className="wireguard-qr-image"
        viewBox={`0 0 ${qr.size} ${qr.size}`}
        shapeRendering="crispEdges"
      >
        <rect width={qr.size} height={qr.size} fill="#fff" />
        <path d={qr.path} fill="#000" />
      </svg>
      <p className="muted">{t('ui.wireguard_qr_private_key_warning')}</p>
    </div>
  )
}
