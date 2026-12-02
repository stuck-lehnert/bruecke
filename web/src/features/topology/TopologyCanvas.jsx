import React, { useEffect, useRef, useState } from 'react'
import { t } from '../../i18n.jsx'
import { connectionPath, fitView, peerDisabled, zoomAt } from './topology.js'

const icons = {
  domain: (
    <>
      <path d="M12 3 4 6v5c0 5 3.5 8.5 8 10 4.5-1.5 8-5 8-10V6z" />
      <path d="M8 12h8m-4-4v8" />
    </>
  ),
  peer: (
    <>
      <rect x="3" y="4" width="18" height="12" rx="2" />
      <path d="M8 20h8m-4-4v4" />
    </>
  ),
  group: (
    <>
      <circle cx="9" cy="8" r="3" />
      <path d="M3 19v-2a4 4 0 0 1 4-4h4a4 4 0 0 1 4 4v2m1-14a3 3 0 0 1 0 6m5 8v-2a4 4 0 0 0-3-4" />
    </>
  ),
  remote: (
    <>
      <rect x="3" y="4" width="18" height="7" rx="2" />
      <rect x="3" y="13" width="18" height="7" rx="2" />
      <path d="M7 7.5h1m-1 9h1" />
    </>
  ),
  egress: (
    <>
      <circle cx="12" cy="12" r="9" />
      <ellipse cx="12" cy="12" rx="4" ry="9" />
      <path d="M3 12h18" />
    </>
  ),
  search: (
    <>
      <circle cx="10.5" cy="10.5" r="5.5" />
      <path d="m15 15 4 4" />
    </>
  ),
  fit: <path d="M4 9V4h5m6 0h5v5m0 6v5h-5m-6 0H4v-5" />,
  arrow: <path d="M4 12h15m-5-5 5 5-5 5" />,
  close: <path d="m6 6 12 12M18 6 6 18" />,
  map: (
    <>
      <rect x="3" y="3" width="6" height="6" rx="1" />
      <rect x="15" y="15" width="6" height="6" rx="1" />
      <path d="M6 9v9h9m3-3V6H9" />
    </>
  ),
  plus: <path d="M12 5v14M5 12h14" />,
  minus: <path d="M5 12h14" />,
}

export function MapIcon({ name }) {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.65"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      {icons[name]}
    </svg>
  )
}

export function nodeTitle(node) {
  return node.kind === 'egress' ? t('ui.outbound_vpn') : node.label
}

function nodeSubtitle(node) {
  const { entry, kind } = node
  if (kind === 'domain') return entry.wg_cidr || entry.search_domain || 'WireGuard'
  if (kind === 'peer')
    return [entry.type === 'ssh' ? 'SSH' : 'WireGuard', entry.ip].filter(Boolean).join(' · ')
  if (kind === 'remote')
    return [entry.subnets?.[0], entry.config_type?.toUpperCase()].filter(Boolean).join(' · ')
  if (kind === 'egress') return entry.name
  return t(entry.built_in ? 'map.built_in_group' : 'map.group_members', {
    count: entry.client_ids?.length || 0,
  })
}

export function TopologyCanvas({
  map,
  ready,
  selected,
  focusedEdge,
  onSelect,
  onEdge,
  centerRequest,
  onExpand,
  onCreate,
  expandedDomain,
}) {
  const viewport = useRef(null)
  const gesture = useRef(null)
  const skipClick = useRef(false)
  const initialFit = useRef(false)
  const handledCenter = useRef(null)
  const [view, setView] = useState({ x: 0, y: 0, scale: 1 })
  const [dragging, setDragging] = useState(false)

  const fit = () => {
    if (map.bounds && viewport.current) {
      const { clientWidth, clientHeight } = viewport.current
      setView(fitView(map.bounds, clientWidth, clientHeight))
    }
  }

  useEffect(() => {
    if (ready && !initialFit.current && map.bounds) {
      initialFit.current = true
      fit()
    }
  }, [ready, map.bounds])

  useEffect(() => {
    if (!centerRequest || handledCenter.current === centerRequest) return
    const node = map.visible.get(centerRequest.key)
    if (!node) return

    handledCenter.current = centerRequest
    const { clientWidth, clientHeight } = viewport.current
    setView((current) => {
      if (centerRequest.revealOnly) {
        const left = current.x + node.x * current.scale
        const top = current.y + node.y * current.scale
        const right = left + node.width * current.scale
        const bottom = top + node.height * current.scale
        if (left >= 8 && top >= 8 && right <= clientWidth - 8 && bottom <= clientHeight - 8) {
          return current
        }
      }

      const desiredScale = centerRequest.revealOnly ? current.scale : Math.max(current.scale, 0.9)
      const scale = Math.min(desiredScale, (clientWidth - 24) / node.width, 1.6)
      return {
        x: clientWidth / 2 - (node.x + node.width / 2) * scale,
        y: clientHeight / 2 - (node.y + node.height / 2) * scale,
        scale,
      }
    })
  }, [centerRequest, map.visible])

  useEffect(() => {
    const element = viewport.current
    const wheel = (event) => {
      event.preventDefault()
      const { left, top } = element.getBoundingClientRect()
      const delta =
        event.deltaY *
        (event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? element.clientHeight : 1)
      setView((current) =>
        zoomAt(current, Math.exp(-delta * 0.002), event.clientX - left, event.clientY - top),
      )
    }

    element.addEventListener('wheel', wheel, { passive: false })
    return () => element.removeEventListener('wheel', wheel)
  }, [])

  const zoom = (factor) => {
    const { clientWidth, clientHeight } = viewport.current
    setView((current) => zoomAt(current, factor, clientWidth / 2, clientHeight / 2))
  }

  const startPan = (event) => {
    if (event.button !== 0 || !event.isPrimary) return
    skipClick.current = false
    if (event.target.closest('button, [data-grant], .map-empty')) return
    gesture.current = { id: event.pointerId, x: event.clientX, y: event.clientY, view }
    event.currentTarget.setPointerCapture(event.pointerId)
  }

  const pan = (event) => {
    const start = gesture.current
    if (!start || event.pointerId !== start.id) return
    const dx = event.clientX - start.x
    const dy = event.clientY - start.y
    if (!skipClick.current && Math.hypot(dx, dy) < 4) return
    skipClick.current = true
    setDragging(true)
    setView({ ...start.view, x: start.view.x + dx, y: start.view.y + dy })
  }

  const stopPan = () => {
    gesture.current = null
    setDragging(false)
  }

  const keyboard = (event) => {
    if (event.target !== event.currentTarget) return
    const offset = {
      ArrowLeft: [72, 0],
      ArrowRight: [-72, 0],
      ArrowUp: [0, 72],
      ArrowDown: [0, -72],
    }[event.key]
    if (offset)
      setView((current) => ({ ...current, x: current.x + offset[0], y: current.y + offset[1] }))
    else if (event.key === '+' || event.key === '=') zoom(1.25)
    else if (event.key === '-') zoom(0.8)
    else if (event.key === '0') fit()
    else return
    event.preventDefault()
  }

  const related = new Set([selected])
  for (const edge of map.edges) {
    if (edge.from === selected || edge.to === selected) {
      related.add(edge.from)
      related.add(edge.to)
    }
  }

  return (
    <div className="map-stage">
      <div
        ref={viewport}
        className={`map-viewport${dragging ? ' is-panning' : ''}`}
        tabIndex={0}
        role="region"
        aria-label={t('map.title')}
        aria-describedby="map-controls-help"
        onKeyDown={keyboard}
        onPointerDown={startPan}
        onPointerMove={pan}
        onPointerUp={stopPan}
        onPointerCancel={stopPan}
        onLostPointerCapture={stopPan}
        style={{
          backgroundPosition: `${view.x}px ${view.y}px`,
          backgroundSize: `${24 * view.scale}px ${24 * view.scale}px`,
        }}
      >
        {map.bounds ? (
          <div
            className="map-plane"
            style={{ transform: `translate(${view.x}px, ${view.y}px) scale(${view.scale})` }}
          >
            {map.columns.map(({ kind, x }) => (
              <div key={kind} className="map-column" style={{ left: x, top: 24 }}>
                {t(`map.column_${kind}`)}
              </div>
            ))}
            {map.clusters.map(({ key, x, y, width, height }) => (
              <div key={key} className="map-cluster" style={{ left: x, top: y, width, height }} />
            ))}
            <svg className="map-connections" aria-hidden="true">
              <defs>
                {['grant', 'inactive', 'egress'].map((kind) => (
                  <marker
                    id={`map-arrow-${kind}`}
                    key={kind}
                    viewBox="0 0 10 10"
                    refX="9"
                    refY="5"
                    markerWidth="5"
                    markerHeight="5"
                    orient="auto-start-reverse"
                  >
                    <path className={`map-arrow map-arrow-${kind}`} d="M0 0 10 5 0 10z" />
                  </marker>
                ))}
              </defs>
              {map.edges.map((edge, index) => {
                const { from, to, kind, key, inactive } = edge
                const start = map.visible.get(from)
                const end = map.visible.get(to)
                if (!start || !end) return null
                const highlighted = focusedEdge
                  ? focusedEdge === key
                  : from === selected || to === selected
                const d = connectionPath(start, end, index)
                const appearance = inactive ? 'inactive' : kind

                return (
                  <g
                    key={key}
                    className={`map-link ${appearance}${highlighted ? ' is-highlighted' : selected ? ' is-dimmed' : ''}`}
                  >
                    <path d={d} markerEnd={`url(#map-arrow-${appearance})`} />
                    <path data-grant="" className="map-link-hit" d={d} onClick={() => onEdge(edge)}>
                      <title>{`${nodeTitle(start)} → ${nodeTitle(end)}`}</title>
                    </path>
                  </g>
                )
              })}
            </svg>
            {[...map.visible.values()].map((node) => {
              const { key, kind, entry, x, y, width, height } = node
              const status =
                kind === 'peer'
                  ? peerDisabled(entry)
                    ? 'disabled'
                    : entry.connected
                      ? 'connected'
                      : 'offline'
                  : null

              return (
                <div
                  key={key}
                  className={`map-node map-node-${kind}${key === selected ? ' is-selected' : ''}${selected && !related.has(key) ? ' is-muted' : ''}`}
                  style={{ left: x, top: y, width, height }}
                >
                  <button
                    type="button"
                    className="map-node-main"
                    aria-pressed={key === selected}
                    aria-label={`${t(`map.kind_${kind}`)}: ${nodeTitle(node)}${status ? ` (${t(`ui.${status}`)})` : ''}`}
                    title={nodeTitle(node)}
                    onClick={() => onSelect(key)}
                  >
                    <span className="map-node-icon">
                      <MapIcon name={kind} />
                    </span>
                    <span className="map-node-content">
                      <strong>{nodeTitle(node)}</strong>
                      <span>{nodeSubtitle(node)}</span>
                    </span>
                    {status && (
                      <span className={`map-status ${status}`} title={t(`ui.${status}`)} />
                    )}
                    {kind === 'remote' && !entry.enabled && (
                      <span className="map-status disabled" title={t('ui.disabled')} />
                    )}
                  </button>
                  {kind === 'domain' && node.extraCount > 0 && (
                    <button
                      type="button"
                      className="map-node-footer"
                      aria-expanded={expandedDomain === entry.id}
                      onClick={() => onExpand(node)}
                    >
                      <span>{t('map.devices_count', { count: node.members.length })}</span>
                      <span>
                        {t(
                          expandedDomain === entry.id ? 'map.collapse_devices' : 'map.show_devices',
                        )}{' '}
                        {expandedDomain === entry.id ? '▴' : '▾'}
                      </span>
                    </button>
                  )}
                  {kind === 'domain' && node.extraCount === 0 && (
                    <div className="map-node-footer is-static">
                      {t('map.devices_count', { count: node.members.length })}
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        ) : (
          <div className="map-empty">
            <span className="map-empty-icon">
              <MapIcon name="map" />
            </span>
            <h2>{t(ready ? 'map.empty_title' : 'map.loading')}</h2>
            {ready && (
              <>
                <p>{t('map.empty_description')}</p>
                <button className="map-primary" onClick={onCreate}>
                  {t('ui.create_domain')}
                </button>
              </>
            )}
          </div>
        )}
      </div>
      <div className="map-bottom">
        <div className="map-legend" id="map-controls-help">
          <span>
            <i className="grant" />
            {t('map.grant')}
          </span>
          <span>
            <i className="inactive" />
            {t('map.inactive_grant')}
          </span>
          <span>
            <i className="egress" />
            {t('ui.outbound_vpn')}
          </span>
          <span className="sr-only">{t('map.keyboard_help')}</span>
        </div>
        <div className="map-zoom" aria-label={t('map.view_controls')}>
          <button
            type="button"
            aria-label={t('map.zoom_out')}
            title={t('map.zoom_out')}
            onClick={() => zoom(0.8)}
          >
            <MapIcon name="minus" />
          </button>
          <span>{Math.round(view.scale * 100)}%</span>
          <button
            type="button"
            aria-label={t('map.zoom_in')}
            title={t('map.zoom_in')}
            onClick={() => zoom(1.25)}
          >
            <MapIcon name="plus" />
          </button>
          <button type="button" aria-label={t('map.fit')} title={t('map.fit')} onClick={fit}>
            <MapIcon name="fit" />
          </button>
        </div>
      </div>
    </div>
  )
}
