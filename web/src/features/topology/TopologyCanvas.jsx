import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { t } from '../../i18n.jsx'
import { ActionMenu } from '../../components/ActionMenu.jsx'
import {
  connectionArrow,
  connectionInputSide,
  connectionPath,
  fitView,
  focusView,
  peerDisabled,
  zoomAt,
} from './topology.js'
import { changeConnection } from './connections.js'

const { size: arrowSize, shaftOverlap } = connectionArrow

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
  return node.label
}

function nodeSubtitle(node) {
  const { entry, kind } = node
  if (kind === 'domain') return entry.wg_cidr || entry.search_domain || 'WireGuard'
  if (kind === 'peer')
    return [entry.type === 'ssh' ? 'SSH' : 'WireGuard', entry.ip].filter(Boolean).join(' · ')
  if (kind === 'remote')
    return [entry.subnets?.[0], entry.config_type?.toUpperCase()].filter(Boolean).join(' · ')
  if (kind === 'egress')
    return ['WireGuard', entry.ipv4 && 'IPv4', entry.ipv6 && 'IPv6'].filter(Boolean).join(' · ')
  return t(entry.built_in ? 'map.built_in_group' : 'map.group_members', {
    count: entry.client_ids?.length || 0,
  })
}

function useCamera() {
  const [view, setView] = useState({ x: 0, y: 0, scale: 1 })
  const current = useRef(view)
  const frame = useRef(0)
  const stop = useCallback(() => cancelAnimationFrame(frame.current), [])

  useEffect(() => stop, [stop])

  const move = useCallback(
    (target, animate = false) => {
      stop()
      const start = current.current
      const end = typeof target === 'function' ? target(start) : target
      if (end === start) return

      const show = (next) => {
        current.current = next
        setView(next)
      }

      if (!animate || window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
        show(end)
        return
      }

      const started = performance.now()
      const step = (now) => {
        const progress = Math.min(1, (now - started) / 240)
        const eased = 1 - (1 - progress) ** 3
        show({
          x: start.x + (end.x - start.x) * eased,
          y: start.y + (end.y - start.y) * eased,
          scale: start.scale + (end.scale - start.scale) * eased,
        })
        if (progress < 1) frame.current = requestAnimationFrame(step)
      }

      frame.current = requestAnimationFrame(step)
    },
    [stop],
  )

  return { view, current, move, stop }
}

export function TopologyCanvas({
  map,
  ready,
  selected,
  focusedEdge,
  onSelect,
  onEdge,
  onRemoveEdge,
  onClearSelection,
  nodeActions = () => [],
  connectionBusy,
  centerRequest,
  onExpand,
  onCreate,
  onConnect,
}) {
  const viewport = useRef(null)
  const gesture = useRef(null)
  const skipClick = useRef(false)
  const initialFit = useRef(false)
  const handledCenter = useRef(null)
  const { view, current: camera, move, stop } = useCamera()
  const [dragging, setDragging] = useState(false)
  const [connection, setConnection] = useState(null)
  const wireGesture = useRef(null)
  const source = map.visible.get(connection?.from)
  const activeEdge = map.edges.find(
    ({ key, from, to }) => key === focusedEdge && map.visible.has(from) && map.visible.has(to),
  )
  const removableEdge =
    activeEdge &&
    changeConnection(map.nodes.get(activeEdge.from), map.nodes.get(activeEdge.to), true)

  const removeActiveEdge = () => {
    if (!removableEdge || connectionBusy) return

    viewport.current.focus({ preventScroll: true })
    onRemoveEdge?.(activeEdge)
  }

  const canConnect = (from, to) => Boolean(changeConnection(from, to))
  const finishConnection = (from, to) => {
    setConnection(null)
    if (canConnect(map.nodes.get(from), map.nodes.get(to))) onConnect(from, to)
  }

  const beginWire = (event, from) => {
    if (event.button !== 0 || !event.isPrimary) return

    event.stopPropagation()
    stop()
    wireGesture.current = {
      from,
      id: event.pointerId,
      x: event.clientX,
      y: event.clientY,
      moved: false,
      wasSelected: source?.key === from,
    }
    viewport.current.setPointerCapture(event.pointerId)
    setConnection({ from })
  }

  const wireTarget = (event, from) => {
    const key = document.elementFromPoint(event.clientX, event.clientY)?.closest('[data-node-key]')
      ?.dataset.nodeKey
    const target = map.visible.get(key)
    return canConnect(map.nodes.get(from), target) ? target : null
  }

  const updateWire = (event) => {
    const drag = wireGesture.current
    if (!drag || drag.id !== event.pointerId) return false
    if (!drag.moved && Math.hypot(event.clientX - drag.x, event.clientY - drag.y) < 5) return true

    drag.moved = true
    const target = wireTarget(event, drag.from)
    const rect = viewport.current.getBoundingClientRect()
    const { x, y, scale } = camera.current
    setConnection({
      from: drag.from,
      to: target?.key,
      x: (event.clientX - rect.left - x) / scale,
      y: (event.clientY - rect.top - y) / scale,
    })
    return true
  }

  const fit = (animate = true) => {
    if (map.bounds && viewport.current) {
      const { clientWidth, clientHeight } = viewport.current
      move(fitView(map.bounds, clientWidth, clientHeight), animate)
    }
  }

  useLayoutEffect(() => {
    if (ready && !initialFit.current && map.bounds) {
      initialFit.current = true
      fit(false)
    }
  }, [ready, map.bounds])

  useEffect(() => {
    if (!centerRequest || handledCenter.current === centerRequest) return
    const node = map.visible.get(centerRequest.key)
    if (!node) return

    handledCenter.current = centerRequest
    const { clientWidth, clientHeight } = viewport.current
    move(
      (current) => focusView(current, node, clientWidth, clientHeight, centerRequest.revealOnly),
      true,
    )
  }, [centerRequest, map.visible, move])

  useEffect(() => {
    const element = viewport.current
    const wheel = (event) => {
      event.preventDefault()
      const { left, top } = element.getBoundingClientRect()
      const delta =
        event.deltaY *
        (event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? element.clientHeight : 1)
      move((current) =>
        zoomAt(current, Math.exp(-delta * 0.002), event.clientX - left, event.clientY - top),
      )
    }

    element.addEventListener('wheel', wheel, { passive: false })
    return () => element.removeEventListener('wheel', wheel)
  }, [move])

  const zoom = (factor) => {
    const { clientWidth, clientHeight } = viewport.current
    move((current) => zoomAt(current, factor, clientWidth / 2, clientHeight / 2), true)
  }

  const startPan = (event) => {
    if (event.button !== 0 || !event.isPrimary) return
    skipClick.current = false
    if (event.target.closest('button, [data-grant], .map-empty')) return
    setConnection(null)
    stop()
    gesture.current = {
      id: event.pointerId,
      x: event.clientX,
      y: event.clientY,
      view: camera.current,
    }
    event.currentTarget.setPointerCapture(event.pointerId)
  }

  const pan = (event) => {
    if (updateWire(event)) return

    const start = gesture.current
    if (!start || event.pointerId !== start.id) return
    const dx = event.clientX - start.x
    const dy = event.clientY - start.y
    if (!skipClick.current && Math.hypot(dx, dy) < 4) return
    skipClick.current = true
    setDragging(true)
    move({ ...start.view, x: start.view.x + dx, y: start.view.y + dy })
  }

  const stopPan = () => {
    gesture.current = null
    setDragging(false)
  }

  const endPointer = (event) => {
    stopPan()
    const drag = wireGesture.current
    if (!drag || drag.id !== event.pointerId) return

    wireGesture.current = null
    if (event.type !== 'pointerup') setConnection(null)
    else if (drag.moved) finishConnection(drag.from, wireTarget(event, drag.from)?.key)
    else if (drag.wasSelected) setConnection(null)
  }

  const keyboard = (event) => {
    if (event.key === 'Escape' && source) {
      const pointer = wireGesture.current?.id
      if (pointer != null && viewport.current.hasPointerCapture(pointer)) {
        viewport.current.releasePointerCapture(pointer)
      }
      wireGesture.current = null
      setConnection(null)
      event.preventDefault()
      return
    }
    const edgeHasFocus = Boolean(activeEdge) && event.target.dataset?.edgeKey === activeEdge.key
    const mapHasFocus = event.target === event.currentTarget || edgeHasFocus

    if (
      event.key === 'Delete' &&
      mapHasFocus &&
      !source &&
      removableEdge &&
      onRemoveEdge &&
      !event.repeat &&
      !event.defaultPrevented &&
      !event.isComposing &&
      !event.altKey &&
      !event.ctrlKey &&
      !event.metaKey &&
      !event.shiftKey
    ) {
      event.preventDefault()
      removeActiveEdge()
      return
    }
    if (event.key === 'Escape' && mapHasFocus && onClearSelection) {
      viewport.current.focus({ preventScroll: true })
      onClearSelection()
      return
    }
    if (event.target !== event.currentTarget) return
    const offset = {
      ArrowLeft: [72, 0],
      ArrowRight: [-72, 0],
      ArrowUp: [0, 72],
      ArrowDown: [0, -72],
    }[event.key]
    if (offset)
      move((current) => ({ ...current, x: current.x + offset[0], y: current.y + offset[1] }))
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
        onClick={(event) => {
          if (
            !skipClick.current &&
            !event.target.closest('button, [data-grant], .map-node, .map-empty')
          ) {
            onClearSelection?.()
          }
        }}
        onPointerDown={startPan}
        onPointerMove={pan}
        onPointerUp={endPointer}
        onPointerCancel={endPointer}
        onLostPointerCapture={endPointer}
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
            {map.columns.map(({ kind, x, y, width, height }) => (
              <div key={kind} className="map-column" style={{ left: x, top: y, width, height }}>
                <span>{t(`map.column_${kind}`)}</span>
              </div>
            ))}
            {map.clusters.map(({ key, x, y, width, height }) => (
              <div key={key} className="map-cluster" style={{ left: x, top: y, width, height }} />
            ))}
            <svg className="map-connections" aria-label={t('map.connections')}>
              <defs>
                {['grant', 'inactive', 'egress', 'membership'].map((kind) => (
                  <marker
                    id={`map-arrow-${kind}`}
                    key={kind}
                    viewBox={`0 0 ${arrowSize} ${arrowSize}`}
                    refX={shaftOverlap}
                    refY={arrowSize / 2}
                    markerWidth={arrowSize}
                    markerHeight={arrowSize}
                    markerUnits="userSpaceOnUse"
                    orient="auto"
                  >
                    <path
                      className={`map-arrow map-arrow-${kind}`}
                      d={`M 0 0 ${arrowSize} ${arrowSize / 2} 0 ${arrowSize} Z`}
                    />
                  </marker>
                ))}
              </defs>
              {map.edges.map((edge, index) => {
                const { from, to, kind, key, inactive, inputOffset } = edge
                const start = map.visible.get(from)
                const end = map.visible.get(to)
                if (!start || !end) return null
                const highlighted = focusedEdge
                  ? focusedEdge === key
                  : from === selected || to === selected
                const d = connectionPath(start, end, index, { inputOffset })
                const shaft = connectionPath(start, end, index, { inputOffset, withArrow: true })
                const appearance = inactive ? 'inactive' : kind

                return (
                  <g
                    key={key}
                    className={`map-link ${appearance}${highlighted ? ' is-highlighted' : selected ? ' is-dimmed' : ''}`}
                  >
                    <path
                      d={shaft}
                      aria-hidden="true"
                      style={{ '--map-link-path': `path('${shaft}')` }}
                      markerEnd={`url(#map-arrow-${appearance})`}
                    />
                    <path
                      data-grant=""
                      data-edge-key={key}
                      className="map-link-hit"
                      d={d}
                      style={{ '--map-link-path': `path('${d}')` }}
                      role="button"
                      tabIndex={0}
                      aria-label={`${nodeTitle(start)} → ${nodeTitle(end)}`}
                      aria-pressed={focusedEdge === key}
                      aria-keyshortcuts={
                        focusedEdge === key && removableEdge ? 'Delete' : undefined
                      }
                      onClick={(event) => {
                        setConnection(null)
                        event.currentTarget.focus({ preventScroll: true })
                        onEdge(edge)
                      }}
                      onKeyDown={(event) => {
                        if (event.key !== 'Enter' && event.key !== ' ') return

                        event.preventDefault()
                        setConnection(null)
                        onEdge(edge)
                      }}
                    >
                      <title>{`${nodeTitle(start)} → ${nodeTitle(end)}`}</title>
                    </path>
                  </g>
                )
              })}
              {source && connection.x != null && (
                <path
                  className="map-wire-preview"
                  d={
                    map.visible.has(connection.to)
                      ? connectionPath(source, map.visible.get(connection.to), map.edges.length)
                      : `M ${source.x + source.width} ${source.y + source.height / 2} C ${source.x + source.width + 62} ${source.y + source.height / 2}, ${connection.x - 62} ${connection.y}, ${connection.x} ${connection.y}`
                  }
                />
              )}
            </svg>
            {[...map.visible.values()].map((node) => {
              const { key, kind, entry, x, y, width, height } = node
              const output = kind === 'domain' || kind === 'group' || kind === 'peer'
              const validTarget = canConnect(source, node)
              const status =
                kind === 'peer'
                  ? peerDisabled(entry)
                    ? 'disabled'
                    : entry.connected
                      ? 'connected'
                      : 'offline'
                  : null

              const actions = source ? [] : nodeActions(node)

              return (
                <div
                  key={key}
                  data-node-key={key}
                  className={`map-node map-node-${kind}${key === selected ? ' is-selected' : ''}${selected && !related.has(key) ? ' is-muted' : ''}${validTarget ? ' is-connectable' : ''}${connection?.to === key ? ' is-wire-target' : ''}`}
                  style={{ left: x, top: y, width, height }}
                >
                  <button
                    type="button"
                    className="map-node-main"
                    aria-pressed={key === selected}
                    aria-label={`${t(`map.kind_${kind}`)}: ${nodeTitle(node)}${status ? ` (${t(`ui.${status}`)})` : ''}`}
                    title={nodeTitle(node)}
                    onClick={() => {
                      if (source && validTarget) finishConnection(source.key, key)
                      else {
                        setConnection(null)
                        onSelect(key)
                      }
                    }}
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
                  {actions.length > 0 && (
                    <div className="map-node-actions">
                      <ActionMenu
                        label={t('ui.actions_for', { name: nodeTitle(node) })}
                        items={actions}
                        popoverClassName="map-menu-popover"
                      />
                    </div>
                  )}
                  {output && (
                    <button
                      type="button"
                      className="map-port map-port-out"
                      aria-label={t('map.connect_from', { name: nodeTitle(node) })}
                      aria-pressed={source?.key === key}
                      title={t('map.connect_from', { name: nodeTitle(node) })}
                      onPointerDown={(event) => beginWire(event, key)}
                      onClick={(event) => {
                        if (event.detail === 0)
                          setConnection(source?.key === key ? null : { from: key })
                      }}
                    />
                  )}
                  {validTarget && (
                    <span
                      className={`map-port map-port-in ${connectionInputSide(source, node)}`}
                      aria-hidden="true"
                    />
                  )}
                  {kind === 'domain' && node.extraCount > 0 && (
                    <button
                      type="button"
                      className="map-node-footer"
                      aria-expanded={node.expanded}
                      onClick={() => onExpand(entry.id)}
                    >
                      <span>{t('map.devices_count', { count: node.members.length })}</span>
                      <span>
                        {t(node.expanded ? 'map.collapse_devices' : 'map.show_devices')}{' '}
                        {node.expanded ? '▴' : '▾'}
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
        {removableEdge && !source && onRemoveEdge && (
          <div className="map-edge-actions">
            <span>
              {map.nodes.get(activeEdge.from).label} → {map.nodes.get(activeEdge.to).label}
            </span>
            <button type="button" disabled={connectionBusy} onClick={removeActiveEdge}>
              {t(
                activeEdge.kind === 'membership'
                  ? 'map.connection_remove_member'
                  : 'map.connection_remove',
              )}{' '}
              <kbd>{t('map.delete_key')}</kbd>
            </button>
          </div>
        )}
        {source && (
          <div className="map-wire-hint" role="status">
            {t('map.connect_hint', { name: nodeTitle(source) })}
          </div>
        )}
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
          <span>
            <i className="membership" />
            {t('map.membership')}
          </span>
          <span className="sr-only">
            {t('map.keyboard_help')} {t('map.connect_help')}
          </span>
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
          <button
            type="button"
            aria-label={t('map.fit')}
            title={t('map.fit')}
            onClick={() => fit()}
          >
            <MapIcon name="fit" />
          </button>
        </div>
      </div>
    </div>
  )
}
