import React, { useId, useState } from 'react'
import { t } from '../../i18n.jsx'
import { MapIcon, nodeTitle } from './TopologyCanvas.jsx'
import { changeConnection } from './connections.js'
import { searchTopology } from './topology.js'

export function MapSearch({ nodes, onSelect }) {
  const [query, setQuery] = useState('')
  const [open, setOpen] = useState(false)
  const [active, setActive] = useState(0)
  const id = useId()
  const results = searchTopology(nodes, query).slice(0, 10)
  const visible = open && Boolean(query.trim())
  const choose = (node) => {
    onSelect(node.key)
    setQuery('')
    setOpen(false)
  }

  const keyDown = (event) => {
    if (event.key === 'Escape') {
      setOpen(false)
    } else if (results.length && ['ArrowDown', 'ArrowUp'].includes(event.key)) {
      event.preventDefault()
      setOpen(true)
      const direction = event.key === 'ArrowDown' ? 1 : -1
      setActive((current) => (current + direction + results.length) % results.length)
    } else if (event.key === 'Enter' && visible && results.length) {
      event.preventDefault()
      choose(results[active] || results[0])
    }
  }

  return (
    <div className="map-search">
      <MapIcon name="search" />
      <input
        role="combobox"
        type="search"
        aria-label={t('map.search')}
        aria-expanded={visible}
        aria-controls={visible ? id : undefined}
        aria-activedescendant={visible && results[active] ? `${id}-${active}` : undefined}
        placeholder={t('map.search')}
        value={query}
        onChange={(event) => {
          setQuery(event.target.value)
          setActive(0)
          setOpen(true)
        }}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        onKeyDown={keyDown}
      />
      {visible && (
        <div className="map-search-results" onMouseDown={(event) => event.preventDefault()}>
          <ul id={id} role="listbox" aria-label={t('map.search')}>
            {results.map((node, index) => (
              <li
                key={node.key}
                id={`${id}-${index}`}
                role="option"
                aria-selected={index === active}
                onClick={() => choose(node)}
              >
                <MapIcon name={node.kind} />
                <strong>{nodeTitle(node)}</strong>
                <small>{node.entry.domain_name || t(`map.kind_${node.kind}`)}</small>
              </li>
            ))}
          </ul>
          {!results.length && <p role="status">{t('map.no_results')}</p>}
        </div>
      )}
    </div>
  )
}

export function MapInspector({
  title,
  node,
  map,
  focusedEdge,
  onClose,
  onSelect,
  onDisconnect,
  children,
}) {
  const id = useId()
  const connections = node
    ? map.edges.filter(({ from, to }) => from === node.key || to === node.key)
    : []

  return (
    <aside className="map-inspector" aria-labelledby={id}>
      <div className="map-inspector-header">
        <span className="map-inspector-icon">
          <MapIcon name={node?.kind || 'map'} />
        </span>
        <div>
          <div className="map-eyebrow">
            {node ? t(`map.kind_${node.kind}`) : t('map.workspace')}
          </div>
          <h2 id={id}>{title}</h2>
        </div>
        <button type="button" className="map-close" onClick={onClose} aria-label={t('ui.close')}>
          <MapIcon name="close" />
        </button>
      </div>
      <div className="map-inspector-body">
        {children}
        {connections.length > 0 && (
          <section className="map-relationships" aria-label={t('map.connections')}>
            <h3>{t('map.connections')}</h3>
            <ul>
              {connections.map((edge) => {
                const incoming = edge.to === node.key
                const other = map.nodes.get(incoming ? edge.from : edge.to)
                const description =
                  edge.kind === 'egress'
                    ? 'ui.outbound_vpn'
                    : edge.kind === 'membership'
                      ? incoming
                        ? 'map.member'
                        : 'map.member_of'
                      : incoming
                        ? 'map.access_from'
                        : 'map.access_to'

                return (
                  <li key={edge.key} className="map-connection-row">
                    <button
                      type="button"
                      className={edge.key === focusedEdge?.key ? 'is-highlighted' : ''}
                      onClick={() => onSelect(other.key, true)}
                    >
                      <MapIcon name={other.kind} />
                      <span>
                        <strong>{nodeTitle(other)}</strong>
                        <small>
                          {t(description)}
                          {edge.inactive ? ` · ${t('ui.disabled')}` : ''}
                        </small>
                      </span>
                      <MapIcon name="arrow" />
                    </button>
                    {changeConnection(map.nodes.get(edge.from), map.nodes.get(edge.to), true) && (
                      <button
                        type="button"
                        className="map-disconnect"
                        title={t('map.connection_remove')}
                        aria-label={t('map.connection_remove_named', { name: nodeTitle(other) })}
                        onClick={() => onDisconnect(edge)}
                      >
                        <MapIcon name="close" />
                      </button>
                    )}
                  </li>
                )
              })}
            </ul>
          </section>
        )}
      </div>
    </aside>
  )
}
