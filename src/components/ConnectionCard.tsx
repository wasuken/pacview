import { useContext, useId } from 'react'
import { formatEndpoint } from '../parse/tcpdump'
import type { Connection, Finding, TcpLifecycle } from '../rules/types'
import { layoutSequence } from '../render/layout'
import { connectionCardId } from '../summary'
import { DataScaleContext, SequenceDiagram } from './SequenceDiagram'
import { StatusBadge } from './StatusBadge'

const endingLabels: Record<TcpLifecycle['ending'], string> = {
  fin: '正常終了(FIN)',
  rst: 'RSTで終了',
  none: '終了なし',
}

export function ConnectionCard({ connection }: { connection: Connection | Finding }) {
  const titleId = useId()
  const layout = layoutSequence(connection, useContext(DataScaleContext))
  const client = formatEndpoint(connection.client)
  const server = formatEndpoint(connection.server)
  const lifecycle = 'lifecycle' in connection ? connection.lifecycle : undefined

  return (
    <article id={connectionCardId(connection)} className="connection-card" aria-labelledby={titleId}>
      <header className="connection-header">
        <h3 id={titleId}>
          <span>{client}</span><span>↔</span><span>{server}</span>
        </h3>
        <div className="connection-status">
          <StatusBadge status={connection.status} />
          {lifecycle?.midstream && <span className="status-badge status-badge--incomplete">途中から</span>}
        </div>
      </header>
      {lifecycle && (
        <p className="connection-summary">
          <span>{endingLabels[lifecycle.ending]}</span>
          <span>{`ACK ×${lifecycle.ackCount}`}</span>
          <span>{`継続 ${layout.duration}`}</span>
          {layout.rtt && <span>{`RTT ${layout.rtt}`}</span>}
        </p>
      )}
      <SequenceDiagram connection={connection} layout={layout} />
    </article>
  )
}
