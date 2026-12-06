import { useId } from 'react'
import { formatEndpoint } from '../parse/tcpdump'
import type { Connection } from '../rules/types'
import { SequenceDiagram } from './SequenceDiagram'
import { StatusBadge } from './StatusBadge'

export function ConnectionCard({ connection }: { connection: Connection }) {
  const titleId = useId()
  const client = formatEndpoint(connection.client)
  const server = formatEndpoint(connection.server)

  return (
    <article className="connection-card" aria-labelledby={titleId}>
      <header className="connection-header">
        <h3 id={titleId}>
          <span>{client}</span><span>↔</span><span>{server}</span>
        </h3>
        <StatusBadge status={connection.status} />
      </header>
      <SequenceDiagram connection={connection} />
    </article>
  )
}
