import { useId } from 'react'
import { formatEndpoint } from '../parse/tcpdump'
import type { Connection, Finding } from '../rules/types'
import { layoutSequence } from '../render/layout'

export function SequenceDiagram({ connection }: { connection: Connection | Finding }) {
  const titleId = useId()
  const descriptionId = useId()
  const arrowId = useId()
  const layout = layoutSequence(connection)
  const lifecycle = 'lifecycle' in connection ? connection.lifecycle : undefined
  const leftLabel = lifecycle?.midstream ? '左' : 'クライアント'
  const rightLabel = lifecycle?.midstream ? '右' : 'サーバー'
  const description = layout.arrows.map((arrow) => {
    const direction = arrow.startX === layout.leftX
      ? `${leftLabel} → ${rightLabel}`
      : `${rightLabel} → ${leftLabel}`
    return [arrow.timestamp, direction, arrow.label, arrow.numbers].filter(Boolean).join(' ')
  }).join('。')

  return (
    <svg
      className="diagram"
      viewBox={`0 0 ${layout.width} ${layout.height}`}
      role="img"
      aria-labelledby={titleId}
      aria-describedby={descriptionId}
    >
      <title id={titleId}>
        {`${formatEndpoint(connection.client)} と ${formatEndpoint(connection.server)} の${lifecycle ? 'TCP接続' : 'ハンドシェイク'}`}
      </title>
      <desc id={descriptionId}>{description}</desc>
      <defs>
        <marker id={arrowId} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">
          <path className="diagram-arrowhead" d="M 0 0 L 10 5 L 0 10 Z" />
        </marker>
      </defs>
      <text className="diagram-endpoint" x={layout.leftX} y="23">{leftLabel}</text>
      <text className="diagram-endpoint" x={layout.rightX} y="23" textAnchor="end">{rightLabel}</text>
      {[layout.leftX, layout.rightX].map((x) => (
        <line key={x} className="diagram-lifeline" x1={x} x2={x} y1={layout.lifelineTop} y2={layout.lifelineBottom} />
      ))}
      {layout.arrows.map((arrow) => (
        <g key={arrow.y}>
          <text className="diagram-flag" x={layout.labelX} y={arrow.y - 9}>{arrow.label}</text>
          <line
            className="diagram-arrow"
            x1={arrow.startX}
            x2={arrow.endX}
            y1={arrow.y}
            y2={arrow.y}
            markerEnd={`url(#${arrowId})`}
          />
          {arrow.timestamp && (
            <text className="diagram-detail" x={layout.labelX} y={arrow.y + 20}>
              {[arrow.timestamp, arrow.numbers].filter(Boolean).join('  ·  ')}
            </text>
          )}
        </g>
      ))}
    </svg>
  )
}
