import { useId } from 'react'
import { formatEndpoint } from '../parse/tcpdump'
import type { Connection } from '../rules/types'
import { layoutSequence } from '../render/layout'

export function SequenceDiagram({ connection }: { connection: Connection }) {
  const titleId = useId()
  const descriptionId = useId()
  const arrowId = useId()
  const layout = layoutSequence(connection)
  const description = layout.arrows.map((arrow) => {
    const direction = arrow.startX === layout.leftX ? 'クライアント → サーバー' : 'サーバー → クライアント'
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
        {`${formatEndpoint(connection.client)} と ${formatEndpoint(connection.server)} のハンドシェイク`}
      </title>
      <desc id={descriptionId}>{description}</desc>
      <defs>
        <marker id={arrowId} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">
          <path className="diagram-arrowhead" d="M 0 0 L 10 5 L 0 10 Z" />
        </marker>
      </defs>
      <text className="diagram-endpoint" x={layout.leftX} y="23">クライアント</text>
      <text className="diagram-endpoint" x={layout.rightX} y="23" textAnchor="end">サーバー</text>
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
          <text className="diagram-detail" x={layout.labelX} y={arrow.y + 20}>
            {[arrow.timestamp, arrow.numbers].filter(Boolean).join('  ·  ')}
          </text>
        </g>
      ))}
    </svg>
  )
}
