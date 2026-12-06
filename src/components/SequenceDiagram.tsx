import { createContext, useContext, useId } from 'react'
import { formatEndpoint } from '../parse/tcpdump'
import type { Connection, Finding } from '../rules/types'
import type { SequenceLayout } from '../render/layout'
import { ArrowSelectionContext, drawerId } from './DetailDrawer'

export const DataScaleContext = createContext<number | undefined>(undefined)

export function SequenceDiagram({ connection, layout }: { connection: Connection | Finding; layout: SequenceLayout }) {
  const titleId = useId()
  const descriptionId = useId()
  const arrowId = useId()
  const dispatch = useContext(ArrowSelectionContext)
  const lifecycle = 'lifecycle' in connection ? connection.lifecycle : undefined
  const leftLabel = lifecycle?.midstream ? '左' : 'クライアント'
  const rightLabel = lifecycle?.midstream ? '右' : 'サーバー'
  const description = layout.arrows.map((arrow) => {
    const direction = arrow.startX === layout.leftX
      ? `${leftLabel} → ${rightLabel}`
      : `${rightLabel} → ${leftLabel}`
    return [arrow.elapsed, direction, arrow.label, arrow.timestamp, arrow.numbers].filter(Boolean).join(' ')
  }).join('。')

  return (
    <svg
      className="diagram"
      viewBox={`0 0 ${layout.width} ${layout.height}`}
      role={dispatch ? 'group' : 'img'}
      aria-labelledby={titleId}
      aria-describedby={descriptionId}
    >
      <title id={titleId}>
        {`${formatEndpoint(connection.client)} と ${formatEndpoint(connection.server)} の${lifecycle ? 'TCP接続' : 'ハンドシェイク'}`}
      </title>
      <desc id={descriptionId}>{description}</desc>
      <defs>
        <marker id={arrowId} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="10.5" markerHeight="10.5" markerUnits="userSpaceOnUse" orient="auto">
          <path className="diagram-arrowhead" d="M 0 0 L 10 5 L 0 10 Z" />
        </marker>
      </defs>
      <text className="diagram-endpoint" x={layout.leftX} y="23">{leftLabel}</text>
      <text className="diagram-endpoint" x={layout.rightX} y="23" textAnchor="end">{rightLabel}</text>
      {[layout.leftX, layout.rightX].map((x) => (
        <line key={x} className="diagram-lifeline" x1={x} x2={x} y1={layout.lifelineTop} y2={layout.lifelineBottom} />
      ))}
      {layout.arrows.map((arrow) => {
        const select = dispatch ? () => dispatch({ type: 'open', selection: { arrow, connection } }) : undefined
        return (
          <g
            key={arrow.y}
            role={select ? 'button' : undefined}
            tabIndex={select ? 0 : undefined}
            aria-label={select ? `${arrow.startX < arrow.endX ? '左→右' : '右→左'} ${arrow.label} ${arrow.elapsed} の詳細` : undefined}
            aria-controls={select ? drawerId : undefined}
            onClick={select}
            onKeyDown={select && ((event) => {
              if (event.key === 'Enter' || event.key === ' ') {
                event.preventDefault()
                select()
              }
            })}
          >
            {select && (
              <rect
                className="diagram-arrow-hit"
                x={layout.leftX}
                y={arrow.labelBox.y}
                width={layout.rightX - layout.leftX}
                height={arrow.y - arrow.labelBox.y + 6}
              />
            )}
            <line
              className="diagram-arrow"
              strokeWidth={arrow.strokeWidth}
              x1={arrow.startX}
              x2={arrow.endX}
              y1={arrow.y}
              y2={arrow.y}
              markerEnd={`url(#${arrowId})`}
            />
            <rect className="diagram-label-background" {...arrow.labelBox} rx="4" />
            {arrow.labelRows.map(({ text, y }, index) => (
              <text key={y} className={index === 0 ? 'diagram-flag' : 'diagram-detail'} x={layout.labelX} y={y}>
                {text}
              </text>
            ))}
          </g>
        )
      })}
    </svg>
  )
}
