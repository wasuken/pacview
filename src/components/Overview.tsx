import { useMemo } from 'react'
import type { RuleAnalysis } from '../rules'
import { formatPercent, summarize, timelineLayout, type ShareSegment } from '../summary'
import { StatusBadge } from './StatusBadge'

type SelectConnection = (cardId: string) => void

interface ShareBarProps {
  label: string
  segments: readonly ShareSegment[]
  unit: string
  onSelect: SelectConnection
}

const numbers = new Intl.NumberFormat('ja-JP')

export function ShareBar({ label, segments, unit, onSelect }: ShareBarProps) {
  const parts = segments.map((segment, index) => ({
    ...segment,
    tone: segment.other ? 'share-tone--other' : `share-tone--${index % 5}`,
    detail: `${formatPercent(segment.share)} / ${numbers.format(segment.value)} ${unit}`,
  }))

  return (
    <div className="share-bar">
      <h4>{label}</h4>
      <svg className="share-chart" viewBox="0 0 100 12" preserveAspectRatio="none" role="group" aria-label={label}>
        <rect className="chart-track" width="100" height="12" />
        {parts.map(({ cardId, label: partLabel, x, width, tone, detail }) => (
          <g key={cardId ?? partLabel} className={tone}>
            <rect className="share-segment" x={x * 100} width={width * 100} height="12" />
            {cardId && (
              <foreignObject x={x * 100} width={width * 100} height="12">
                <button
                  className="share-target"
                  type="button"
                  aria-controls={cardId}
                  aria-label={`${partLabel} ${detail} の接続へ移動`}
                  onClick={() => onSelect(cardId)}
                />
              </foreignObject>
            )}
          </g>
        ))}
      </svg>
      {parts.length > 0 ? (
        <ul className="share-legend">
          {parts.map(({ cardId, label: partLabel, tone, detail }) => (
            <li key={cardId ?? partLabel} className={tone}>
              <span className="share-swatch" aria-hidden="true" />
              <span>{partLabel}</span>
              <span className="share-detail">{detail}</span>
            </li>
          ))}
        </ul>
      ) : <p className="share-detail">{`0 ${unit}`}</p>}
    </div>
  )
}

export function Timeline({
  layout,
  onSelect,
}: {
  layout: ReturnType<typeof timelineLayout>
  onSelect: SelectConnection
}) {
  return (
    <section className="overview-panel" aria-labelledby="timeline-heading">
      <h3 id="timeline-heading">タイムライン</h3>
      {layout.rows.length > 0 ? (
        <>
          <div className="timeline-scale">
            <div className="timeline-ticks">
              {layout.ticks.map((tick, index) => <span key={index}>{tick}</span>)}
            </div>
          </div>
          <ul className="timeline-list">
            {layout.rows.map((row) => (
              <li key={row.cardId}>
                <button
                  className="timeline-row"
                  type="button"
                  aria-controls={row.cardId}
                  onClick={() => onSelect(row.cardId)}
                >
                  <span className="timeline-connection">
                    <span>{row.label}</span>
                    {row.midstream
                      ? <span className="status-badge status-badge--incomplete">途中から</span>
                      : <StatusBadge status={row.status} />}
                  </span>
                  <span className="timeline-interval">
                    <svg viewBox={`0 0 ${layout.axisWidth} 16`} preserveAspectRatio="none" aria-hidden="true">
                      <rect className="chart-track" width={layout.axisWidth} height="16" />
                      <rect className="timeline-span" x={row.x} y="3" width={row.width} height="10" vectorEffect="non-scaling-stroke" />
                    </svg>
                    <span className="share-detail">{row.rangeLabel}</span>
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </>
      ) : <p className="share-detail">表示できる接続はありません。</p>}
    </section>
  )
}

export function Overview({ analysis, onSelect }: { analysis: RuleAnalysis; onSelect: SelectConnection }) {
  const { shares, timeline } = useMemo(() => ({
    shares: summarize(analysis),
    timeline: timelineLayout(analysis.findings.map(({ finding }) => finding)),
  }), [analysis])

  return (
    <div className="overview">
      <section className="overview-panel" aria-labelledby="overview-heading">
        <h3 id="overview-heading">概要</h3>
        <ShareBar label="プロトコル別" segments={shares.protocols} unit="パケット" onSelect={onSelect} />
        <ShareBar label="接続別" segments={shares.connections} unit="B" onSelect={onSelect} />
        <ShareBar label="向き別（ハンドシェイクが見えた接続のみ）" segments={shares.directions} unit="B" onSelect={onSelect} />
      </section>
      <Timeline layout={timeline} onSelect={onSelect} />
    </div>
  )
}
