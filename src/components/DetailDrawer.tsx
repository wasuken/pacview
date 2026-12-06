import { createContext, useEffect, useId } from 'react'
import { formatEndpoint, type TcpLine } from '../parse/tcpdump'
import { describeArrow } from '../render/arrowDetails'
import type { SequenceArrow } from '../render/layout'
import type { Connection } from '../rules/types'

export interface ArrowSelection {
  arrow: SequenceArrow
  connection: Connection
}

export const drawerId = 'arrow-details'

type DrawerAction =
  | { type: 'open'; selection: ArrowSelection }
  | { type: 'close' }
  | { type: 'keydown'; key: string }

export const ArrowSelectionContext = createContext<((action: DrawerAction) => void) | null>(null)

export function drawerReducer(selection: ArrowSelection | null, action: DrawerAction): ArrowSelection | null {
  if (action.type === 'open') return action.selection
  if (action.type === 'close' || action.key === 'Escape') return null
  return selection
}

function PacketDetails({ packet }: { packet: TcpLine }) {
  const seq = packet.seqEnd === undefined ? packet.seq : `${packet.seq}:${packet.seqEnd}`
  const fields = [
    ['時刻', packet.timestamp],
    ['送信元', formatEndpoint(packet.source)],
    ['宛先', formatEndpoint(packet.destination)],
    ['Flags', `[${packet.flag}]`],
    ['seq', seq],
    ['ack', packet.ack],
    ['win', packet.win],
    ['length', packet.length],
    ['オプション', packet.options],
  ] as const

  return (
    <li className="drawer-packet">
      <h3>{packet.lineNumber} 行目</h3>
      <pre className="drawer-raw"><code>{packet.raw}</code></pre>
      <table className="drawer-fields" aria-label={`${packet.lineNumber} 行目の解釈結果`}>
        <tbody>
          {fields.map(([name, value]) => (
            <tr key={name}><th scope="row">{name}</th><td>{value ?? '-'}</td></tr>
          ))}
        </tbody>
      </table>
    </li>
  )
}

export function DetailDrawer({
  selection,
  dispatch,
}: {
  selection: ArrowSelection
  dispatch: (action: DrawerAction) => void
}) {
  const headingId = useId()
  const { arrow, connection } = selection
  const { lines, remaining, packetCount, bytes } = describeArrow(arrow, connection.packets)
  const aggregate = arrow.flag === null
  const heading = aggregate ? (arrow.startX < arrow.endX ? 'データ 左→右' : 'データ 右→左') : arrow.label

  useEffect(() => {
    const handleKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') dispatch({ type: 'keydown', key: event.key })
    }
    document.addEventListener('keydown', handleKey)
    return () => document.removeEventListener('keydown', handleKey)
  }, [dispatch])

  return (
    <aside className="detail-drawer" id={drawerId} aria-label="詳細">
      <header className="drawer-header">
        <h2 id={headingId}>{heading}</h2>
        <button type="button" onClick={() => dispatch({ type: 'close' })}>閉じる</button>
        <p>{formatEndpoint(connection.client)} ↔ {formatEndpoint(connection.server)}</p>
      </header>
      <div className="drawer-content" key={`${connection.id}:${arrow.y}`}>
        {aggregate && <p className="drawer-total">{packetCount} パケット / {bytes.toLocaleString('ja-JP')} B</p>}
        <ol className="drawer-packets" aria-labelledby={headingId}>
          {lines.map((packet) => <PacketDetails key={packet.lineNumber} packet={packet} />)}
        </ol>
        {remaining > 0 && <p>他 {remaining} 行</p>}
      </div>
    </aside>
  )
}
