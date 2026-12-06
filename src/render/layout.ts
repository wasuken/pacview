import { formatEndpoint, type Connection } from '../analyze/handshake'
import type { TcpFlag } from '../parse/tcpdump'

export interface SequenceArrow {
  flag: TcpFlag
  label: string
  numbers: string
  timestamp: string
  startX: number
  endX: number
  y: number
}

export interface SequenceLayout {
  width: number
  height: number
  leftX: number
  rightX: number
  labelX: number
  lifelineTop: number
  lifelineBottom: number
  arrows: SequenceArrow[]
}

const names: Record<TcpFlag, string> = {
  S: 'SYN',
  'S.': 'SYN-ACK',
  '.': 'ACK',
  'P.': 'PSH-ACK',
  'F.': 'FIN-ACK',
  R: 'RST',
  'R.': 'RST-ACK',
}

export function layoutSequence(connection: Connection): SequenceLayout {
  const width = 456
  const leftX = 20
  const rightX = width - leftX
  const lifelineTop = 34
  const client = formatEndpoint(connection.client)

  const height = 62 + connection.packets.length * 68
  const arrows = connection.packets.map((packet, index) => {
    const fromClient = formatEndpoint(packet.source) === client
    const { flag, timestamp, seq, ack } = packet
    const numbers = [seq === undefined ? null : `seq ${seq}`, ack === undefined ? null : `ack ${ack}`]
      .filter((part) => part !== null)
      .join(' / ')

    return {
      flag,
      label: `${names[flag]} [${flag}]`,
      numbers,
      timestamp,
      startX: fromClient ? leftX : rightX,
      endX: fromClient ? rightX : leftX,
      y: 78 + index * 68,
    }
  })

  return {
    width,
    height,
    leftX,
    rightX,
    labelX: width / 2,
    lifelineTop,
    lifelineBottom: height - 10,
    arrows,
  }
}
