import { formatEndpoint, type TcpFlag } from '../parse/tcpdump'
import type { Connection, Finding } from '../rules/types'

export interface SequenceArrow {
  flag: TcpFlag | null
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

export function layoutSequence(connection: Connection | Finding): SequenceLayout {
  const width = 456
  const leftX = 20
  const rightX = width - leftX
  const lifelineTop = 34
  const client = formatEndpoint(connection.client)
  const lifecycle = 'lifecycle' in connection ? connection.lifecycle : undefined

  const packetArrow = (packet: Connection['packets'][number]) => {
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
    }
  }

  const exchange = lifecycle ? [
    { total: lifecycle.data.leftToRight, startX: leftX, endX: rightX },
    { total: lifecycle.data.rightToLeft, startX: rightX, endX: leftX },
  ].filter(({ total }) => total.packets > 0).map(({ total, startX, endX }) => ({
    flag: null,
    label: `${total.packets}パケット / ${total.bytes}バイト`,
    numbers: '',
    timestamp: '',
    startX,
    endX,
  })) : []

  const arrows = [
    ...(lifecycle?.handshake ?? connection.packets).map(packetArrow),
    ...exchange,
    ...(lifecycle?.closing ?? []).map(packetArrow),
  ].map((arrow, index) => ({ ...arrow, y: 78 + index * 68 }))
  const height = 62 + arrows.length * 68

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
