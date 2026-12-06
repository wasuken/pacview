import { formatEndpoint, type TcpFlag } from '../parse/tcpdump'
import type { Connection, Finding } from '../rules/types'

interface LabelBox {
  x: number
  y: number
  width: number
  height: number
}

export interface SequenceArrow {
  flag: TcpFlag | null
  label: string
  elapsed: string
  numbers: string
  timestamp: string
  atUs: number
  sourceLines: readonly number[]
  strokeWidth: number
  startX: number
  endX: number
  y: number
  labelBox: LabelBox
  labelRows: Array<{ text: string; y: number }>
}

export interface SequenceLayout {
  width: number
  height: number
  leftX: number
  rightX: number
  labelX: number
  lifelineTop: number
  lifelineBottom: number
  duration: string
  rtt?: string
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

const baseStroke = 1.5
const maxStroke = 6

export function formatDuration(microseconds: number): string {
  if (microseconds < 1_000_000) {
    return `${(Math.round(microseconds / 100) / 10).toFixed(1)} ms`
  }
  return `${(Math.round(microseconds / 10_000) / 100).toFixed(2)} s`
}

export function strokeWidth(bytes: number, maxBytes: number): number {
  if (maxBytes <= 0) return baseStroke
  const boundedBytes = Math.max(0, Math.min(bytes, maxBytes))
  const ratio = Math.log10(boundedBytes + 1) / Math.log10(maxBytes + 1)
  return baseStroke + (maxStroke - baseStroke) * ratio
}

export function layoutSequence(connection: Connection | Finding, maxBytes?: number): SequenceLayout {
  const client = formatEndpoint(connection.client)
  const lifecycle = 'lifecycle' in connection ? connection.lifecycle : undefined
  const firstUs = connection.packets[0]?.timestampUs ?? 0
  const lastUs = connection.packets.at(-1)?.timestampUs ?? firstUs
  const handshake = lifecycle?.handshake ?? connection.packets
  const syn = handshake.find((packet) => packet.flag === 'S')
  const synAck = handshake.find((packet) => packet.flag === 'S.')

  const packetArrow = (packet: Connection['packets'][number]) => {
    const { flag, timestamp, timestampUs, seq, ack } = packet
    const numbers = [seq === undefined ? null : `seq ${seq}`, ack === undefined ? null : `ack ${ack}`]
      .filter((part) => part !== null)
      .join(' / ')

    return {
      flag,
      label: `${names[flag]} [${flag}]`,
      numbers,
      timestamp,
      atUs: timestampUs - firstUs,
      sourceLines: [packet.lineNumber],
      strokeWidth: baseStroke,
      fromLeft: formatEndpoint(packet.source) === client,
    }
  }

  const exchange = []
  if (lifecycle) {
    const { data, firstDataUs } = lifecycle
    const scale = maxBytes ?? Math.max(data.leftToRight.bytes, data.rightToLeft.bytes)
    for (const direction of ['leftToRight', 'rightToLeft'] as const) {
      const { packets, bytes } = data[direction]
      const timestampUs = firstDataUs[direction]
      if (timestampUs === undefined) continue
      exchange.push({
        flag: null,
        label: `${packets}パケット / ${bytes}バイト`,
        numbers: '',
        timestamp: '',
        atUs: timestampUs - firstUs,
        sourceLines: lifecycle.dataLines[direction],
        strokeWidth: strokeWidth(bytes, scale),
        fromLeft: direction === 'leftToRight',
      })
    }
  }

  const rows = [
    ...handshake.map(packetArrow),
    ...exchange,
    ...(lifecycle?.closing ?? []).map(packetArrow),
  ].sort((a, b) => a.atUs - b.atUs).map(({ fromLeft, ...arrow }) => {
    const elapsed = `+${formatDuration(arrow.atUs)}`
    const texts = [`${arrow.label}  ·  ${elapsed}`, arrow.timestamp, arrow.numbers].filter(Boolean)
    const textWidth = Math.max(...texts.map((text, index) =>
      Array.from(text).reduce((width, char) => width + (char.charCodeAt(0) > 127 ? 16 : index === 0 ? 10 : 8), 0),
    ))
    return { arrow, fromLeft, elapsed, texts, boxWidth: textWidth + 16 }
  })

  const leftX = 20
  const rightX = leftX + rows.reduce((span, row) => Math.max(span, row.boxWidth + 24), 416)
  const width = rightX + leftX
  const labelX = width / 2
  const lifelineTop = 34
  let nextTop = lifelineTop + 8

  const arrows = rows.map(({ arrow, fromLeft, elapsed, texts, boxWidth }): SequenceArrow => {
    const labelBox = { x: labelX - boxWidth / 2, y: nextTop, width: boxWidth, height: texts.length * 19 + 8 }
    const labelRows = texts.map((text, index) => ({ text, y: labelBox.y + 18 + index * 19 }))
    const y = labelBox.y + labelBox.height + 8
    nextTop = y + 12
    return {
      ...arrow,
      elapsed,
      startX: fromLeft ? leftX : rightX,
      endX: fromLeft ? rightX : leftX,
      y,
      labelBox,
      labelRows,
    }
  })

  const height = Math.max(62, nextTop + 6)
  return {
    width,
    height,
    leftX,
    rightX,
    labelX,
    lifelineTop,
    lifelineBottom: height - 10,
    duration: formatDuration(lastUs - firstUs),
    rtt: connection.status === 'success' && !lifecycle?.midstream && syn && synAck
      ? formatDuration(synAck.timestampUs - syn.timestampUs)
      : undefined,
    arrows,
  }
}
