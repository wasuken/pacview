import { createElement } from 'react'
import { ConnectionCard } from '../components/ConnectionCard'
import { formatEndpoint, parseLine, type TcpLine } from '../parse/tcpdump'
import type { Connection, Finding, HandshakeStatus, Rule, TcpLifecycle } from './types'

interface IndexedPacket {
  index: number
  packet: TcpLine
}

function collectHandshake(
  id: string,
  group: readonly IndexedPacket[],
): Connection | undefined {
  const syn = group.find(({ packet }) => packet.flag === 'S')
  const first = syn ?? group.find(({ packet }) => packet.flag === 'S.')
  if (!first) return undefined

  const { source, destination } = first.packet
  const client = syn ? source : destination
  const server = syn ? destination : source
  const clientAddress = formatEndpoint(client)
  const packets: TcpLine[] = []
  let status: HandshakeStatus = syn ? 'no-response' : 'incomplete'
  let hasSynAck = false

  for (const { index, packet } of group) {
    if (index < first.index) continue

    const fromClient = formatEndpoint(packet.source) === clientAddress
    const isSyn = packet.flag === 'S' && fromClient
    const isSynAck = packet.flag === 'S.' && !fromClient
    const isReset = (packet.flag === 'R' || packet.flag === 'R.') && !fromClient && syn !== undefined
    const isFinalAck = packet.flag === '.' && packet.length === 0 && fromClient && hasSynAck
    if (!isSyn && !isSynAck && !isReset && !isFinalAck) continue

    if (isSynAck) {
      hasSynAck = true
      status = 'incomplete'
    } else if (isReset) {
      status = 'refused'
    } else if (isFinalAck && syn) {
      status = 'success'
    }

    packets.push(packet)
    if (isFinalAck || isReset) break
  }

  return { id, client, server, status, packets }
}

function groupPackets(packets: readonly TcpLine[]): Map<string, IndexedPacket[]> {
  const groups = new Map<string, IndexedPacket[]>()
  packets.forEach((packet, index) => {
    const id = [formatEndpoint(packet.source), formatEndpoint(packet.destination)].sort().join('|')
    const group = groups.get(id)
    const entry = { packet, index }
    if (group) group.push(entry)
    else groups.set(id, [entry])
  })

  return groups
}

export function analyzeHandshakePackets(packets: readonly TcpLine[]): Connection[] {
  const connections: Connection[] = []
  for (const [id, group] of groupPackets(packets)) {
    const connection = collectHandshake(id, group)
    if (connection) connections.push(connection)
  }

  return connections
}

function isTraffic(packet: TcpLine): boolean {
  return packet.flag === '.' || packet.flag === 'P.'
}

function acknowledgesFin(packet: TcpLine, fin: TcpLine): boolean {
  return isTraffic(packet) && packet.length === 0
    && formatEndpoint(packet.source) !== formatEndpoint(fin.source)
    && (packet.ack === undefined || fin.seq === undefined
      || packet.ack === ((fin.seq + fin.length + 1) >>> 0))
}

function collectClosing(packets: readonly TcpLine[], midstream: boolean): Pick<TcpLifecycle, 'ending' | 'closing'> {
  const fins = new Map<string, TcpLine>()
  let finalAck: TcpLine | undefined

  for (const packet of packets) {
    if (packet.flag === 'R' || packet.flag === 'R.') {
      return { ending: 'rst', closing: [packet] }
    }
    if (packet.flag === 'F.') {
      const sender = formatEndpoint(packet.source)
      if (!fins.has(sender)) fins.set(sender, packet)
      continue
    }
    if (!midstream && !finalAck && fins.size === 2) {
      const lastFin = [...fins.values()][1]
      if (acknowledgesFin(packet, lastFin)) finalAck = packet
    }
  }

  const closing = [...fins.values()]
  if (finalAck) closing.push(finalAck)
  return { ending: fins.size === 2 ? 'fin' : 'none', closing }
}

function analyzeConnections(packets: readonly TcpLine[]): Finding[] {
  const findings: Finding[] = []

  for (const [id, group] of groupPackets(packets)) {
    const connection = collectHandshake(id, group)
    const stream = group.map(({ packet }) => packet)
    const syn = connection?.packets.find((packet) => packet.flag === 'S')
    const midstream = syn === undefined
    const client = (syn ?? stream[0]).source
    const server = (syn ?? stream[0]).destination
    const leftAddress = formatEndpoint(client)
    const handshake: TcpLine[] = []
    if (!midstream && connection) {
      for (const flag of ['S', 'S.', '.']) {
        const packet = connection.packets.find((candidate) => candidate.flag === flag)
        if (packet) handshake.push(packet)
      }
    }
    const { ending, closing } = collectClosing(stream, midstream)
    const handshakeAck = handshake.find((packet) => packet.flag === '.')
    const closingAck = closing.find(isTraffic)
    const data = {
      leftToRight: { packets: 0, bytes: 0 },
      rightToLeft: { packets: 0, bytes: 0 },
    }
    const firstDataUs: TcpLifecycle['firstDataUs'] = {}
    const dataLines: TcpLifecycle['dataLines'] = { leftToRight: [], rightToLeft: [] }
    let ackCount = 0

    for (const packet of stream) {
      if (!isTraffic(packet)) continue
      if (packet.length > 0) {
        const direction = formatEndpoint(packet.source) === leftAddress ? 'leftToRight' : 'rightToLeft'
        const total = data[direction]
        firstDataUs[direction] ??= packet.timestampUs
        dataLines[direction].push(packet.lineNumber)
        total.packets++
        total.bytes += packet.length
      } else if (packet !== handshakeAck && packet !== closingAck) {
        ackCount++
      }
    }

    findings.push({
      id,
      client,
      server,
      status: connection?.status ?? 'incomplete',
      packets: stream,
      lifecycle: { midstream, handshake, data, firstDataUs, dataLines, ackCount, ending, closing },
    })
  }

  return findings
}

export const tcpRule: Rule = {
  id: 'tcp',
  parse(line) {
    const packet = parseLine(line)
    return packet.kind === 'tcp' ? packet : null
  },
  analyze: analyzeConnections,
  render(finding) {
    return createElement(ConnectionCard, { connection: finding })
  },
}
