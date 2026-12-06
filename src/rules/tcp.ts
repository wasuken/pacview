import { createElement } from 'react'
import { ConnectionCard } from '../components/ConnectionCard'
import { formatEndpoint, parseLine, type TcpLine } from '../parse/tcpdump'
import type { Connection, HandshakeStatus, Rule } from './types'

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

export const tcpRule: Rule = {
  id: 'tcp',
  parse(line) {
    const packet = parseLine(line)
    return packet.kind === 'tcp' ? packet : null
  },
  analyze: analyzeHandshakePackets,
  render(finding) {
    return createElement(ConnectionCard, { connection: finding })
  },
}
