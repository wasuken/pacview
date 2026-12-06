import type { Endpoint, ParsedLine, TcpLine } from '../parse/tcpdump'

export type HandshakeStatus = 'success' | 'no-response' | 'refused' | 'incomplete'

export interface Connection {
  id: string
  client: Endpoint
  server: Endpoint
  status: HandshakeStatus
  packets: TcpLine[]
}

export interface HandshakeAnalysis {
  connections: Connection[]
  outside: ParsedLine[]
  parsedCount: number
}

interface IndexedPacket {
  index: number
  packet: TcpLine
}

export function formatEndpoint(endpoint: Endpoint): string {
  return `${endpoint.ip}:${endpoint.port}`
}

function collectHandshake(
  id: string,
  group: readonly IndexedPacket[],
  included: Set<number>,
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
    included.add(index)
    if (isFinalAck || isReset) break
  }

  return { id, client, server, status, packets }
}

export function analyzeHandshake(lines: readonly ParsedLine[]): HandshakeAnalysis {
  const groups = new Map<string, IndexedPacket[]>()
  let parsedCount = 0

  lines.forEach((packet, index) => {
    if (packet.kind !== 'tcp') return
    parsedCount++
    const id = [formatEndpoint(packet.source), formatEndpoint(packet.destination)].sort().join('|')
    const group = groups.get(id)
    const entry = { packet, index }
    if (group) group.push(entry)
    else groups.set(id, [entry])
  })

  const included = new Set<number>()
  const connections: Connection[] = []
  for (const [id, group] of groups) {
    const connection = collectHandshake(id, group, included)
    if (connection) connections.push(connection)
  }

  return {
    connections,
    outside: lines.filter((_, index) => !included.has(index)),
    parsedCount,
  }
}
