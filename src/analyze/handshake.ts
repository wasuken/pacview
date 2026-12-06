import type { ParsedLine } from '../parse/tcpdump'
import { analyzeHandshakePackets } from '../rules/tcp'
import type { Connection } from '../rules/types'

export { formatEndpoint } from '../parse/tcpdump'
export type { Connection, HandshakeStatus } from '../rules/types'

export interface HandshakeAnalysis {
  connections: Connection[]
  outside: ParsedLine[]
  parsedCount: number
}

export function analyzeHandshake(lines: readonly ParsedLine[]): HandshakeAnalysis {
  const packets = lines.filter((line) => line.kind === 'tcp')
  const connections = analyzeHandshakePackets(packets)
  const included = new Set(connections.flatMap((connection) => connection.packets))
  return {
    connections,
    outside: lines.filter((line) => line.kind !== 'tcp' || !included.has(line)),
    parsedCount: packets.length,
  }
}
