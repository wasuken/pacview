import type { ParsedLine, TcpLine } from '../parse/tcpdump'
import type { SequenceArrow } from './layout'

export function describeArrow(arrow: Pick<SequenceArrow, 'sourceLines'>, lines: readonly ParsedLine[]) {
  const sourceLines = new Set(arrow.sourceLines)
  const packets = lines.filter((line): line is TcpLine => line.kind === 'tcp' && sourceLines.has(line.lineNumber))
  packets.sort((a, b) => a.timestampUs - b.timestampUs || a.lineNumber - b.lineNumber)

  const displayed = packets.slice(0, 20)
  return {
    lines: displayed,
    remaining: packets.length - displayed.length,
    packetCount: packets.length,
    bytes: packets.reduce((total, packet) => total + packet.length, 0),
  }
}
