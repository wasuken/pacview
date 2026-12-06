import { formatEndpoint } from '../parse/tcpdump'
import { formatDuration } from '../render/layout'
import type { RuleAnalysis } from '../rules'
import type { Connection, Finding } from '../rules/types'

type UnparsedProtocol = 'ARP' | 'IPv6' | 'IPv4(TCP以外)' | 'その他'

export interface Part {
  label: string
  value: number
  cardId?: string
}

export interface ShareSegment extends Part {
  share: number
  x: number
  width: number
  other: boolean
}

const afterTimestamp = /^(?:\d{4}-\d{2}-\d{2} )?\d{2}:\d{2}:\d{2}\.\d{6}[ \t]+/

export function classifyUnparsed(line: string): UnparsedProtocol {
  if (line.includes(' ARP, ')) return 'ARP'
  const packet = line.replace(afterTimestamp, '')
  if (packet === line) return 'その他'
  if (packet.startsWith('IP6 ')) return 'IPv6'
  if (packet.startsWith('IP ')) return 'IPv4(TCP以外)'
  return 'その他'
}

export function formatPercent(share: number): string {
  if (share > 0 && share < 0.001) return '<0.1%'
  return `${(share * 100).toFixed(1)}%`
}

export function mergeSmall(parts: readonly Part[], kind: 'protocol' | 'connection' | 'direction' = 'protocol'): ShareSegment[] {
  const total = parts.reduce((sum, { value }) => sum + value, 0)
  if (total === 0) return []

  const visible: Part[] = []
  const merged: Part[] = []
  let otherValue = 0
  for (const part of parts) {
    if (part.value === 0) continue
    if (part.label === 'その他') otherValue += part.value
    else if (part.value / total < 0.01) merged.push(part)
    else visible.push(part)
  }
  visible.sort((a, b) => b.value - a.value)

  otherValue += merged.reduce((sum, { value }) => sum + value, 0)
  const otherShare = otherValue / total
  const otherWidth = otherValue > 0 ? Math.max(0.01, otherShare) : 0
  const scale = otherShare < 1 ? (1 - otherWidth) / (1 - otherShare) : 1
  const segments = visible.map((part) => ({
    ...part,
    share: part.value / total,
    x: 0,
    width: part.value / total * scale,
    other: false,
  }))

  if (otherValue > 0) {
    const detail = kind === 'connection' ? `${merged.length}接続`
      : kind === 'protocol' ? merged.map(({ label }) => label).join('、') : ''
    segments.push({
      label: detail ? `その他(${detail})` : 'その他',
      value: otherValue,
      share: otherShare,
      x: 0,
      width: otherWidth,
      other: true,
    })
  }
  let x = 0
  return segments.map((segment) => {
    const positioned = { ...segment, x }
    x += segment.width
    return positioned
  })
}

export function connectionCardId({ client, server }: Pick<Connection, 'client' | 'server'>): string {
  const sanitize = (ip: string) => ip.replace(/[^a-z0-9]/gi, '_')
  return `conn-${sanitize(client.ip)}-${client.port}-${sanitize(server.ip)}-${server.port}`
}

function connectionLabel(connection: Finding): string {
  const left = connection.lifecycle.midstream ? formatEndpoint(connection.client) : connection.client.port
  return `${left} → ${formatEndpoint(connection.server)}`
}

export function summarize(analysis: Pick<RuleAnalysis, 'findings' | 'outside'>) {
  const protocols = { TCP: 0, 'IPv4(TCP以外)': 0, IPv6: 0, ARP: 0, 'その他': 0 }
  const connections: Part[] = []
  let leftToRight = 0
  let rightToLeft = 0

  for (const { raw } of analysis.outside) {
    if (raw.trim() !== '') protocols[classifyUnparsed(raw)]++
  }

  for (const { finding } of analysis.findings) {
    protocols.TCP += finding.packets.length
    let sent = 0
    let received = 0
    for (const { source, length } of finding.packets) {
      if (source.ip === finding.client.ip && source.port === finding.client.port) sent += length
      else received += length
    }
    const bytes = sent + received
    if (bytes > 0) {
      connections.push({ label: connectionLabel(finding), value: bytes, cardId: connectionCardId(finding) })
    }
    if (finding.status === 'success' && !finding.lifecycle.midstream) {
      leftToRight += sent
      rightToLeft += received
    }
  }

  return {
    protocols: mergeSmall(Object.entries(protocols).map(([label, value]) => ({ label, value }))),
    connections: mergeSmall(connections, 'connection'),
    directions: mergeSmall([
      { label: 'クライアント→サーバ', value: leftToRight },
      { label: 'サーバ→クライアント', value: rightToLeft },
    ], 'direction'),
  }
}

export function timelineLayout(connections: readonly Finding[]) {
  const axisWidth = 1000
  const rows = connections.flatMap((connection) => {
    const first = connection.packets[0]
    if (!first) return []

    let start = first.timestampUs
    let end = start
    for (const { timestampUs } of connection.packets) {
      start = Math.min(start, timestampUs)
      end = Math.max(end, timestampUs)
    }
    return [{ connection, start, end }]
  }).sort((a, b) => a.start - b.start)

  const origin = rows[0]?.start ?? 0
  const durationUs = rows.reduce((duration, { end }) => Math.max(duration, end - origin), 0)
  const scale = durationUs === 0 ? 0 : axisWidth / durationUs

  return {
    axisWidth,
    durationUs,
    ticks: (durationUs > 0 ? [0, Math.round(durationUs / 2), durationUs] : [0])
      .map((atUs) => `+${formatDuration(atUs)}`),
    rows: rows.map(({ connection, start, end }) => {
      const startUs = start - origin
      const endUs = end - origin
      return {
        cardId: connectionCardId(connection),
        label: connectionLabel(connection),
        status: connection.status,
        midstream: connection.lifecycle.midstream,
        startUs,
        endUs,
        rangeLabel: `+${formatDuration(startUs)} ～ +${formatDuration(endUs)}`,
        x: Math.min(axisWidth - 2, startUs * scale),
        width: Math.max(2, (endUs - startUs) * scale),
      }
    }),
  }
}
