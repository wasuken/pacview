export type TcpFlag = 'S' | 'S.' | '.' | 'P.' | 'F.' | 'R' | 'R.'

export interface Endpoint {
  ip: string
  port: number
}

export function formatEndpoint(endpoint: Endpoint): string {
  return `${endpoint.ip}:${endpoint.port}`
}

interface RawLine {
  raw: string
}

export interface TcpLine extends RawLine {
  kind: 'tcp'
  timestamp: string
  source: Endpoint
  destination: Endpoint
  flag: TcpFlag
  seq?: number
  ack?: number
  length: number
}

export interface UnparsedLine extends RawLine {
  kind: 'unparsed'
}

export type ParsedLine = TcpLine | UnparsedLine

const tcpLinePattern = /^(?<timestamp>(?:\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01]) )?(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d\.\d{6})[ \t]+IP[ \t]+(?<source>\d{1,3}(?:\.\d{1,3}){3}\.\d{1,5}) > (?<destination>\d{1,3}(?:\.\d{1,3}){3}\.\d{1,5}): Flags \[(?<flag>S\.?|\.|P\.|F\.|R\.?)\](?:, cksum 0x[0-9a-f]+ \((?:correct|incorrect -> 0x[0-9a-f]+)\))?(?:, seq (?<seq>\d+)(?::(?<seqEnd>\d+))?)?(?:, ack (?<ack>\d+))?(?:, win \d+)?(?:, urg \d+)?(?:, options \[[^\]\r\n]*\])?, length (?<length>\d+)[ \t]*$/

function parseEndpoint(address: string): Endpoint | undefined {
  const parts = address.split('.').map(Number)
  const port = parts[4]
  if (port > 65535 || parts.slice(0, 4).some((octet) => octet > 255)) {
    return undefined
  }
  return { ip: parts.slice(0, 4).join('.'), port }
}

export function parseLine(raw: string): ParsedLine {
  const groups = tcpLinePattern.exec(raw)?.groups
  if (!groups) return { kind: 'unparsed', raw }

  const source = parseEndpoint(groups.source)
  const destination = parseEndpoint(groups.destination)
  const length = Number(groups.length)
  const seq = groups.seq === undefined ? undefined : Number(groups.seq)
  const ack = groups.ack === undefined ? undefined : Number(groups.ack)
  const seqEnd = groups.seqEnd === undefined ? undefined : Number(groups.seqEnd)
  const values = [length, seq, ack, seqEnd]

  if (!source || !destination || values.some((value) => value !== undefined && value > 0xffffffff)) {
    return { kind: 'unparsed', raw }
  }

  return {
    kind: 'tcp',
    raw,
    timestamp: groups.timestamp,
    source,
    destination,
    flag: groups.flag as TcpFlag,
    seq,
    ack,
    length,
  }
}

export function splitTcpdumpLines(text: string): string[] {
  if (text === '') return []
  const lines = text.split(/\r\n|\n|\r/)
  if (lines.at(-1) === '') lines.pop()
  return lines
}

export function parseTcpdump(text: string): ParsedLine[] {
  return splitTcpdumpLines(text).map(parseLine)
}
