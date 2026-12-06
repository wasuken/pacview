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
  lineNumber: number
  timestamp: string
  timestampUs: number
  source: Endpoint
  destination: Endpoint
  flag: TcpFlag
  seq?: number
  seqEnd?: number
  ack?: number
  win?: number
  length: number
  options?: string
}

export interface UnparsedLine extends RawLine {
  kind: 'unparsed'
}

export type ParsedLine = TcpLine | UnparsedLine

const tcpLinePattern = /^(?<timestamp>(?:\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01]) )?(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d\.\d{6})[ \t]+IP[ \t]+(?<source>\d{1,3}(?:\.\d{1,3}){3}\.\d{1,5}) > (?<destination>\d{1,3}(?:\.\d{1,3}){3}\.\d{1,5}): Flags \[(?<flag>S\.?|\.|P\.|F\.|R\.?)\](?:, cksum 0x[0-9a-f]+ \((?:correct|incorrect -> 0x[0-9a-f]+)\))?(?:, seq (?<seq>\d+)(?::(?<seqEnd>\d+))?)?(?:, ack (?<ack>\d+))?(?:, win (?<win>\d+))?(?:, urg \d+)?(?:, options (?<options>\[[^\]\r\n]*\]))?, length (?<length>\d+)[ \t]*$/
const dayUs = 86_400_000_000

function parseTimestamp(timestamp: string): number | undefined {
  const time = timestamp.slice(-15)
  const [hours, minutes, seconds, micros] = time.split(/[:.]/).map(Number)
  const timeUs = ((hours * 60 + minutes) * 60 + seconds) * 1_000_000 + micros
  if (timestamp === time) return timeUs

  const date = timestamp.slice(0, 10)
  const midnight = Date.parse(`${date}T00:00:00Z`)
  if (!Number.isFinite(midnight) || new Date(midnight).toISOString().slice(0, 10) !== date) {
    return undefined
  }
  const timestampUs = midnight * 1000 + timeUs
  return Number.isSafeInteger(timestampUs) ? timestampUs : undefined
}

function parseEndpoint(address: string): Endpoint | undefined {
  const parts = address.split('.').map(Number)
  const port = parts[4]
  if (port > 65535 || parts.slice(0, 4).some((octet) => octet > 255)) {
    return undefined
  }
  return { ip: parts.slice(0, 4).join('.'), port }
}

export function parseLine(raw: string, lineNumber = 1): ParsedLine {
  const groups = tcpLinePattern.exec(raw)?.groups
  if (!groups) return { kind: 'unparsed', raw }

  const source = parseEndpoint(groups.source)
  const destination = parseEndpoint(groups.destination)
  const timestampUs = parseTimestamp(groups.timestamp)
  const length = Number(groups.length)
  const seq = groups.seq === undefined ? undefined : Number(groups.seq)
  const ack = groups.ack === undefined ? undefined : Number(groups.ack)
  const seqEnd = groups.seqEnd === undefined ? undefined : Number(groups.seqEnd)
  const win = Number(groups.win)
  const values = [length, seq, ack, seqEnd]

  if (!source || !destination || timestampUs === undefined
    || values.some((value) => value !== undefined && value > 0xffffffff)) {
    return { kind: 'unparsed', raw }
  }

  return {
    kind: 'tcp',
    raw,
    lineNumber,
    timestamp: groups.timestamp,
    timestampUs,
    source,
    destination,
    flag: groups.flag as TcpFlag,
    seq,
    seqEnd,
    ack,
    win: Number.isSafeInteger(win) ? win : undefined,
    length,
    options: groups.options,
  }
}

export function splitTcpdumpLines(text: string): string[] {
  if (text === '') return []
  const lines = text.split(/\r\n|\n|\r/)
  if (lines.at(-1) === '') lines.pop()
  return lines
}

export function parseTcpdump(text: string): ParsedLine[] {
  return normalizeCaptureTimes(splitTcpdumpLines(text).map((raw, index) => parseLine(raw, index + 1)))
}

export function normalizeCaptureTimes(lines: readonly ParsedLine[]): ParsedLine[] {
  let midnightUs = 0
  let previousUs: number | undefined

  return lines.map((line) => {
    if (line.kind !== 'tcp') return line

    if (line.timestamp.length > 15) {
      midnightUs = Math.floor(line.timestampUs / dayUs) * dayUs
      previousUs = line.timestampUs
      return line
    }

    let timestampUs = midnightUs + line.timestampUs
    if (previousUs !== undefined && timestampUs < previousUs) {
      midnightUs += dayUs
      timestampUs += dayUs
    }
    previousUs = timestampUs
    return timestampUs === line.timestampUs ? line : { ...line, timestampUs }
  })
}
