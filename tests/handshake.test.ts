import { describe, expect, it } from 'vitest'
import { analyzeHandshake, formatEndpoint, type HandshakeStatus } from '../src/analyze/handshake'
import { parseLine, parseTcpdump } from '../src/parse/tcpdump'
import { layoutSequence } from '../src/render/layout'

interface FixtureExpectation {
  connections: Array<{
    client: string
    server: string
    status: HandshakeStatus
    packetIndices: number[]
  }>
  outsideIndices: number[]
  unparsedIndices: number[]
}

const fixtures = import.meta.glob<string>('./fixtures/tcpdump/*.txt', {
  eager: true,
  query: '?raw',
  import: 'default',
})
const expectations = import.meta.glob<FixtureExpectation>('./fixtures/tcpdump/*.json', {
  eager: true,
  import: 'default',
})

describe('tcpdump フィクスチャ', () => {
  for (const [path, text] of Object.entries(fixtures)) {
    const name = path.split('/').at(-1)?.replace('.txt', '')
    it(`${name} の接続・対象外・未解釈を判定する`, () => {
      const expected = expectations[path.replace('.txt', '.json')]
      const lines = parseTcpdump(text)
      const rawLines = text.split('\n').slice(0, -1)
      const result = analyzeHandshake(lines)
      const indices = new Map(lines.map((line, index) => [line, index]))
      expect(lines.map((line) => line.raw)).toEqual(rawLines)
      expect(result.parsedCount).toBe(lines.length - expected.unparsedIndices.length)
      expect(result.connections.map((connection) => ({
        client: formatEndpoint(connection.client),
        server: formatEndpoint(connection.server),
        status: connection.status,
        packetIndices: connection.packets.map((packet) => indices.get(packet)),
      }))).toEqual(expected.connections)
      expect(result.outside.map((line) => line.raw)).toEqual(expected.outsideIndices.map((index) => rawLines[index]))
      expect(lines.flatMap((line, index) => line.kind === 'unparsed' ? [index] : [])).toEqual(expected.unparsedIndices)
    })
  }
})

it('日付付き時刻と相対・絶対の seq / ack を読み取る', () => {
  const dated = parseTcpdump(fixtures['./fixtures/tcpdump/dated.txt'])
  expect(dated[0]).toMatchObject({ timestamp: '2026-12-06 12:34:56.789012', seq: 4294967295 })
  expect(dated[1]).toMatchObject({ seq: 4800, ack: 0 })
  expect(dated[2]).toMatchObject({ ack: 4801 })
  const normal = parseTcpdump(fixtures['./fixtures/tcpdump/normal.txt'])
  expect(normal[2]).toMatchObject({ timestamp: '12:34:56.791012', ack: 1 })
  const mixed = parseTcpdump(fixtures['./fixtures/tcpdump/mixed-unparsed.txt'])
  expect(mixed[11]).toMatchObject({ flag: 'P.', seq: 1, ack: 1, length: 32 })
})

it('入力なし・CRLF・空行を区別する', () => {
  expect(parseTcpdump('')).toEqual([])
  expect(parseTcpdump('a\r\n\r\n  b  \r\n').map((line) => line.raw)).toEqual(['a', '', '  b  '])
})

it('不正な IPv4 アドレス・ポート・時刻を未解釈にする', () => {
  const input = fixtures['./fixtures/tcpdump/normal.txt'].split('\n')[0]
  for (const invalid of [
    input.replace('192.0.2.10', '192.0.2.256'),
    input.replace('.51234', '.65536'),
    input.replace('12:34:56', '25:34:56'),
  ]) {
    expect(parseLine(invalid)).toEqual({ kind: 'unparsed', raw: invalid })
  }
})

it('ランダムな文字列1000行を例外なく解釈・分析する', () => {
  let seed = 270307
  function next() {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0
    return seed
  }
  const alphabet = Array.from(' IP[],:.>0123456789SFRP\t壊�🙂')
  const text = Array.from({ length: 1000 }, (_, index) =>
    `?${index}${Array.from({ length: next() % 160 }, () => alphabet[next() % alphabet.length]).join('')}`,
  ).join('\n')

  expect(() => {
    const lines = parseTcpdump(text)
    expect(lines).toHaveLength(1000)
    expect(analyzeHandshake(lines).outside).toEqual(lines)
  }).not.toThrow()
})

it('SVG の矢印を入力順にクライアント側・サーバー側から配置する', () => {
  const lines = parseTcpdump(fixtures['./fixtures/tcpdump/normal.txt'])
  const [connection] = analyzeHandshake(lines).connections
  const { arrows, leftX, rightX, lifelineTop, lifelineBottom } = layoutSequence(connection)
  expect(arrows).toHaveLength(3)
  expect(arrows.map(({ flag }) => flag)).toEqual(['S', 'S.', '.'])
  expect(arrows.map(({ timestamp }) => timestamp)).toEqual(connection.packets.map(({ timestamp }) => timestamp))
  expect(arrows.map(({ startX, endX }) => [startX, endX])).toEqual([
    [leftX, rightX],
    [rightX, leftX],
    [leftX, rightX],
  ])
  expect(leftX).toBeLessThan(rightX)
  expect(arrows[0].y).toBeGreaterThan(lifelineTop)
  expect(arrows[0].y).toBeLessThan(arrows[1].y)
  expect(arrows[1].y).toBeLessThan(arrows[2].y)
  expect(arrows[2].y).toBeLessThan(lifelineBottom)
})
