import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { formatEndpoint } from '../src/parse/tcpdump'
import { layoutSequence } from '../src/render/layout'
import { analyzeRules } from '../src/rules'
import realExpected from './fixtures/tcpdump/real-wsl-https.json'
import real from './fixtures/tcpdump/real-wsl-https.txt?raw'
import midstreamExpected from './fixtures/tcpdump/tcp-midstream-only.json'
import midstream from './fixtures/tcpdump/tcp-midstream-only.txt?raw'
import noCloseExpected from './fixtures/tcpdump/tcp-no-close.json'
import noClose from './fixtures/tcpdump/tcp-no-close.txt?raw'
import rstExpected from './fixtures/tcpdump/tcp-rst-midway.json'
import rst from './fixtures/tcpdump/tcp-rst-midway.txt?raw'

const cases = [
  ['実フィクスチャの5接続と対象外10行が期待値表に一致する', real, realExpected.lifecycle],
  ['データ交換後のRSTと成功したハンドシェイクを区別する', rst, rstExpected.lifecycle],
  ['切断のない接続でデータだけを集計する', noClose, noCloseExpected.lifecycle],
  ['途中からの接続でデータと純ACKを集計する', midstream, midstreamExpected.lifecycle],
] as const

it.each(cases)('%s', (_, text, expected) => {
  const { findings, outside } = analyzeRules(text)
  expect(findings.map(({ finding }) => ({
    left: formatEndpoint(finding.client),
    right: formatEndpoint(finding.server),
    status: finding.status,
    midstream: finding.lifecycle.midstream,
    ackCount: finding.lifecycle.ackCount,
    ending: finding.lifecycle.ending,
    data: finding.lifecycle.data,
  }))).toEqual(expected.connections)
  const lines = text.split('\n')
  expect(outside.map(({ raw }) => raw)).toEqual(expected.outsideIndices.map((index) => lines[index]))
})

it('38790の図を最初の送信側から描き、ACKのみの接続には矢印を出さない', () => {
  const { findings } = analyzeRules(real)
  const [first, ...rest] = findings.map(({ finding }) => finding)
  const diagram = layoutSequence(first)
  expect(diagram.arrows.map(({ label, startX, endX }) => [label, startX, endX])).toEqual([
    ['1パケット / 28バイト', diagram.leftX, diagram.rightX],
    ['1パケット / 32バイト', diagram.rightX, diagram.leftX],
  ])
  const ackOnly = rest.filter((finding) => finding.lifecycle.midstream)
  expect(ackOnly).toHaveLength(2)
  for (const finding of ackOnly) expect(layoutSequence(finding).arrows).toEqual([])
})

it('図にハンドシェイク、方向別データ、FINと最後のACKを順に表示する', () => {
  const { findings } = analyzeRules(real)
  const closingRows = new Map([
    [47528, [26, 29, 30]],
    [38016, [272, 273, 274]],
  ])
  const rawLines = real.split('\n')
  for (const { finding } of findings.filter(({ finding }) => !finding.lifecycle.midstream)) {
    const { leftX, rightX, arrows } = layoutSequence(finding)
    expect(arrows.map((arrow) => arrow.flag)).toEqual(['S', 'S.', '.', null, null, 'F.', 'F.', '.'])
    expect(arrows.map(({ startX, endX }) => [startX, endX])).toEqual([
      [leftX, rightX], [rightX, leftX], [leftX, rightX],
      [leftX, rightX], [rightX, leftX],
      [leftX, rightX], [rightX, leftX], [leftX, rightX],
    ])
    expect(finding.lifecycle.closing.map(({ raw }) => raw)).toEqual(
      closingRows.get(finding.client.port)?.map((line) => rawLines[line - 1]),
    )
  }
})

it('接続カードに終了ラベル、途中からバッジ、ACK件数を表示する', () => {
  const renderCards = (text: string) => {
    const { findings } = analyzeRules(text)
    return findings.map(({ rule, finding }) => renderToStaticMarkup(rule.render(finding)))
  }
  const [partial, completed] = renderCards(real)
  expect(partial).toContain('途中から')
  expect(partial).toContain('ACK ×1')
  expect(partial).toContain('終了なし')
  expect(completed).toContain('成功')
  expect(completed).toContain('正常終了(FIN)')
  expect(completed).toContain('ACK ×9')
  const [reset] = renderCards(rst)
  expect(reset).toContain('RSTで終了')
  expect(reset).toContain('24バイト')
  const [{ finding }] = analyzeRules(rst).findings
  expect(layoutSequence(finding).arrows.map(({ flag }) => flag)).toEqual(['S', 'S.', '.', null, 'R.'])
})

it('lengthがないTCP行を未解釈にし、空白だけの行は件数から除外する', () => {
  const missingLength = midstream.split('\n')[0].replace(/, length \d+$/, '')
  expect(analyzeRules(`  \n${missingLength}\n\t\n`)).toEqual({
    findings: [],
    outside: [{ kind: 'unparsed', raw: missingLength }],
    parsedCount: 0,
  })
})
