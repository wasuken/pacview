import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { ArrowSelectionContext, DetailDrawer, drawerReducer } from '../src/components/DetailDrawer'
import { parseTcpdump } from '../src/parse/tcpdump'
import { describeArrow } from '../src/render/arrowDetails'
import { layoutSequence } from '../src/render/layout'
import { analyzeRules } from '../src/rules'
import real from './fixtures/tcpdump/real-wsl-https.txt?raw'

const ignoreDispatch = () => {}

function lookup(port: number) {
  const result = analyzeRules(real).findings.find(({ finding }) =>
    finding.client.port === port || finding.server.port === port,
  )
  if (!result) throw new Error(`接続 ${port} が見つかりません`)
  return { ...result, layout: layoutSequence(result.finding) }
}

it('実フィクスチャの矢印数と元の入力行番号が期待値に一致する', () => {
  const { layout, finding } = lookup(47528)
  expect(layout.arrows).toHaveLength(8)
  expect(layout.arrows.slice(0, 3).map(({ sourceLines }) => sourceLines)).toEqual([[4], [5], [6]])
  expect(layout.arrows.slice(-3).map(({ sourceLines }) => sourceLines)).toEqual([[26], [29], [30]])
  expect(layout.arrows.flatMap(({ sourceLines }) => sourceLines)).not.toContain(8)
  const { lines: [syn] } = describeArrow(layout.arrows[0], finding.packets)
  expect(syn).toMatchObject({ lineNumber: 4, flag: 'S', timestamp: '19:56:57.314851', win: 64480 })
  expect(syn.raw).toContain('192.0.2.10.47528 > 198.51.100.20.443: Flags [S]')

  expect(lookup(38016).layout.arrows).toHaveLength(8)
  expect(lookup(38790).layout.arrows.map(({ flag, sourceLines }) => [flag, sourceLines])).toEqual([
    [null, [1]],
    [null, [2]],
  ])
})

it('空行・未解釈行・別の接続を挟んでも元の行番号を保持する', () => {
  const raw = real.split('\n')
  const text = [raw[0], '', '未解釈', raw[3], raw[4], raw[5]].join('\r\n')
  const lines = parseTcpdump(text)
  expect(lines.slice(3).map((line) => line.kind === 'tcp' ? line.lineNumber : null)).toEqual([4, 5, 6])

  const connection = analyzeRules(text).findings.find(({ finding }) => finding.client.port === 47528)
  if (!connection) throw new Error('接続 47528 が見つかりません')
  expect(layoutSequence(connection.finding).arrows.map(({ sourceLines }) => sourceLines)).toEqual([[4], [5], [6]])
})

it('describeArrowがデータを時刻順に最大20行まで返し、残り・件数・バイト数を集計する', () => {
  const { layout, finding } = lookup(38016)
  const downloads = layout.arrows.find((arrow) => arrow.flag === null && arrow.startX === layout.rightX)
  const uploads = layout.arrows.find((arrow) => arrow.flag === null && arrow.startX === layout.leftX)
  if (!downloads || !uploads) throw new Error('接続 38016 のデータ矢印が見つかりません')

  expect(downloads.sourceLines).toHaveLength(136)
  const inbound = describeArrow(downloads, [...finding.packets].reverse())
  expect(inbound).toMatchObject({ packetCount: 136, bytes: 189099, remaining: 116 })
  expect(inbound.lines).toHaveLength(20)
  expect(inbound.lines[0].lineNumber).toBe(48)
  expect(inbound.lines.slice(1).every((packet, index) => packet.timestampUs >= inbound.lines[index].timestampUs)).toBe(true)

  const outbound = describeArrow(uploads, finding.packets)
  expect(outbound).toMatchObject({ packetCount: 5, bytes: 4496, remaining: 0 })
  expect(outbound.lines).toHaveLength(5)

  const downloadHtml = renderToStaticMarkup(<DetailDrawer selection={{ arrow: downloads, connection: finding }} dispatch={ignoreDispatch} />)
  expect(downloadHtml).toContain('136 パケット / 189,099 B')
  expect(downloadHtml).toContain('他 116 行')
  expect(downloadHtml.match(/class="drawer-packet"/g)).toHaveLength(20)

  const uploadHtml = renderToStaticMarkup(<DetailDrawer selection={{ arrow: uploads, connection: finding }} dispatch={ignoreDispatch} />)
  expect(uploadHtml).toContain('5 パケット / 4,496 B')
  expect(uploadHtml).not.toMatch(/他 \d+ 行/)
  expect(uploadHtml.match(/class="drawer-packet"/g)).toHaveLength(5)
})

it('矢印をフォーカス可能なボタンとして描き、ドロワーに元の行と解析項目を表示する', () => {
  const { rule, finding, layout } = lookup(47528)
  const diagram = renderToStaticMarkup(
    <ArrowSelectionContext.Provider value={ignoreDispatch}>{rule.render(finding)}</ArrowSelectionContext.Provider>,
  )
  expect(diagram.match(/role="button" tabindex="0"/gi)).toHaveLength(8)

  const html = renderToStaticMarkup(<DetailDrawer selection={{ arrow: layout.arrows[0], connection: finding }} dispatch={ignoreDispatch} />)
  expect(html).toContain('aria-label="詳細"')
  expect(html).toContain('4 行目')
  const raw = real.split('\n')[3]
  expect(html).toContain(raw.replace(' > ', ' &gt; '))
  expect(html).toContain('<th scope="row">時刻</th><td>19:56:57.314851</td>')
  expect(html).toContain('<th scope="row">Flags</th><td>[S]</td>')
  expect(html).toContain('<th scope="row">ack</th><td>-</td>')
  expect(html).toContain('<th scope="row">win</th><td>64480</td>')
  expect(html).toContain('[mss 1240,sackOK,TS val 3611033973 ecr 0,nop,wscale 7]')
})

it('元の行とオプションに含まれるscriptタグとアンパサンドをエスケープする', () => {
  const raw = '12:34:56.789012 IP 192.0.2.10.51234 > 198.51.100.20.443: Flags [P.], seq 1:3, ack 1, options [<script>&</script>], length 2'
  const [{ finding }] = analyzeRules(raw).findings
  const [arrow] = layoutSequence(finding).arrows
  const html = renderToStaticMarkup(<DetailDrawer selection={{ arrow, connection: finding }} dispatch={ignoreDispatch} />)
  expect(html).not.toContain('<script>')
  expect(html).toContain('&lt;script&gt;&amp;&lt;/script&gt;')
  expect(html).toContain('<th scope="row">seq</th><td>1:3</td>')
  expect(html).toContain('<th scope="row">win</th><td>-</td>')
})

it('別の矢印で選択を置き換え、Escと閉じるボタンのアクションで閉じる', () => {
  const { layout, finding } = lookup(47528)
  const first = { arrow: layout.arrows[0], connection: finding }
  const second = { arrow: layout.arrows[1], connection: finding }
  const opened = drawerReducer(null, { type: 'open', selection: first })
  expect(opened).toBe(first)
  const replaced = drawerReducer(opened, { type: 'open', selection: second })
  expect(replaced).toBe(second)
  expect(drawerReducer(replaced, { type: 'keydown', key: 'Tab' })).toBe(second)
  expect(drawerReducer(replaced, { type: 'keydown', key: 'Escape' })).toBeNull()
  expect(drawerReducer(replaced, { type: 'close' })).toBeNull()
  expect(renderToStaticMarkup(<DetailDrawer selection={second} dispatch={ignoreDispatch} />))
    .toContain('<button type="button">閉じる</button>')
})
