import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { DataScaleContext } from '../src/components/SequenceDiagram'
import { parseLine, parseTcpdump } from '../src/parse/tcpdump'
import { formatDuration, layoutSequence, strokeWidth } from '../src/render/layout'
import { analyzeRules } from '../src/rules'
import real from './fixtures/tcpdump/real-wsl-https.txt?raw'
import datedExpected from './fixtures/tcpdump/timing-tttt.json'
import dated from './fixtures/tcpdump/timing-tttt.txt?raw'
import refused from './fixtures/tcpdump/refused.txt?raw'

it('formatDurationがms・秒の桁数と四捨五入を適用する', () => {
  expect([0, 30036, 519781, 999949, 1000000, 1234567].map(formatDuration)).toEqual([
    '0.0 ms', '30.0 ms', '519.8 ms', '999.9 ms', '1.00 s', '1.23 s',
  ])
  expect(formatDuration(50)).toBe('0.1 ms')
  expect(formatDuration(1_235_000)).toBe('1.24 s')
})

it('strokeWidthが端点・範囲・単調増加を満たす', () => {
  expect(strokeWidth(0, 1_000)).toBe(1.5)
  expect(strokeWidth(1_000, 1_000)).toBe(6)
  expect(strokeWidth(100, 0)).toBe(1.5)
  expect(strokeWidth(1, 99)).toBeCloseTo(1.5 + 4.5 * Math.log10(2) / 2)
  const widths = [0, 1, 10, 100, 1_000].map((bytes) => strokeWidth(bytes, 1_000))
  widths.forEach((width, index) => {
    expect(width).toBeGreaterThanOrEqual(1.5)
    expect(width).toBeLessThanOrEqual(6)
    if (index > 0) expect(width).toBeGreaterThan(widths[index - 1])
  })
})

it('日付なしの午前0時越えで200msを測る', () => {
  const undated = dated.replace(/^\d{4}-\d{2}-\d{2} /gm, '')
  const [first, second] = parseTcpdump(undated)
  expect(first).toMatchObject({ timestampUs: 86_399_900_000 })
  expect(second).toMatchObject({ timestampUs: 86_400_100_000 })
  const [{ finding }] = analyzeRules(undated).findings
  const { arrows } = layoutSequence(finding)
  expect(arrows[1].atUs - arrows[0].atUs).toBe(200_000)
  expect(arrows[1].elapsed).toBe('+200.0 ms')
})

it('-ttttの暦日差を読み、存在しない日付を未解釈にする', () => {
  const [{ finding }] = analyzeRules(dated).findings
  const { arrows, duration, rtt } = layoutSequence(finding)
  expect(arrows.map(({ atUs }) => atUs)).toEqual(datedExpected.timing.atUs)
  expect(duration).toBe(datedExpected.timing.duration)
  expect(rtt).toBe(datedExpected.timing.rtt)

  const invalid = dated.split('\n')[0].replace('2026-12-06', '2026-02-29')
  expect(parseLine(invalid)).toEqual({ kind: 'unparsed', raw: invalid })
})

it('データ矢印を最初のデータ時刻順に描き、同時刻は左から右を優先する', () => {
  const [{ finding }] = analyzeRules(dated).findings
  const { arrows, leftX, rightX } = layoutSequence(finding)
  expect(arrows.slice(3).map(({ startX, endX, elapsed }) => [startX, endX, elapsed])).toEqual([
    [rightX, leftX, '+230.0 ms'],
    [leftX, rightX, '+245.0 ms'],
  ])

  const [{ finding: simultaneous }] = analyzeRules(dated.replace('00:00:00.145000', '00:00:00.130000')).findings
  expect(layoutSequence(simultaneous).arrows.slice(3).map(({ startX, elapsed }) => [startX, elapsed])).toEqual([
    [leftX, '+230.0 ms'],
    [rightX, '+230.0 ms'],
  ])
})

it('ラベル矩形が矢印の上かつ左右の線の間に収まり、上下に重ならない', () => {
  const [{ finding }] = analyzeRules(dated).findings
  const { arrows, leftX, rightX } = layoutSequence(finding)
  arrows.forEach(({ labelBox, y, strokeWidth: weight }, index) => {
    expect(labelBox.x).toBeGreaterThan(leftX)
    expect(labelBox.x + labelBox.width).toBeLessThan(rightX)
    expect(labelBox.y + labelBox.height).toBeLessThan(y - weight / 2)
    if (index > 0) {
      const above = arrows[index - 1].labelBox
      expect(above.y + above.height).toBeLessThan(labelBox.y)
    }
  })
})

it('5接続の継続・RTTと、矢印がある接続のatUsの起点・順序が表と一致する', () => {
  const timing = new Map([
    [47528, { duration: '519.8 ms', rtt: '30.0 ms' }],
    [38016, { duration: '982.7 ms', rtt: '43.7 ms' }],
    [38790, { duration: '32.6 ms', rtt: undefined }],
    [42056, { duration: '33.3 ms', rtt: undefined }],
    [42046, { duration: '35.2 ms', rtt: undefined }],
  ])
  const { findings } = analyzeRules(real)
  expect(findings).toHaveLength(timing.size)
  for (const { finding } of findings) {
    const port = timing.has(finding.client.port) ? finding.client.port : finding.server.port
    const { arrows, duration, rtt } = layoutSequence(finding)
    expect({ duration, rtt }, `接続 ${port}`).toEqual(timing.get(port))
    if (port === 42056 || port === 42046) {
      expect(arrows).toEqual([])
      continue
    }
    expect(arrows[0].atUs).toBe(0)
    expect(arrows[0].elapsed).toBe('+0.0 ms')
    expect(arrows.every(({ atUs }) => Number.isInteger(atUs))).toBe(true)
    arrows.slice(1).forEach(({ atUs }, index) => expect(atUs).toBeGreaterThanOrEqual(arrows[index].atUs))
  }
})

it('カードが継続と成功時のRTTを表示し、共通の線幅尺度をSVGに反映する', () => {
  const { findings } = analyzeRules(real)
  const [partial, completed] = findings
  const maxBytes = 189099
  const render = ({ rule, finding }: typeof completed) => renderToStaticMarkup(
    <DataScaleContext.Provider value={maxBytes}>{rule.render(finding)}</DataScaleContext.Provider>,
  )
  const completedHtml = render(completed)
  expect(completedHtml).toContain('継続 519.8 ms')
  expect(completedHtml).toContain('RTT 30.0 ms')
  expect(completedHtml).toContain('+0.0 ms')
  expect(completedHtml).toContain('stroke-width="1.5"')
  expect(completedHtml).toContain(`stroke-width="${strokeWidth(5828, maxBytes)}"`)
  expect(render(partial)).not.toContain('RTT ')
  expect(render(analyzeRules(refused).findings[0])).not.toContain('RTT ')

  const largest = findings.find(({ finding }) => finding.client.port === 38016)
  expect(largest).toBeDefined()
  if (largest) expect(render(largest)).toContain('stroke-width="6"')
})
