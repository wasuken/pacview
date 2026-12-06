import { Children, isValidElement, type ReactNode } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it, vi } from 'vitest'
import { Overview, ShareBar, Timeline } from '../src/components/Overview'
import { analyzeRules } from '../src/rules'
import { classifyUnparsed, formatPercent, mergeSmall, summarize, timelineLayout } from '../src/summary'
import real from './fixtures/tcpdump/real-wsl-https.txt?raw'

const cardId = 'conn-192_0_2_10-47528-198_51_100_20-443'

it('formatPercentが小数1桁と0.1%未満を表示する', () => {
  expect([0.964, 0.0003, 0, 1, 0.001].map(formatPercent)).toEqual([
    '96.4%', '<0.1%', '0.0%', '100.0%', '0.1%',
  ])
})

it('未解釈の10行をARP 2・IPv4 4・IPv6 4に分類する', () => {
  const { outside } = analyzeRules(real)
  const protocols = outside.map(({ raw }) => classifyUnparsed(raw))
  expect(protocols).toHaveLength(10)
  expect(protocols.filter((protocol) => protocol === 'ARP')).toHaveLength(2)
  expect(protocols.filter((protocol) => protocol === 'IPv4(TCP以外)')).toHaveLength(4)
  expect(protocols.filter((protocol) => protocol === 'IPv6')).toHaveLength(4)
  expect(protocols).not.toContain('その他')
  expect(classifyUnparsed('2026-12-06 19:57:02.819051 IP 192.0.2.1.53 > 198.51.100.20.53000')).toBe('IPv4(TCP以外)')
  expect(classifyUnparsed('時刻なし IP 192.0.2.1')).toBe('その他')
})

it('1%未満の区画をまとめ、実割合を保ちながら描画幅を1%以上にする', () => {
  const common = [{ label: 'TCP', value: 995 }, { label: 'IPv6', value: 3 }, { label: 'ARP', value: 2 }]
  const [main, other] = mergeSmall(common)
  expect(other).toMatchObject({ label: 'その他(IPv6、ARP)', share: 0.005, width: 0.01, value: 5 })
  expect(main.width + other.width).toBeCloseTo(1)
  expect(other.x).toBeCloseTo(main.width)
  expect(mergeSmall([{ label: 'ARP', value: 1 }, { label: 'TCP', value: 99 }]).map(({ label }) => label))
    .toEqual(['TCP', 'ARP'])
  expect(mergeSmall([{ label: 'その他', value: 99 }, { label: 'TCP', value: 1 }]).map(({ label }) => label))
    .toEqual(['TCP', 'その他'])
})

it('実フィクスチャの3本の割合バーが期待値表と一致する', () => {
  const summary = summarize(analyzeRules(real))
  const labels = (segments: typeof summary.protocols) => segments.map(({ label, value, share }) =>
    [label, value, formatPercent(share)],
  )

  expect(labels(summary.protocols)).toEqual([
    ['TCP', 264, '96.4%'],
    ['IPv4(TCP以外)', 4, '1.5%'],
    ['IPv6', 4, '1.5%'],
    ['その他(ARP)', 2, '0.7%'],
  ])
  expect(labels(summary.connections)).toEqual([
    ['38016 → 198.51.100.20:443', 193595, '94.9%'],
    ['47528 → 198.51.100.20:443', 10290, '5.0%'],
    ['その他(1接続)', 60, '<0.1%'],
  ])
  expect(labels(summary.directions)).toEqual([
    ['サーバ→クライアント', 194927, '95.6%'],
    ['クライアント→サーバ', 8958, '4.4%'],
  ])
  expect([summary.protocols, summary.connections, summary.directions].map((segments) =>
    segments.reduce((sum, { value }) => sum + value, 0),
  )).toEqual([274, 203945, 203885])
})

it('タイムラインの開始・終了時刻、順序、目盛りが期待値表と一致する', () => {
  const findings = analyzeRules(real).findings.map(({ finding }) => finding)
  const layout = timelineLayout([...findings].reverse())
  expect(layout.durationUs).toBe(10_880_626)
  expect(layout.ticks).toEqual(['+0.0 ms', '+5.44 s', '+10.88 s'])
  expect(layout.rows.map(({ label, startUs, endUs }) => [label, startUs, endUs])).toEqual([
    ['198.51.100.20:443 → 192.0.2.10:38790', 0, 32560],
    ['47528 → 198.51.100.20:443', 898138, 1417919],
    ['192.0.2.10:42056 → 198.51.100.20:443', 1246566, 1279822],
    ['192.0.2.10:42046 → 198.51.100.20:443', 1470333, 1505525],
    ['38016 → 198.51.100.20:443', 9897900, 10880626],
  ])
  const instant = { ...findings[0], packets: [findings[0].packets[0]] }
  expect(timelineLayout([instant]).rows[0]).toMatchObject({ x: 0, width: 2 })
})

it('割合バーの名前・割合・実数とタイムラインの5行を描画する', () => {
  const analysis = analyzeRules(real)
  const html = renderToStaticMarkup(<Overview analysis={analysis} onSelect={() => {}} />)
  expect(html).toContain('TCP</span><span class="share-detail">96.4% / 264 パケット')
  expect(html).toContain('その他(ARP)')
  expect(html).toContain('その他(1接続)')
  expect(html).toContain('&lt;0.1% / 60 B')
  expect(html).toContain('ハンドシェイクが見えた接続のみ')
  expect(html).toContain('途中から')
  expect(html).toContain('+10.88 s')
  expect(html.match(/class="timeline-row"/g)).toHaveLength(5)
})

it('47528のカードに指定のidを付ける', () => {
  const finding = analyzeRules(real).findings.find(({ finding }) => finding.client.port === 47528)
  expect(finding).toBeDefined()
  if (finding) expect(renderToStaticMarkup(finding.rule.render(finding.finding))).toContain(`<article id="${cardId}"`)
})

interface ControlProps {
  children?: ReactNode
  'aria-controls'?: string
  onClick?: () => void
}

function controlsIn(node: ReactNode): ControlProps[] {
  const controls: ControlProps[] = []
  Children.forEach(node, (child) => {
    if (!isValidElement<ControlProps>(child)) return
    if (child.type === 'button') controls.push(child.props)
    controls.push(...controlsIn(child.props.children))
  })
  return controls
}

it('接続別の区画とタイムラインのボタンが対応するカードidを選択する', () => {
  const analysis = analyzeRules(real)
  const onSelect = vi.fn()
  const bar = ShareBar({ label: '接続別', segments: summarize(analysis).connections, unit: 'B', onSelect })
  const timeline = Timeline({ layout: timelineLayout(analysis.findings.map(({ finding }) => finding)), onSelect })
  const barControls = controlsIn(bar)
  const timelineControls = controlsIn(timeline)

  expect(barControls).toHaveLength(2)
  expect(timelineControls).toHaveLength(5)
  barControls.find((control) => control['aria-controls'] === cardId)?.onClick?.()
  timelineControls.find((control) => control['aria-controls'] === cardId)?.onClick?.()
  expect(onSelect.mock.calls).toEqual([[cardId], [cardId]])
})
