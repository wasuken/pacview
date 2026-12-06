import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { analyzeHandshake } from '../src/analyze/handshake'
import { App } from '../src/components/App'
import { ConnectionCard } from '../src/components/ConnectionCard'
import { StatusBadge } from '../src/components/StatusBadge'
import { UnparsedList } from '../src/components/UnparsedList'
import { parseTcpdump } from '../src/parse/tcpdump'
import normal from './fixtures/tcpdump/normal.txt?raw'

it('未入力の案内とラベル付き入力欄を表示する', () => {
  const html = renderToStaticMarkup(<App />)
  expect(html).toContain('入力はブラウザの外に送信されません')
  expect(html).toContain('貼り付けて「図にする」を押してください')
  expect(html).toMatch(/<label for="([^"]+)">tcpdump 出力<\/label>[\s\S]+<textarea id="\1"/)
})

it('4種類の状態バッジを文字で表示する', () => {
  const html = renderToStaticMarkup(
    <>
      <StatusBadge status="success" />
      <StatusBadge status="no-response" />
      <StatusBadge status="refused" />
      <StatusBadge status="incomplete" />
    </>,
  )
  for (const label of ['成功', '応答なし', '拒否', '不完全']) {
    expect(html).toContain(`>${label}</span>`)
  }
})

it('接続カードに見出し・状態・タイトル付きのSVGを表示する', () => {
  const [connection] = analyzeHandshake(parseTcpdump(normal)).connections
  const html = renderToStaticMarkup(<ConnectionCard connection={connection} />)
  expect(html).toContain('192.0.2.10:51234')
  expect(html).toContain('198.51.100.20:443')
  expect(html).toContain('成功')
  expect(html).toMatch(/<svg[^>]+>[\s\S]*<title/)
  expect(html).toContain('SYN-ACK [S.]')
  expect(html).toContain('12:34:56.790012')
})

it('対象外・未解釈の件数を表示し script をエスケープする', () => {
  const { outside } = analyzeHandshake(parseTcpdump('<script>alert(1)</script>\n\n'))
  const html = renderToStaticMarkup(<UnparsedList lines={outside} />)
  expect(html).toContain('（2 件）')
  expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;')
  expect(html).not.toContain('<script>')
  expect(html).toContain('aria-label="空行"')
})
