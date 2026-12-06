import { Fragment, useState } from 'react'
import { analyzeRules, type RuleAnalysis } from '../rules'
import { InputPanel } from './InputPanel'
import { UnparsedList } from './UnparsedList'

const sample = [
  '12:34:56.789012 IP 192.0.2.10.51234 > 198.51.100.20.443: Flags [S], seq 1000, win 64240, options [mss 1460,sackOK], length 0',
  '12:34:56.802105 IP 198.51.100.20.443 > 192.0.2.10.51234: Flags [S.], seq 4800, ack 1001, win 65160, length 0',
  '12:34:56.802194 IP 192.0.2.10.51234 > 198.51.100.20.443: Flags [.], ack 1, win 502, length 0',
  '12:34:56.820943 IP 192.0.2.10.51235 > 203.0.113.42.443: Flags [S], seq 2000, win 64240, length 0',
  '12:34:56.835200 IP 203.0.113.42.443 > 192.0.2.10.51235: Flags [R.], ack 2001, win 0, length 0',
  '12:34:56.849100 IP 198.51.100.20.443 > 192.0.2.10.51234: Flags [P.], seq 1:33, ack 1, win 510, length 32',
].join('\n')

function resultMessage(analysis: RuleAnalysis | null): string {
  if (analysis === null) return 'tcpdump の出力を貼り付けて「図にする」を押してください。'
  if (analysis.parsedCount === 0) return '解釈できる IPv4 TCP 行がありませんでした。'
  if (analysis.findings.length === 0) return 'ハンドシェイクの開始や応答を示す行がありませんでした。'
  return `${analysis.findings.length} 件の接続`
}

export function App() {
  const [input, setInput] = useState('')
  const [analysis, setAnalysis] = useState<RuleAnalysis | null>(null)

  return (
    <div className="page">
      <header className="page-header">
        <p className="app-name">PacView</p>
        <h1>TCPハンドシェイクビューア</h1>
        <p className="subtitle">tcpdump のテキストから、接続ごとの 3 ウェイハンドシェイクを図にします。</p>
        <p className="privacy">入力はブラウザの外に送信されません</p>
      </header>
      <main className="workspace">
        <InputPanel
          value={input}
          onChange={setInput}
          onAnalyze={() => setAnalysis(input === '' ? null : analyzeRules(input))}
          onSample={() => setInput(sample)}
          onClear={() => {
            setInput('')
            setAnalysis(null)
          }}
        />
        <section className="results" aria-labelledby="results-heading">
          <h2 id="results-heading">接続結果</h2>
          <p className={analysis?.findings.length ? 'result-count' : 'empty'} role="status">
            {resultMessage(analysis)}
          </p>
          {analysis?.findings.length ? (
            <div className="connection-list">
              {analysis.findings.map(({ rule, finding }) => (
                <Fragment key={`${rule.id}:${finding.id}`}>{rule.render(finding)}</Fragment>
              ))}
            </div>
          ) : null}
          <UnparsedList lines={analysis?.outside ?? []} />
        </section>
      </main>
    </div>
  )
}
