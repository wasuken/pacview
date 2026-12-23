import { Fragment, useReducer, useState } from 'react'
import { analyzeRules, type RuleAnalysis } from '../rules'
import { InputPanel } from './InputPanel'
import { ArrowSelectionContext, DetailDrawer, drawerReducer } from './DetailDrawer'
import { Overview } from './Overview'
import { DataScaleContext } from './SequenceDiagram'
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
  if (analysis === null) return 'ファイルを選ぶか、tcpdump の出力を貼り付けて「図にする」を押してください。'
  if (analysis.parsedCount === 0) return '解釈できる IPv4 TCP 行がありませんでした。'
  return `${analysis.findings.length} 件の接続`
}

function scrollToConnection(cardId: string) {
  document.getElementById(cardId)?.scrollIntoView({ behavior: 'smooth' })
}

export function App() {
  const [input, setInput] = useState('')
  const [analysis, setAnalysis] = useState<RuleAnalysis | null>(null)
  const [isLoadingFile, setIsLoadingFile] = useState(false)
  const [fileError, setFileError] = useState('')
  const [selection, dispatch] = useReducer(drawerReducer, null)
  const maxBytes = analysis?.findings.reduce((maximum, { finding }) => {
    const { leftToRight, rightToLeft } = finding.lifecycle.data
    return Math.max(maximum, leftToRight.bytes, rightToLeft.bytes)
  }, 0)

  async function loadFile(file: File) {
    setFileError('')
    setIsLoadingFile(true)
    try {
      // Allow a paint before reading and analyzing even a small file.
      await new Promise<void>((resolve) => {
        requestAnimationFrame(() => requestAnimationFrame(() => resolve()))
      })
      const contents = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer())
      if (contents.includes('\0')) {
        setFileError('tcpdump のテキスト出力を選んでください。')
        return
      }
      if (contents.trim() === '') {
        setFileError('ファイルが空です。tcpdump の出力が入ったファイルを選んでください。')
        return
      }
      const nextAnalysis = analyzeRules(contents)
      setInput(contents)
      setAnalysis(nextAnalysis)
      dispatch({ type: 'close' })
    } catch {
      setFileError('ファイルを処理できませんでした。UTF-8 のテキストファイルを選んでください。')
    } finally {
      setIsLoadingFile(false)
    }
  }

  return (
    <div className={selection ? 'page page--drawer' : 'page'}>
      <header className="page-header">
        <p className="app-name">PacView</p>
        <h1>TCP接続ビューア</h1>
        <p className="subtitle">tcpdump のテキストから、TCP接続ごとのハンドシェイク、データ交換、切断を図にします。</p>
        <p className="privacy">入力はブラウザの外に送信されません</p>
      </header>
      <main className="workspace">
        <InputPanel
          value={input}
          isLoadingFile={isLoadingFile}
          fileError={fileError}
          onLoadFile={loadFile}
          onChange={setInput}
          onAnalyze={() => {
            setFileError('')
            dispatch({ type: 'close' })
            setAnalysis(input === '' ? null : analyzeRules(input))
          }}
          onSample={() => {
            setFileError('')
            setInput(sample)
          }}
          onClear={() => {
            setFileError('')
            setInput('')
            setAnalysis(null)
            dispatch({ type: 'close' })
          }}
        />
        <section className="results" aria-labelledby="results-heading">
          <h2 id="results-heading">接続結果</h2>
          <p className={analysis?.findings.length ? 'result-count' : 'empty'} role="status">
            {resultMessage(analysis)}
          </p>
          {analysis && <Overview analysis={analysis} onSelect={scrollToConnection} />}
          {analysis?.findings.length ? (
            <ArrowSelectionContext.Provider value={dispatch}>
              <DataScaleContext.Provider value={maxBytes}>
                <div className="connection-list">
                  {analysis.findings.map(({ rule, finding }) => (
                    <Fragment key={`${rule.id}:${finding.id}`}>{rule.render(finding)}</Fragment>
                  ))}
                </div>
              </DataScaleContext.Provider>
            </ArrowSelectionContext.Provider>
          ) : null}
          <UnparsedList lines={analysis?.outside ?? []} />
        </section>
      </main>
      {selection && <DetailDrawer selection={selection} dispatch={dispatch} />}
    </div>
  )
}
