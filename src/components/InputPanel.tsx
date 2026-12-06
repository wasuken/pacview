import { useId } from 'react'

interface InputPanelProps {
  value: string
  onChange: (value: string) => void
  onAnalyze: () => void
  onSample: () => void
  onClear: () => void
}

export function InputPanel({ value, onChange, onAnalyze, onSample, onClear }: InputPanelProps) {
  const inputId = useId()
  const hintId = useId()

  return (
    <form
      className="input-panel"
      onSubmit={(event) => {
        event.preventDefault()
        onAnalyze()
      }}
    >
      <h2><label htmlFor={inputId}>tcpdump 出力</label></h2>
      <p className="input-hint" id={hintId}>
        <code>tcpdump -nn</code> の IPv4 TCP 行を貼り付けてください。<code>-tttt</code> 形式にも対応しています。
      </p>
      <textarea
        id={inputId}
        aria-describedby={hintId}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        rows={8}
        spellCheck={false}
        autoComplete="off"
        autoCapitalize="off"
        placeholder="12:34:56.789012 IP 192.0.2.10.51234 > 198.51.100.20.443: Flags [S], seq 1000, win 64240, length 0"
      />
      <div className="input-actions">
        <button type="submit" className="primary-button">図にする</button>
        <button type="button" onClick={onSample}>サンプルを入れる</button>
        <button type="button" onClick={onClear}>クリア</button>
      </div>
    </form>
  )
}
