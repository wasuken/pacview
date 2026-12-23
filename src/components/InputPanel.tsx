import { useId, useRef } from 'react'

interface InputPanelProps {
  value: string
  isLoadingFile: boolean
  fileError: string
  onLoadFile: (file: File) => void
  onChange: (value: string) => void
  onAnalyze: () => void
  onSample: () => void
  onClear: () => void
}

export function InputPanel({
  value, isLoadingFile, fileError, onLoadFile, onChange, onAnalyze, onSample, onClear,
}: InputPanelProps) {
  const inputId = useId()
  const hintId = useId()
  const fileInput = useRef<HTMLInputElement>(null)

  return (
    <form
      className="input-panel"
      onSubmit={(event) => {
        event.preventDefault()
        if (!isLoadingFile) onAnalyze()
      }}
    >
      <h2><label htmlFor={inputId}>tcpdump 出力</label></h2>
      <p className="input-hint" id={hintId}>
        <code>tcpdump -nn</code> のテキストファイルを選ぶか、IPv4 TCP 行を貼り付けてください。
        <code>-tttt</code> 形式にも対応しています。
      </p>
      <textarea
        id={inputId}
        aria-describedby={hintId}
        value={value}
        disabled={isLoadingFile}
        onChange={(event) => onChange(event.target.value)}
        rows={8}
        spellCheck={false}
        autoComplete="off"
        autoCapitalize="off"
        placeholder="12:34:56.789012 IP 192.0.2.10.51234 > 198.51.100.20.443: Flags [S], seq 1000, win 64240, length 0"
      />
      <input
        ref={fileInput}
        type="file"
        hidden
        disabled={isLoadingFile}
        onChange={(event) => {
          const file = event.currentTarget.files?.[0]
          event.currentTarget.value = ''
          if (file) onLoadFile(file)
        }}
      />
      <div className="input-actions">
        <button type="submit" className="primary-button" disabled={isLoadingFile}>図にする</button>
        <button type="button" disabled={isLoadingFile} onClick={() => fileInput.current?.click()}>ファイルを選ぶ</button>
        <button type="button" disabled={isLoadingFile} onClick={onSample}>サンプルを入れる</button>
        <button type="button" disabled={isLoadingFile} onClick={onClear}>クリア</button>
      </div>
      <div className="file-status" role="status">
        {isLoadingFile && (
          <>
            <progress aria-label="読み込みと解析の進行状況" />
            <span>ファイルを読み込み・解析中…</span>
          </>
        )}
        {fileError && <span className="file-error">{fileError}</span>}
      </div>
    </form>
  )
}
