import type { ParsedLine } from '../parse/tcpdump'

export function UnparsedList({ lines }: { lines: readonly ParsedLine[] }) {
  return (
    <details className="outside">
      <summary>対象外・未解釈 <span>（{lines.length} 件）</span></summary>
      {lines.length ? (
        <ul className="raw-lines" aria-label="対象外・未解釈の行">
          {lines.map(({ raw }, index) => (
            <li key={index}><code aria-label={raw === '' ? '空行' : undefined}>{raw}</code></li>
          ))}
        </ul>
      ) : (
        <p>対象外・未解釈の行はありません。</p>
      )}
    </details>
  )
}
