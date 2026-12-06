import type { HandshakeStatus } from '../analyze/handshake'

const labels: Record<HandshakeStatus, string> = {
  success: '成功',
  'no-response': '応答なし',
  refused: '拒否',
  incomplete: '不完全',
}

export function StatusBadge({ status }: { status: HandshakeStatus }) {
  return <span className={`status-badge status-badge--${status}`}>{labels[status]}</span>
}
