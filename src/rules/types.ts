import type { ReactNode } from 'react'
import type { Endpoint, TcpLine } from '../parse/tcpdump'

export type Packet = TcpLine

export type HandshakeStatus = 'success' | 'no-response' | 'refused' | 'incomplete'

export interface Connection {
  id: string
  client: Endpoint
  server: Endpoint
  status: HandshakeStatus
  packets: TcpLine[]
}

export type Finding = Connection

export type Rule = {
  id: string
  parse(line: string): Packet | null
  analyze(packets: Packet[]): Finding[]
  render(finding: Finding): ReactNode
}
