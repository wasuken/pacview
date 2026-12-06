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

export interface TrafficTotal {
  packets: number
  bytes: number
}

export interface TcpLifecycle {
  midstream: boolean
  handshake: TcpLine[]
  data: {
    leftToRight: TrafficTotal
    rightToLeft: TrafficTotal
  }
  firstDataUs: Partial<Record<'leftToRight' | 'rightToLeft', number>>
  dataLines: Record<'leftToRight' | 'rightToLeft', number[]>
  ackCount: number
  ending: 'fin' | 'rst' | 'none'
  closing: TcpLine[]
}

export interface Finding extends Connection {
  lifecycle: TcpLifecycle
}

export type Rule = {
  id: string
  parse(line: string): Packet | null
  analyze(packets: Packet[]): Finding[]
  render(finding: Finding): ReactNode
}
