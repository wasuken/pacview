import { splitTcpdumpLines, type ParsedLine } from '../parse/tcpdump'
import { tcpRule } from './tcp'
import type { Finding, Packet, Rule } from './types'

export const rules: Rule[] = [tcpRule]

export interface RuleAnalysis {
  findings: Array<{ rule: Rule; finding: Finding }>
  outside: ParsedLine[]
  parsedCount: number
}

export function analyzeRules(text: string): RuleAnalysis {
  // Replacing a rule keeps its position in the registration order.
  const activeRules = [...new Map(rules.map((rule) => [rule.id, rule])).values()]
  const buckets = new Map<Rule, Packet[]>(activeRules.map((rule) => [rule, []]))
  let parsedCount = 0

  const lines = splitTcpdumpLines(text).map((raw): ParsedLine => {
    for (const [rule, packets] of buckets) {
      const packet = rule.parse(raw)
      if (packet !== null) {
        packets.push(packet)
        parsedCount++
        return packet
      }
    }

    return { kind: 'unparsed', raw }
  })

  const findings = [...buckets].flatMap(([rule, packets]) =>
    rule.analyze(packets).map((finding) => ({ rule, finding })),
  )
  const included = new Set(findings.flatMap(({ finding }) => finding.packets))

  return {
    findings,
    outside: lines.filter((line) => line.raw.trim() !== '' && (line.kind !== 'tcp' || !included.has(line))),
    parsedCount,
  }
}
