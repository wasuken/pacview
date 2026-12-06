import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

const forbiddenSource = /fetch\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon|dangerouslySetInnerHTML|innerHTML/
const externalUrl = /https?:\/\//
const forbiddenFixtures = [
  [/172\.(1[6-9]|2\d|3[01])\./, 'プライベート IPv4 アドレス'],
  [/192\.168\./, 'プライベート IPv4 アドレス'],
  [/(^|[^0-9.])10\.\d+\.\d+\.\d+/, 'プライベート IPv4 アドレス'],
  [/wasu/i, '禁止ホスト名パターン'],
  [/00:15:5d/i, '禁止 MAC アドレスパターン'],
]
const macAddress = /(?<![0-9a-f:])([0-9a-f]{2}:){5}[0-9a-f]{2}(?![0-9a-f:])/gi
const allowedMac = /^(?:00:00:5e:00:53:[0-9a-f]{2}|ff:ff:ff:ff:ff:ff)$/i

function report(file, line, reason) {
  console.error(`${file}:${line}: ${reason}`)
  process.exitCode = 1
}

function* filesIn(directory) {
  const entries = readdirSync(directory, { withFileTypes: true })
  for (const entry of entries) {
    const path = join(directory, entry.name)
    if (entry.isDirectory()) yield* filesIn(path)
    if (entry.isFile()) yield path
  }
}

function readLines(file) {
  return readFileSync(file, 'utf8').split(/\r\n|\n|\r/)
}

function verify() {
  const index = 'dist/index.html'
  const html = readFileSync(index, 'utf8')
  if (!html.includes("connect-src 'none'")) {
    const cspLine = html.split('\n').findIndex((line) => line.includes('Content-Security-Policy'))
    report(index, Math.max(1, cspLine + 1), "connect-src 'none' が見つかりません")
  }

  const manifest = 'package.json'
  const packageJson = readFileSync(manifest, 'utf8')
  const { dependencies } = JSON.parse(packageJson)
  const keys = Object.keys(dependencies ?? {})
  if (keys.length !== 2 || !keys.includes('react') || !keys.includes('react-dom')) {
    const dependenciesLine = packageJson.split('\n').findIndex((line) => /"dependencies"\s*:/.test(line))
    report(manifest, Math.max(1, dependenciesLine + 1), 'dependencies には react と react-dom のみ指定できます')
  }

  for (const file of filesIn('src')) {
    const isTypeScript = /\.tsx?$/.test(file)
    readLines(file).forEach((line, index) => {
      const forbidden = isTypeScript ? line.match(forbiddenSource) : null
      if (forbidden) report(file, index + 1, `禁止APIに一致しました (${forbidden[0]})`)
      if (externalUrl.test(line) && !line.includes('www.w3.org')) {
        report(file, index + 1, '外部URLが含まれています')
      }
    })
  }

  for (const file of filesIn('tests/fixtures')) {
    readLines(file).forEach((line, index) => {
      for (const [pattern, reason] of forbiddenFixtures) {
        if (pattern.test(line)) report(file, index + 1, reason)
      }
      for (const [address] of line.matchAll(macAddress)) {
        if (!allowedMac.test(address)) report(file, index + 1, '許可範囲外の MAC アドレス')
      }
    })
  }
}

try {
  verify()
} catch (error) {
  report(error.path ?? 'package.json', 1, error.message)
}
