import react from '@vitejs/plugin-react'
import { defineConfig, type Plugin } from 'vite'

const buildCsp: Plugin = {
  name: 'build-csp',
  apply: 'build',
  transformIndexHtml(html) {
    const policy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; base-uri 'none'; form-action 'none'"
    const meta = `<meta http-equiv="Content-Security-Policy" content="${policy}">`
    return html.replace('<head>', `<head>\n    ${meta}`)
  },
}

export default defineConfig({
  base: './',
  plugins: [react(), buildCsp],
})
