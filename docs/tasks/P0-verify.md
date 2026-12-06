# P0: verify スクリプト

先に `docs/RULES.md` を読むこと。

## 目的
完了の定義を、1コマンド(`npm run verify`)にする。

## 作るもの
1. `package.json` に追加:
   `"verify": "npm run typecheck && npm test && npm run build && node scripts/verify.mjs"`
2. `scripts/verify.mjs`(ESM、Node 標準モジュールのみ。新規パッケージ禁止)。
   次を検査して、1つでも失敗したら理由を出して `exit 1`:
   1. `dist/index.html` に `connect-src 'none'` が含まれる
   2. `package.json` の `dependencies` のキーが `react`, `react-dom` だけ
   3. `src/` 以下の `.ts` / `.tsx` に `fetch(`, `XMLHttpRequest`, `WebSocket`, `EventSource`, `sendBeacon`, `dangerouslySetInnerHTML`, `innerHTML` が無い
   4. `src/` 以下に `https?://` が無い(`www.w3.org` を含む行は除外)
   5. `tests/fixtures/` 以下の全ファイルに、次の正規表現のどれにも一致しない行が無い:
      - `/172\.(1[6-9]|2\d|3[01])\./`
      - `/192\.168\./`
      - `/(^|[^0-9.])10\.\d+\.\d+\.\d+/`
      - `/wasu/i`
      - `/00:15:5d/i`
   6. `tests/fixtures/` 以下の全ファイルに現れる MAC アドレスは、`00:00:5e:00:53:xx` か `ff:ff:ff:ff:ff:ff` だけ。
      MAC の検出は `/(?<![0-9a-f:])([0-9a-f]{2}:){5}[0-9a-f]{2}(?![0-9a-f:])/gi`(大文字小文字は区別しない)
   失敗時は、ファイル名と行番号を出す。

## 既存 fixture の修正(この1件だけ編集してよい)
検査6に違反する MAC が既存の fixture にあれば(`tests/fixtures/tcpdump/mixed-unparsed.txt` の7行目で報告済み)、
その MAC の文字列だけを `00:00:5e:00:53:01` に置き換える(同じファイルに別の MAC があれば `:02`, `:03` と順に)。
- 行の他の部分は変えない
- 期待値の JSON に同じ MAC の文字列があれば、同じ置換をする。それ以外の期待値は変えない
- 置換のあとも、既存のテストが全部通ること

## 前提
`tests/fixtures/tcpdump/real-wsl-https.txt` は P1 で使うファイル。P0 の間は置いていない前提。
もし置いてあって、対応する期待値 JSON が無いせいでテストが落ちたら、直さずに止めて報告する。

## 範囲外
上の MAC 置換以外は、既存の実装・テスト・fixture を変更しない。

## 完了条件
- `npm run verify` が exit 0
- 手元で次を確認して、確認後に元へ戻す(コミットしない):
  - tests/fixtures 内の適当なファイルに `192.168.0.1` を1行足すと `exit 1` になる
  - 同じく、`aa:bb:cc:dd:ee:ff` を1行足すと `exit 1` になる
- 最終回答に、検査6項目それぞれの動作確認結果を書く
