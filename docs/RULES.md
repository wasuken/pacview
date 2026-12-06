# pacview 共通ルール(毎回、最初に読む)

## 目的
tcpdump の出力を貼ると図になる、ブラウザだけで動く公開ツール。静的サイトとして配る。

## 絶対に守る(破りそうになったら、作業を止めて理由を報告)
1. ブラウザから外へ通信しない。`fetch` / `XMLHttpRequest` / `WebSocket` / `EventSource` / `sendBeacon` を使わない。
   CSP は `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; base-uri 'none'; form-action 'none'`。
   ビルド時だけ index.html に入れる(Vite プラグイン、`apply: 'build'`)。
2. dependencies は `react`, `react-dom` のみ。devDependencies は `typescript`, `vite`, `@vitejs/plugin-react`, `vitest`, `@types/react`, `@types/react-dom` のみ。
   これ以外を足したくなったら、足さずに理由を書いて止める。
3. SVG は JSX で描く。`dangerouslySetInnerHTML` と `innerHTML` を使わない。
4. 実在の環境情報をリポジトリに入れない(コード、テスト、fixture、ドキュメントの全部)。
   - IP は RFC 5737 の範囲だけ: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
   - MAC は `00:00:5e:00:53:xx`(ブロードキャスト `ff:ff:ff:ff:ff:ff` は可)、ホスト名は `host-a` 形式
   - 禁止: 172.16〜31、192.168、10.x、実在のホスト名
5. 外部 URL を `src/` に書かない(`www.w3.org` の名前空間だけ可)。

## 構成(目安。既存の名前があればそれに合わせる)
```
src/parse/        行 → Packet (純関数)
src/analyze/      Packet[] → Finding[] (純関数)
src/render/       Finding → レイアウト計算 (純関数)
src/components/   React (App, InputPanel, ConnectionCard, StatusBadge, SequenceDiagram, UnparsedList)
src/rules/        Rule registry (P1 で追加)
tests/fixtures/tcpdump/   *.txt と期待値 *.json
```

## Rule の規約(P1 以降)
```ts
type Rule = {
  id: string;
  parse(line: string): Packet | null;
  analyze(packets: Packet[]): Finding[];
  render(f: Finding): React.ReactNode;
};
```
- `rules: Rule[]` はビルド時の配列。実行時プラグインは作らない。
- 各行は登録順に `parse` へ渡し、最初に null 以外を返した Rule がその行の持ち主。全部 null なら「未解釈」。
- 同じ `id` を後から登録したら、先のものを置き換える。
- parse / analyze / layout は純関数にする。

## テスト
- vitest。fixture(txt) と期待値(json) のゴールデンテスト。
- コンポーネントは `react-dom/server` の `renderToStaticMarkup` でスモークテスト。
- 期待値と実装が食い違ったとき、期待値を実装に合わせて書き換えない。作業を止めて、どの行がどう食い違ったかを報告する。

## 完了の定義
`npm run verify` が exit 0。(P0 で作る。無い間は `npm run typecheck && npm test && npm run build`)

## 作業の約束
- 指示されたタスクファイルの範囲だけ変更する。範囲外の改善は、最終回答に「提案」として書く。
- 既存のテストは、タスクファイルが明示したとき以外は変更・削除しない。
- fixture の中身を編集しない(タスクファイルが明示した行だけは除く)。
- 最終回答に書くこと: 変更したファイル / 追加したテスト名 / verify の結果 / 食い違いがあればその行。
