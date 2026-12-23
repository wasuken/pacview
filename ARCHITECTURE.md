<!-- Section layout inspired by https://architecture.md/ -->

<!--
出典: ARCHITECTURE.md Template by timajwilliams (https://github.com/timajwilliams/architecture)。
archmd により節・見出し・説明を再構成し、ID マーカーと更新ルールを追加。
SPDX-License-Identifier: Apache-2.0
ライセンス全文: https://www.apache.org/licenses/LICENSE-2.0.txt
再配布時はこの表示を保持し、Apache-2.0 全文と archmd notices の出典表示を同梱する。
この表示はテンプレート・ルールに適用され、記載対象プロジェクトのライセンスは指定しない。
-->

# Architecture Overview

<!-- arch:project-structure | Project layout | Map the main directories to their responsibilities. -->

## Project layout

- `src/parse/` — tcpdump のテキスト行を解析し、時刻を正規化する。
- `src/rules/` — 解析ルールの登録と接続単位の TCP 解析を担当する。
- `src/analyze/` — ハンドシェイク解析用のインターフェースを提供する。
- `src/render/` — シーケンス図の配置と矢印に対応するパケット情報を計算する。
- `src/summary/` — プロトコル別・接続別の集計とタイムラインを計算する。
- `src/components/` — React による入力・解析結果の表示を担当する。
- `src/main.tsx`、`src/styles.css` — アプリの起動と共通スタイルを担当する。
- `tests/` — 解析・表示のテストと tcpdump の fixture を配置する。
- `scripts/` — ビルド成果物とソースの検証を行う。
- `docs/` — 開発ルールとタスクの仕様を管理する。

<!-- arch:high-level-diagram | System map | Show the system overview and connections between major components. -->

## System map

```mermaid
flowchart TD
    Input[貼り付け・ローカルファイル] --> App[App]
    App --> Rules[ルールレジストリ]
    Rules --> Parse[tcpdump 解析]
    Rules --> TCP[TCP 接続解析]
    Rules --> Summary[接続集計・タイムライン]
    Rules --> Render[シーケンス図・パケット詳細]
    Summary --> UI[解析結果の表示]
    Render --> UI
```

<!-- arch:core-components | Components | Describe each central module and the responsibility it owns. -->

## Components

- `App.tsx` と `InputPanel.tsx` — テキスト入力と UTF-8 ファイル読み込み、解析結果の状態を管理する。
- `rules/index.ts` — 入力行を登録済みのルールへ振り分け、解析結果と対象外の行を返す。
- `parse/tcpdump.ts` と `rules/tcp.ts` — IPv4 TCP パケットの解釈、接続の分類、接続確立・通信・切断の解析を行う。
- `Overview.tsx` と `summary/index.ts` — 通信の集計と接続タイムラインを表示する。
- `ConnectionCard.tsx`、`SequenceDiagram.tsx` と `render/layout.ts` — 接続状態とパケットの流れを図示する。
- `DetailDrawer.tsx` と `render/arrowDetails.ts` — 選択した矢印に対応する元のパケット情報を表示する。
- `UnparsedList.tsx` — 解析結果に含まれなかった行を表示する。

<!-- arch:data-stores | Data stores | Name persistent stores and their tables or collections without detailed schemas. -->

<!-- arch:external-integrations | External services | Identify outside services and the reason each connection exists. -->

<!-- arch:deployment-infrastructure | Build and deploy | Outline where the system runs and how changes reach it. -->

## Build and deploy

Vite で静的サイトを `dist/` にビルドする。配信先はリポジトリから確認できない。

<!-- arch:decisions | Key decisions | Summarize each decision and its reason in one line. -->

<!-- arch:security-considerations | Security | Summarize access boundaries and protections for sensitive information. -->

## Security

入力の読み込みと解析はブラウザ内で完結する。`vite.config.ts` はビルド時に外部通信を禁止する CSP を付与する。

<!-- arch:dev-testing-environment | Development and testing | Name essential development tools and checks and link to setup instructions. -->

## Development and testing

TypeScript、React、Vite、Vitest を使用する。`npm run verify` で型検査、テスト、ビルド、制約検証を実行する。開発ルールは [docs/RULES.md](docs/RULES.md) を参照する。

<!-- arch:future-considerations | Roadmap and known debt | Record likely architectural changes and unresolved design constraints. -->

<!-- arch:project-identification | About this project | Identify this project, its repository and maintainers, and its last reviewed date (YYYY-MM-DD). -->

## About this project

PacView は tcpdump テキストから TCP 接続を可視化する静的 Web アプリである。リポジトリの公開先・管理者は Not confirmed from the repository.

最終確認日 2026-12-23

<!-- arch:glossary | Glossary | Define local terminology that a new contributor needs to understand. -->

