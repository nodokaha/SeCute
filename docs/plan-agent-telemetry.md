# 実行履歴とエージェント・テレメトリの設計：プロジェクトローカルな証跡ストア

## 背景：report.json が届かない場所

`seccheck run` / `fix` / `triage` は、実行ごとに正規化された
report.json（schema_version 2）を残す。結果とカバレッジの状態モデル
（docs/result-status-model.md）により、「検査できた範囲」と
「検査できなかった範囲」は1回の実行の中では正直に区別される。

残っているのは実行をまたいだ履歴である。

- 同じツールが同じ理由で何度も失敗していることに、誰も気づけない。
  各 report は単体では正しいが、横断して数える場所がない。
- AI（持ち込み式）が SeCute を操作したとき、そのセッションで
  何を提案し、何が検証で落ち、何が通ったかが残らない。
  次のセッションの AI は同じ失敗を繰り返せる。
- 手作業で何度もやっている手順を決定的ツールに昇格させる判断材料が、
  実行のたびに消える。
- レビューする側（人間でも AI でも）が「どこまでの記録を見て
  判断したか」を固定できない。レビュー自体の記録が分析対象に混ざる。

参考にした先行例は atel（grahamhelton/atel、MIT）である。
プロジェクトローカルの SQLite にエージェントのイベントを記録し、
ツール呼び出しを action として対にし、分析範囲を scope として
凍結する。取り入れるのはこの仕組みであり、コードの流用ではない。

## 取り入れる要素と SeCute への対応

| atel の要素 | SeCute での形 |
|---|---|
| `.atel/events.sqlite`（プロジェクトローカル） | 操作側プロジェクト直下の `.secute/events.sqlite`（検査対象の中には書かない。対象はパスのハッシュで識別する）。`.gitignore` へ自動追加、権限 600 |
| ハーネス非依存のイベント取り込み（Pi / omp / Codex の hook） | `seccheck history ingest`（JSON 1件を stdin から）と、各エージェント用 hook 設定の生成 |
| action の対化（提案・結果・エラー・未解決） | スキャナ実行と AI のツール呼び出しを同じ action モデルで記録。状態は状態モデルの語彙（passed / findings / error / timeout / not_applicable / invalid）と接続する |
| scope（分析範囲の凍結） | `seccheck history scope create`。レビュー対象セッション集合と締め切りを manifest ハッシュ付きで固定 |
| クエリ CLI（sessions / timeline / actions --search） | `seccheck history sessions|timeline|actions|doctor`。決定的な検索道具を AI に渡し、使い捨てスクリプトを書かせない |
| スキルによる発見可能性 | skills/secute に「作業前に履歴を引く」手順を追加 |
| unknown を unknown と言う表示 | 既存の状態モデルと同型。記録がないことは「起きなかった」ことの証明にしない |

## 二つの記録源を一つのストアへ

### 1. seccheck 自身の実行（決定的・常時）

`run` / `fix` / `triage` の各実行を session として記録する。

- session 開始：コマンド、プロファイル、対象の識別子（パスではなく
  ハッシュ化した識別子を既定とする）、ツール版と provenance
- action：スキャナごとの提案（実行コマンドの形）・開始・結果・
  終了コード・所要時間・status
- coverage イベント：ecosystem ごとの scanned / partial /
  not_covered と reason、unresolved の件数
- session 終了：overall、finding 件数、report.json への参照
  （パスと SHA256。report 自体は複製しない）

report.json の schema_version 2 は変更しない。履歴は横に置く
証跡であり、既存 consumer には影響しない。

### 2. AI エージェントのセッション（hook 経由・任意）

持ち込み AI が SeCute を操作するセッションを、エージェント側の
hook / 拡張から取り込む。対応は段階的に増やす。

- 汎用経路：`seccheck history ingest` に JSON イベント1件。
  どのハーネスからでも使える最低限の口
- Codex：プロジェクトローカル `.codex/hooks.json` の生成
  （trust は利用者が /hooks で確認する。設定済みであることは
  記録できている証明ではない、と doctor が明示する）
- Pi / omp：プロジェクト拡張の生成

プロンプト本文の記録は既定で無効とし、メタデータとツール
引数・結果の要約だけを残す。本文記録は明示の opt-in とする。

## セキュリティ上の設計判断（atel との差分）

atel は「伏せ字にしない・古い記録を消さない」と明記する。
SeCute はセキュリティツールであるため、ここは意図的に変える。

- **秘密の混入を前提にする**。gitleaks の finding、ツール引数、
  AI のプロンプトには認証情報が入り得る。既定では秘密らしき
  値をハッシュと長さに置き換えて記録し、原文は残さない。
  原文記録は `--record-raw` のような明示指定時のみ。
- **削除手段を持つ**。`seccheck history purge --before <date>` と
  セッション単位の削除を用意する。記録は利用者のものである。
- **コミットさせない**。`.secute/` は .gitignore へ追加し、
  doctor が追跡状態を警告する。hook 設定ファイルには
  マシン固有の絶対パスが入るため、その旨も警告する。
- **symlink を拒否する**。`.secute` や DB ファイルが symlink の
  場合は開かずにエラーにする（証跡のすり替え防止）。
- **改竄検知は任意の追加層**。イベント列へのハッシュチェーン
  （前イベントのハッシュを含む）は安価に入れられるが、
  「完全な監査証跡」とは主張しない。hook 経由の記録は
  エージェントが報告した範囲であり、サブプロセスの
  ファイル・通信までは見えない。この限界は doctor と
  summary の表示に明記する。

## 保存形式の選択

SQLite（rusqlite、bundled）を推す。理由は atel と同じで、
「3週間前に何をしたか」を決定的に引く道具が要るためである。
現行の依存は clap / serde_json / sha2 のみで軽いため、
bundled SQLite の追加はビルド時間とバイナリサイズの
トレードオフになる。feature flag で切り、無効時は履歴なしで
従来どおり動く形も選べる。

代替案は追記専用 JSONL である。依存は増えないが、横断検索は
全走査になり、action の対化と scope の整合を自前で守る
必要が出る。スキャン実行だけなら JSONL でも足りるが、
エージェントイベントまで入れると量が変わる。

## 導入順

1. **Phase 1（決定的な記録だけ）**：`.secute/events.sqlite` の
   初期化、seccheck 自身の session / action / coverage 記録、
   `history sessions|timeline|actions|doctor`、purge。
   AI hook は入れない。「同じ失敗が2回記録され、検索で引ける」
   ことは単体テストで固定する。
   （試作実装済み：`harness-rs/src/history.rs`。記録は
   run / fix / triage の全実行に付き、`--no-history` と
   `SECUTE_HISTORY=off` で止められる。finding 本文は保存せず
   件数・ステータス・短い detail のみ）
2. **Phase 2（エージェント取り込み）**：汎用 ingest と
   Codex hook 生成、skills/secute への手順追加。
   秘密の置き換えと opt-in の境界をテストで固定する。
   （試作実装済み：`history ingest [--format generic|codex]
   [--record-raw]` と `history hooks codex`。プロンプト本文は
   長さ＋ハッシュのみ、秘密らしき値は置き換えて記録。
   Pi / omp 拡張は未実装で、汎用 ingest が受け口になる）
3. **Phase 3（レビューと改善ループ）**：scope 凍結、
   繰り返し失敗の集計レポート（ツール別エラー率、
   同一 reason の coverage gap の再発）、
   「決定的ツール化の候補」を出すための検索例を文書化する。
   （試作実装済み：`history scope create|list`（manifest
   ハッシュ付き凍結）と `history report [--scope <name>]`。
   検索例は skills/secute の手順に記載）

各 Phase は独立に止められる。Phase 1 だけでも、
「report は正しいのに全体が見えない」問題には答えられる。

## 未決定事項

- ストアの置き場所は操作側プロジェクト直下 `.secute/` とした
  （検査対象が第三者のコードでも対象を汚さないため）。
  結果出力先 `--out` 配下に置く案は採らなかった。
- 秘密置き換えの既定範囲（finding の原文、ツール引数、
  プロンプト本文それぞれの扱い）。
- ハッシュチェーンを入れるか、入れるなら検証コマンドの形。
- rusqlite を常時依存にするか feature flag にするか。
