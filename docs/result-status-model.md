# 検査結果とカバレッジの状態モデル

## 目的

SeCute のレポートでは、「検査した範囲で問題が見つからなかった」「問題が見つかった」「検査できなかった」を区別する。特に、部分的な検査結果や対象外を、全体の `passed` / `complete` と読み違えないことを優先する。

この文書は Harness と Traffic audit の現行 schema_version 2 を基準に、現在出力される値と、今後の表示・設計で守るべき意味を分けて説明する。既存 JSON キーやステータスの変更は提案として明示し、現行実装が既にそう動くかのようには記述しない。

## 状態は二つの軸に分ける

チェックの実行結果と、対象範囲をどこまで検査できたかは別の情報である。

### チェック実行状態

| 状態 | 意味 | 読み方 |
|---|---|---|
| `passed` | 実際に検査した範囲で finding がない | 検査した範囲では問題未検出。対象全体を検査できたかは coverage / overall を確認する |
| `findings` | 実際に検査した範囲で finding がある | 問題を検出した。未検査範囲が残っている可能性もある |
| `error` | 起動・実行などが失敗し、検査結果を確定できない | 検査失敗 |
| `timeout` | 制限時間に達し、検査が完了していない | 未完了。途中で得られた finding は捨てない |
| `not_applicable` | そのチェックに適用できる入力・対象がなかった | 対象なし。検査して問題がなかったことを意味しない |
| `invalid` | ツール出力が期待する形式・契約に適合せず、解釈できない | 結果を信頼できない |

`passed` と `findings` は「検査できた部分について何が分かったか」を表す。検査の完全性はこの二つの値だけでは表せない。例えば Traffic audit は、未検査 tunnel や upstream error があっても finding がなければ tool status を `passed` にし、全体 status を `partial` にする。したがって `passed` を「対象全体の検査完了」と定義してはいけない。

`not_applicable` は Harness の tool status として現行実装に存在する。README の状態一覧にも含める。一方、Traffic audit の tool status には現状この値を出力する分岐はない。両ツールで同じ状態集合が使われていると仮定しない。

`uninspected` は原則としてチェック全体の実行状態ではなく、対象範囲または個別レコードの情報として扱う。finding と未検査範囲は同時に存在できるため、単一の状態に押し込めない。

### カバレッジ状態と現行 JSON との対応

カバレッジは「何が検査対象だったか」「どこまで実際に検査できたか」を表す。以下の左列は説明上の概念であり、すべてが現行 JSON のキー名という意味ではない。

| 概念 | Harness の現行表現 | Traffic audit の現行表現 |
|---|---|---|
| 検査できた範囲 | ecosystem ごとの `coverage.<ecosystem>.status: scanned`。根拠は `basis`。部分検査では `status: partial` と検査根拠を併記 | `capture.json` の各 record。集計は `coverage.requests` / `coverage.tunnels_total`。独立した `inspected` 件数キーはない |
| 未検査・一部のみ検査 | `coverage.<ecosystem>.status: partial` または `not_covered`。未解決項目は `unresolved`、説明は `reason` | capture record の `uninspected: true`。集計件数は `coverage.tunnels_uninspected` |
| 対象外 | tool entry の `status: not_applicable` と `detail`。coverage の共通状態値ではない | 独立した not-applicable 状態・coverage キーはない。空の capture は「アプリの通信が存在しなかった」ことの証明ではない |
| 検査範囲の根拠 | `coverage.<ecosystem>.basis` | 観測した capture record と `requests` / `tunnels_total` など。アプリ全体の通信を網羅する根拠ではない |
| 未検査理由 | `coverage.<ecosystem>.reason` および `unresolved[].reason` | 個別 record の `uninspected` / `error` と、run-level の `timed_out`。coverage に統一された reason フィールドはない |

Harness の ecosystem coverage で現行出力する `status` は `scanned` / `partial` / `not_covered`。`inspected` という coverage キーは存在しない。`partial` は一部の根拠に基づく検査が行われた状態、`not_covered` は対象となる manifest 等があるものの検査できる lockfile / exact pin 等がない状態を表す。

Traffic audit の現行 coverage は数値キー `requests`、`tunnels_total`、`tunnels_uninspected`、`upstream_errors` で構成される。`requests` は tunnel 以外の record 数、`tunnels_total` は tunnel record 数、`tunnels_uninspected` は未検査 record 数、`upstream_errors` は error を持つ record 数である。これらを足し合わせたり、アプリが発生させた全通信の分母として扱ったりしない。

件数を出す場合は分母の意味を明示する。分母が分からない場合に検査率を推測しない。

## 集約規則

### 現行 schema_version 2 の挙動

以下は設計上の理想ではなく、現行コードが行っている集約である。

- Harness は `passed` / `findings` / `not_applicable` を OK status として数える。全 tool がこのいずれかなら、coverage gap がない限り overall は `complete` になる。したがって全 tool が `not_applicable` の場合も、現行コードでは `complete` になり得る。`summary.tools_ok` にも `not_applicable` が含まれる。
- Harness は ecosystem coverage に `scanned` 以外の状態があれば、いったん `complete` になった overall を `partial` に下げる。coverage に対象 ecosystem が一つも出力されないことと、対象が網羅的に検査されたことは同義ではない。
- Traffic audit は timeout の場合、tool status `timeout` / overall `partial` を優先する。timeout 以外では、records が空かつ child exit が非ゼロなら `error` / `failed`、それ以外は findings の有無で `passed` / `findings` を決める。record に未検査 tunnel または upstream error があれば overall は `partial`、なければ `complete` になる。
- そのため Traffic audit では、records が空で child exit が 0 の場合も現行実装上は `passed` / `complete` になり得る。これは「観測対象の record がなかった」という実行結果であり、アプリに通信がなかった、または通信全体を検査したという保証ではない。
- Traffic audit が timeout した場合でも、既に解析できた finding は report の `findings` 配列に残る。表示側は `timeout` だけを表示して finding を隠してはならない。

### 安全性を誤認させないための推奨表示・将来の集約方針

- `not_applicable` は検査成功数とは別に集計し、「対象なし」と表示する。全件対象外または対象チェックがゼロ件の場合は「検査成功」ではなく「評価対象なし」と表示する。
- ただし、現行 Harness は `not_applicable` を OK status として `tools_ok` / overall に含める。この集約を変更する場合は、consumer と schema_version 2 の既存レポート互換性を確認した上で、別の変更として扱う。現行挙動を説明する文書と、将来の望ましい表示を混同しない。
- finding が一件以上あれば、その finding を保持する。未検査範囲がある場合は coverage にも残す。
- error / timeout / invalid があれば、実行全体を完全な検査として表示しない。
- 未検査範囲があれば、finding がゼロでも「全体を検査済み」と表示しない。
- 一部の検査で finding が出ていても、別の検査の失敗を打ち消さない。finding と未完了状態は同時に表示する。

全体状態の `complete` / `partial` / `failed` は、finding の有無とは別の軸として扱う。`complete` は定義された対象範囲の検査が完了したこと、`partial` は結果の一部は得られたが未検査・失敗範囲が残ること、`failed` は評価自体を成立させられなかったことを利用者に伝えるための表示語として扱う。ただし、現行の集約条件は上記のとおりであり、値だけから実際の coverage を推測してはならない。

## Harness への適用

- 各 tool の `status` と、依存関係・マニフェスト・ファイル種別ごとの `coverage` を混同しない。
- 例えば `sca-manifest` が exact pin だけを照合できた場合、検査した pin の結果と、range / dynamic / versionless 宣言など未照合の宣言を併記する。coverage の `partial` / `unresolved` / `reason` を落とさない。
- バイナリ解析では、関数キュー外、AI 未設定、解析レコード欠落、引用検証失敗を別々の理由として保持する。`not_configured` や `not_covered` を成功に読み替えない。
- ツール出力が壊れている `invalid` と、ツールが実行されなかった `error` は区別を維持する。
- `not_applicable` は「検査対象がなかった」状態として表示し、clean scan と同じ意味にしない。

## Traffic audit への適用

通信監査では、通信収集と収集済み通信の検査を分けて扱う。

- `coverage.requests` と `coverage.tunnels_total` は収集できた record の数であり、アプリケーションが発生させた全通信の数ではない。
- TLS CONNECT を復号できず中継した通信は、capture record の `uninspected: true` を維持する。finding がないことを clean の根拠にしない。
- upstream error は `coverage.upstream_errors` で件数化する。一方 timeout は coverage 内の件数ではなく、report の `timed_out` と tool status `timeout` / overall `partial` で表現する。両者を同じ種類の件数として説明しない。
- timeout 時にも既に得られた findings は残す。利用者には「timeout」と finding の両方を示す。
- プロキシを通らない通信（proxy を無視するクライアント、QUIC、DoH など）は capture の母数に現れない。既知の制約として説明し、観測できた通信の件数をアプリの全通信数と表現しない。
- capture record がゼロ件の場合は「観測 record なし」と説明する。これだけを根拠に「通信なし」「全通信検査済み」と断定しない。

## 表示上の要件

- `passed` は「検査できた範囲で問題未検出」と表示し、「安全」「脆弱性なしを保証」と表示しない。
- `findings` は重大度と件数を表示する。未検査範囲や timeout が同時にある場合も finding を隠さない。
- `not_applicable` は「対象なし」と表示し、「検査成功」と表示しない。
- overall が `partial` の場合は、未検査・失敗範囲と理由を結果一覧と同じ画面・レポート階層に表示する。詳細 JSON の奥に隠さない。
- 分母が不明な場合はパーセンテージを出さず、「一部通信は復号できず未検査」のように具体的に示す。
- capture record がゼロ件なら、観測範囲の限界を併記する。

## 互換性と導入順

1. schema_version 2 の既存キーと値を読み取る利用側を確認する。
2. まず既存 coverage の意味・理由・根拠を正しく表示し、`uninspected` / `not_covered` / `partial` 情報を落とさない。
3. `not_applicable` の集約方法やゼロ件時の overall を変更する場合は、現行の `tools_ok` / overall の意味に依存する consumer を確認し、互換性を考慮した独立の変更として行う。
4. 新しい coverage キーや状態値を追加する場合は、consumer が未知の値を扱えることを確認してから行う。概念語を、既存 JSON キーであるかのように文書へ記載しない。
5. テストは状態集約と部分検査の境界に絞る。CI に同じ検査を重ねて追加しない。

この文書の修正自体はドキュメントのみであり、schema_version、report の JSON 形状、runtime behavior、CI workflow、test suite は変更しない。
