# 設計メモ：到達可能性トリアージ（seccheck triage）

スキャナの検出を「対処の優先順位」に並べ替える仕組みの設計。
元ネタは OWASP の **Xpsd**（スキャン結果を LLM エージェントに
渡し、脆弱な処理に攻撃者の入力が届くかを判定する到達可能性
トリアージ）。SeCute の流儀（決定的な側が範囲を決め、AI は
有限キューだけを見て、保証の弱さは名前で正直に示す）に
合わせて取り込む。

## Xpsd からの取り込み方針

| Xpsd の要素 | SeCute での形 | 判定 |
|---|---|---|
| 段階ふるい（影響バージョン→脆弱な関数の使用→入力が届くか） | バージョン照合はスキャナ（grype/osv）が済ませているので、SeCute のふるいは「自前コードがそのパッケージを使っているか」から始める | 適応して採用 |
| ast-grep による構造検索 | import 文の決定的検索（エコシステム別の import 名解決つき）。呼び出しグラフまでは追わない | v1 の範囲として採用 |
| 反論役セッションが「届かない」を再検討し、割れたら見直し側を採用 | LLM 段階でのみ採用：第一判定が not_reachable のときだけ反論パスを回し、不一致なら反論側を採る | 採用（LLM 段階） |
| 判定は証明ではない、という明記 | ステータス語彙と detail 文で同じ正直さを保つ（下記） | 採用 |
| SARIF 出力 | triage-report.json のみ。SARIF は将来のエクスポートとして別途 | 保留 |
| 深刻度・CVSS・件数上限による LLM 対象の絞り込み | `--llm-limit`（既定20件）。深刻度フィルタは未実装 | 一部採用 |

## ふるい（決定的な段）

対象は SCA 検出（grype / osv-scanner の findings）。SAST など
パッケージでない検出は `not_applicable`。

1. **import 名解決**：パッケージ名から実際の import 名を引く。
   既知の改名（PyYAML→yaml、Pillow→PIL、scikit-learn→sklearn
   など）は表で持ち、それ以外はパッケージ名と正規形
   （小文字化・ハイフンをアンダースコア化）。
2. **使用検索**：自前ソースだけを走査する。依存ディレクトリ
   （node_modules、.venv、vendor 等）とマニフェスト・
   ロックファイルは証拠にしない（載っていることは使っている
   ことではない）。対応は Python と npm 系の import 形式。
   それ以外のエコシステムは `unjudged`（未対応と明記）。
3. **判定**：証拠（file:line＋行テキスト、最大5件）があれば
   `used_directly`、走査して無ければ `no_direct_use_found`。

## LLM 段階（任意・BYO）

`--llm` フラグ＋ `SECUTE_LLM_*` 設定時のみ。`used_directly`
の検出について、証拠箇所の文脈（±8行）を渡して「攻撃者の
入力がそのパッケージの機能に plausibly 届くか」を JSON で
判定させる。第一判定が `not_reachable` のときだけ反論役
（フレームワークの自動配線・設定・プラグイン・推移的呼び
出しを探すよう指示した第二判定）を回し、割れたら反論側を
採用する。結果は `llm_reachable` / `llm_uncertain` /
`llm_not_reachable`、理由は `llm_reason` に残す。

## 正直さの線引き

- トリアージは**優先順位付けであって、検出の削除ではない**。
  元の report.json は読み取りのみで一切変更せず、全検出が
  triage-report.json に残る。
- `no_direct_use_found` は「安全」を意味しない。推移的依存の
  実行、フレームワーク経由の利用、リフレクションやプラグイン
  読込は import 検索では見えない。detail にその旨を必ず書く。
- LLM の判定は判断であって証明ではない。`confirmed` のような
  語彙は使わない（バイナリ解析の `cited` と同じ線引き）。
- LLM 段階が未設定・未実行でも、決定的な段の結果だけで
  triage-report は成立する（`summary.llm` に状態を明記）。

## 並び順

priority は判定ランク（llm_reachable → used_directly →
llm_uncertain → unjudged → not_applicable →
no_direct_use_found → llm_not_reachable）、同順位では深刻度、
最後に ID で決める。「使われている検出」が深刻度より先に
来るのが要点（critical でも未使用なら後ろ、high でも使用中
なら前）。

## v1 の範囲と非目標

- 範囲：Python / npm の import 証拠、LLM 段階（任意）、
  triage-control による CI 検証。
- 非目標：呼び出しグラフ解析、SAST 検出の到達可能性、
  SARIF 出力、深刻度フィルタ、元レポートへの書き戻し。
