# 全部入り構成の設計：SAST 追加と `full` プロファイル

## 狙い

1回の実行で、秘密情報・依存関係の脆弱性・SBOM・自コードの静的解析・設定ファイルの誤りを全部見て、1つの `report.json` にまとめる。検出器の数を増やすこと自体が目的ではなく、「対象を渡したら必要な検査が全部走り、結果が1形式で返る」体験が目的。

## `full` プロファイルの構成

| カテゴリ | ツール | 状態 |
|---|---|---|
| secrets（秘密情報） | gitleaks | 既存 |
| sca（依存関係の脆弱性） | osv-scanner | 既存 |
| sbom（部品表＋照合） | syft / grype | 既存 |
| sast（自コードの静的解析） | **Opengrep** | 新規 |
| iac（設定ファイルの誤り） | **Trivy**（config スキャン） | 新規 |

### SAST エンジンに Opengrep を選ぶ理由

- ルール形式は Semgrep と互換で、公開ルール資産をそのまま使える
- Semgrep のルールライセンス変更を受けて 2025 年にコミュニティがフォークした OSS で、単体バイナリとして配布されるためスキャナイメージに足しやすい（Semgrep 本体は Python 一式で重い）
- テレメトリなしで完全オフライン実行できる

Trivy は IaC スキャンに加え、将来のイメージスキャン（`image` プロファイル）でも道具を共有できるため選んだ。

## プロファイル設計

- `full` は既存プロファイルの和集合：`repo`（gitleaks, osv-scanner）＋ `sbom`（syft, grype）＋ `sast`（opengrep）＋ `iac`（trivy）
- 単独プロファイル `sast` / `iac` も新設し、部分実行を可能に保つ
- **適用可否（applicability）**：対象に対象ファイルが無いチェックは実行しない。例：Dockerfile も compose も Terraform も無ければ iac は不要、ロックファイルが無ければ sbom は部品を特定できない
  - 実行しなかったチェックは、report の checks に新ステータス `not_applicable` と理由を記録する（黙って省略しない）
  - `not_applicable` は全体ステータス `complete` を妨げない。`error` / `timeout` とは区別する

## 実装の差し込み方（既存パターンに従う）

`seccheck`（`harness-rs/`）の既存の4点セットに、新ツールを同じ形で足す：

1. `PROFILES` への登録
2. `VERSION_COMMANDS` への版数コマンド追加（provenance の `versions.txt` に乗る）
3. `build_scan_script` への実行ブロック追加（生出力と終了コードを `/out` に残す）
4. `TOOL_SPECS` と normalize への対応追加

正規化の対応：

| ツール | 生出力 | finding への写像 |
|---|---|---|
| Opengrep | `results[]` | category=`sast`、id=ルール ID、severity は ERROR→high／WARNING→medium／INFO→low、location=path と開始行 |
| Trivy config | `Results[].Misconfigurations[]` | category=`iac`、id=AVD 番号等、severity は元の値を小文字化、location=ファイル名 |

SAST ルールセットの版も provenance に記録する（どのルールで判定したかを後から再構成できるように）。

## オフラインと再現性

- 新ツールも既存と同様、版番号と SHA256 を `Dockerfile.scanner` にピン留めする
- SAST のルールは実行時にネットワークから取得しない。ルールセットを版固定してイメージに同梱する（Grype の脆弱性 DB を同梱しているのと同じ作法）
- テレメトリ送信はフラグ／環境変数で明示的に無効化する

## コスト

- Trivy と Opengrep はどちらも単体バイナリで、イメージ追加は数十〜百数十 MB 級の見込み（Semgrep を入れるより軽い）
- `full` は全チェックを直列実行するため所要時間が伸びる。現行は全体タイムアウトのみだが、チェック単位のタイムアウト配分を検討事項とする

## 陽性対照の拡張

`examples/positive-control/` に追加する：

- `sast_sample.py`：`eval` の使用、信頼できないデータの `pickle.loads`、SQL の文字列組み立て、`shell=True` のコマンド実行など、代表的ルールが確実に拾う書き方を集めたファイル（各箇所に「検出されるべき」と明記）
- IaC 対照：root 実行・タグ未固定などを盛った Dockerfile と、特権設定のある compose 例
- サンプルの README に期待される finding を追記し、CI の検出アサート対象に加える

## 段階導入

- **P1**：`sast` プロファイル単独（Opengrep の追加、正規化、テスト、陽性対照）— **実装済み**（Opengrep 2.1.0、ルールはコミット固定で同梱。陽性対照の仕込み5種は全検出を実証）
- **P2**：`iac` プロファイル（Trivy config）— **実装済み**（Trivy 0.58.1、チェックバンドルはイメージに同梱してオフライン実行、バンドルの digest を provenance に記録。陽性対照の Terraform 仕込みは13件検出を実証）
- **P3**：`full` プロファイルと `not_applicable`、README の更新 — **実装済み**（`full` は6ツールの和集合。`not_applicable` は trivy-config の対象ファイル0件、opengrep のスキャン対象0件、syft のパッケージ同定0件で発動し、理由を detail に残す。grype は SBOM が空なら連動して not_applicable）
- **CI**：GitHub Actions（`.github/workflows/ci.yaml`）で、テスト一式＋スキャナイメージの実ビルド＋陽性対照への `full` スキャンと検出アサート（`scripts/assert_positive_control.py`）を push のたびに実行する

## 非ゴールと注意

- 到達性解析と優先度付け（トリアージ）はこの設計の範囲外。`full` は「全部検出する」までで、結果を静かにするのは次の層の仕事
- SAST は誤検知が多い前提に立つ。finding にはルール ID と該当箇所を必ず残し、レポート側で断定表現をしない
- イメージ実体のスキャン（`image` プロファイル）は、Trivy 導入後も別途判断する
