# SeCute

<p align="center">
  <img src="docs/images/secute-icon.webp" width="200" alt="SeCute のイメージ画像：荷物を抱えて検査する、盾の番人">
</p>

<p align="center">
  <a href="https://github.com/nodokaha/SeCute/actions/workflows/ci.yaml"><img src="https://github.com/nodokaha/SeCute/actions/workflows/ci.yaml/badge.svg" alt="CI status"></a>
</p>

リポジトリやアプリを、使い捨てのサンドボックスで安全に検査し、結果を統一形式の JSON レポートで受け取るためのオープンソースのセキュリティチェック・ツールセットです。

中心は **Harness**（サンドボックス検査 CLI）です。対象コードを自分の環境で直接実行せず、隔離したコンテナの中でスキャナを走らせ、正規化された `report.json` だけを持ち帰ります。あわせて、実行中のアプリが実際に何を送信しているかを監査する **Traffic audit** と、脆弱性情報を継続的に追いたい人向けの任意コンポーネント **Tracker**、そして公開ニュースを一般向け記事にして発信する **Newsroom** が含まれます。

## 特徴

- **隔離実行**：使い捨てコンテナ、対象は読み取り専用マウント、ネットワークは既定で遮断、本番の資格情報は渡さない
- **統一レポート**：チェックごとに結果を正規化した `report.json`（schema_version 2）。ツール版数・対象の commit・生出力の SHA256 などの検査証跡（provenance）付き
- **失敗を成功と偽らない**：Harness の各チェックは `passed` / `findings` / `not_applicable` / `error` / `timeout` / `invalid` のいずれかを返し、全体も `complete` / `partial` / `failed` で表す。`not_applicable` は対象なしを意味し、検査して問題がなかったことを意味しない。`passed` も検査できた範囲で問題未検出という意味であり、coverage と全体状態を併せて確認する。
- **陽性対照つき**：検出されるはずのものを仕込んだサンプル対象（`examples/positive-control/`）を同梱し、「ちゃんと検出できる」ことを先に確かめられる

## 前提条件

- Linux（Harness は Docker コンテナでスキャナを実行します）
- Docker Engine（Tracker を使う場合は Docker Compose v2 も）
- Rust ツールチェイン（Harness / Traffic audit / Newsroom / Control tower のビルド用）
- Python 3.10 以上（Tracker とテスト用。開発・テストは 3.12）
- 初回のみ：スキャナイメージのビルドにネットワークと数百 MB のディスク容量（脆弱性 DB をイメージに同梱するため）

## クイックスタート（Harness）

ビルド済みバイナリ（Linux x86_64、静的リンク）は
[Releases](https://github.com/nodokaha/SeCute/releases) からも
取得できます（`SHA256SUMS` で検証してください）。ソースから
ビルドする場合は以下。

```bash
# 1. seccheck バイナリのビルド
cargo build --release --manifest-path harness-rs/Cargo.toml

# 2. スキャナイメージのビルド（初回のみ）
docker build -f harness/Dockerfile.scanner -t secute-scanner harness

# 3. 陽性対照サンプルを検査する（検出されるのが正しい結果）
./harness-rs/target/release/seccheck run \
    --target examples/positive-control --profile repo --out results/
# → results/<日時>/report.json に、仕込んだ秘密情報への finding が出るはず

# 4. 自分のリポジトリを検査する
./harness-rs/target/release/seccheck run \
    --target /path/to/your/repo --profile repo --out results/
```

プロファイル：

| profile | tools | 内容 |
|---|---|---|
| `repo` | gitleaks, osv-scanner, sca-manifest | 秘密情報の混入（git 履歴を含む）と、依存関係の既知脆弱性。ロックファイルが無い場合は sca-manifest がマニフェストの exact ピンを補助的に照合する |
| `sbom` | syft, grype | SBOM（部品表）を生成して脆弱性 DB と照合。ロックファイルやバージョン固定された依存宣言が必要 |
| `sast` | opengrep | 自コードの静的解析（Semgrep 互換ルール）。ルールは版固定でイメージに同梱し、完全オフラインで実行 |
| `iac` | trivy（config スキャン） | Terraform や Dockerfile などの構成ファイルの設定ミス。チェック集はイメージに同梱し、完全オフラインで実行 |
| `ci` | zizmor | GitHub Actions ワークフローの監査（アクションの版固定、権限、テンプレートインジェクション等）。完全オフラインで実行 |
| `bin` | Ghidra（ヘッドレス）＋AI読み（任意） | 対象はバイナリ単体（ELF x86-64）。決定的な解析バンドルを作り、AI の読みは引用がバンドルと一致したときだけ `cited` になる。対象は実行しない |

結果の読み方・安全特性の詳細は [harness/README.md](harness/README.md) を参照。

### 実行履歴（history）

`run` / `fix` / `triage` の各実行は、操作側プロジェクト直下の
`.secute/events.sqlite` に session として記録されます（対象の中には
書きません。`.gitignore` へ自動追加、finding 本文は保存せず件数と
ステータスのみ）。実行をまたいで「同じツールが同じ理由で失敗して
いないか」を引くための証跡です。設計は
[docs/plan-agent-telemetry.md](docs/plan-agent-telemetry.md) を参照。

```bash
seccheck history sessions                 # 記録された実行の一覧
seccheck history actions --status error   # 失敗したツール実行を横断検索
seccheck history timeline <session-id>    # 1回の実行の内訳
seccheck history doctor                   # ストアの整合性・権限・gitignore 確認
seccheck history purge --before 2026-01-01
seccheck history scope create review-1    # レビュー対象セッション集合を凍結
seccheck history report --scope review-1  # ツール別エラー率・再発する
                                          # カバレッジ欠落・繰り返し失敗・
                                          # 決定的ツール化候補の集計
```

記録を止める場合は各コマンドの `--no-history` か
`SECUTE_HISTORY=off` を使います。

AI エージェントのセッションも同じストアに取り込めます。
`seccheck history hooks codex` が `.codex/hooks.json` を生成し
（既存設定は保持、マシン固有の絶対パス入り。Codex 側で
`/hooks` の trust 確認が済むまで記録は始まりません）、
その他のハーネスからは `seccheck history ingest` に JSON
イベントを1件渡します。プロンプト本文は既定で保存せず
長さとハッシュのみ、ツール引数・結果中の秘密らしき値は
ハッシュと長さに置き換えて記録します（原文記録は
`--record-raw` の明示指定時のみ）。hook 経由の記録は
エージェントが報告した範囲であり、サブプロセスの
ファイル・通信までは見えません。

## Traffic audit（通信監査）

実行中のアプリが「何を・どこへ送信したか」を監査する単体ツールです。サードパーティのプロキシ製品は使わず、Rust と `openssl` CLI で実装した専用プロキシで通信を記録し、実行ごとに生成する偽の個人データ（カナリア）が許可リスト外へ流れたら検出します。

```bash
cargo build --release --manifest-path traffic-audit-rs/Cargo.toml

# 組み込みデモ（許可した宛先と無断のトラッカーへの送信を再現し、
# トラッカー側だけが finding になることを確認できる）
./traffic-audit-rs/target/release/traffic-audit demo --out results/

# 自分のアプリを監査する
./traffic-audit-rs/target/release/traffic-audit run --unsafe-host-execution --out results/ \
    --allow api.example.com --source /path/to/your/repo \
    -- python3 your_app.py
```

この `run` は対象コマンドをホスト上で実行する暫定機能です。第三者のコードや信頼できないリポジトリには使用しないでください。明示的に `--unsafe-host-execution` を指定した場合のみ起動し、ホストの環境変数は対象プロセスへ引き継ぎません。これはコンテナ隔離やネットワーク遮断の代替ではありません。

詳しくは [harness/README.md](harness/README.md) の「Traffic audit」節を参照。

## Tracker（任意コンポーネント）

脆弱性情報（CISA KEV / OSV など）を取り込み、自分の資産インベントリと突き合わせて「要対応」だけを追う Web アプリです。継続運用したい人向けで、Harness の利用には不要です。

```bash
# .env に十分長いランダムトークンを設定してから起動
printf 'SECUTE_API_TOKEN=%s\n' "$(openssl rand -hex 32)" > .env
docker compose up -d --build
# 資産の初期登録（例）
curl -X POST localhost:8080/api/ingest/seed \
  -H "X-API-Token: $(grep '^SECUTE_API_TOKEN=' .env | cut -d= -f2)" \
  -H 'Content-Type: application/json' \
  -d @tracker/config/assets.example.json
# 脆弱性情報の取り込み
curl -X POST localhost:8080/api/ingest \
  -H "X-API-Token: $(grep '^SECUTE_API_TOKEN=' .env | cut -d= -f2)"
# ダッシュボード
open http://localhost:8080/
```

- compose はポートを localhost にだけ bind する。公開ネットワークには出さず、リバースプロキシやアクセス制御の内側で使うこと
- `SECUTE_API_TOKEN` は必須です。Compose がコンテナへ渡し、書き込み系 API（資産登録・取り込み・項目更新）では `X-API-Token` ヘッダーを検証します
- ソース（KEV / OSV）は独立に取り込まれ、片方が失敗しても他方は進む。データはソースごとに保持され、統合ビューはそこから再構築される（実行結果は `GET /api/ingest/runs` で確認できる）
- 資産にバージョンがあり OSV が影響範囲を公開している場合、範囲で照合する。照合方法と根拠は項目の `match_method` / `match_reason` に残り、自動照合の項目は `unconfirmed` から始まる（確定は人が status を進める）

蓄積した記録からは、`templates/` を使って報告書（正式な記録）とカジュアルな解説記事（読み物）を同じデータで作れます。

## テスト

```bash
# Rust ツール群（Harness / Traffic audit / Newsroom / Control tower）
for c in harness-rs traffic-audit-rs newsroom-rs tower-rs; do
  (cd $c && cargo test --release)
done

# Tracker（Python）
pip install -r tests/requirements.txt
python -m pytest            # ユニットテスト（Docker 不要）
python -m pytest -m docker  # ハーネスの隔離を実コンテナで確認（Docker が必要）
```

Docker 統合テストは Docker のない環境では自動でスキップされます。

CI（GitHub Actions）は push のたびに、テスト一式に加えてスキャナイメージの実ビルドと陽性対照サンプルへの `full` スキャン＋検出アサート（`scripts/assert_positive_control.py`）を実行します。初見の利用者として README だけを頼りに一周する手順は `scripts/stranger-test.sh` にあり、実施記録は `docs/stranger-test.md` にあります。

具体的な使い方の例（脆弱な練習アプリ DVWA を題材に、スキャン実行からレポートの読み方、修正の確認まで）は `docs/usage-examples.md` に、その実測記録は `docs/field-test-2026-12-02.md` にあります。

## 構成

| パス | 内容 |
|---|---|
| `harness-rs/` | サンドボックス検査ハーネス（seccheck、Rust 実装） |
| `traffic-audit-rs/` | 通信監査プロキシ（traffic-audit、Rust 実装） |
| `newsroom-rs/` | ニュース編集室（newsroom、Rust 実装） |
| `tower-rs/` | 管制塔（secute-tower、Rust 実装） |
| `harness/` | スキャナイメージ（Dockerfile.scanner）と SAST ルール |
| `tracker/` | 脆弱性トラッカー（FastAPI + SQLite、任意コンポーネント） |
| `examples/` | 陽性対照などのサンプル対象 |
| `tests/` | pytest によるテスト一式 |
| `templates/` | 報告書・記事のテンプレート |
| `docs/` | 設計の要点（[design.md](docs/design.md)） |
| `skills/secute/` | 運用手順をまとめたエージェント向け SKILL |

## 現在の状態と今後の予定

- Harness：`repo` / `sbom` / `sast` / `iac` / `ci` / `bin` プロファイル、チェック別ステータス、検査証跡まで実装済み（`bin` は Ghidra の決定的な解析＋引用検証つき AI 読みで、対象バイナリは実行しない）
- Traffic audit：単体ツールとして実装済み（Harness 本体への統合は今後）
- Tracker：取り込み・照合・ダッシュボードまで実装済み（任意コンポーネントとして分離）
- Newsroom：収集→LLM 起草→承認→静的サイト生成まで実装済み（投稿は承認済みキューの先を別途接続する設計。`newsroom/README.md` 参照）
- Control tower：資産台帳・実施許可・ブラックボックスポスチャ検査・所見集約ダッシュボードまで実装済み（`tower-rs/README.md` 参照）。WAF 指紋判定（`check-waf`、運用者が入れた wafw00f を明示許可 `waf-fingerprint` のもとで呼ぶ）と、Kali 道具束＋対話シェルのオーバードーズモード（`overdose`、専用許可 `od-recon` / `od-active` / `od-shell`、運用者がビルドした Docker イメージで実行）も実装済み（`docs/plan-waf-fingerprint.md`、`docs/plan-overdose.md` 参照）
- Harness / Traffic audit / Newsroom / Control tower は Rust 実装（旧 Python 実装と出力互換を検証して置き換え済み）。Tracker のみ Python のまま
- 実行履歴：seccheck の全実行を `.secute/events.sqlite` に記録し横断検索できる（Phase 1。AI セッションの取り込みは今後）
- 今後の予定：Tracker の分離整理

## ライセンス

MIT License（[LICENSE](LICENSE) を参照）。
