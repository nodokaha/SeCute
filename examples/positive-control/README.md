# Positive control（陽性対照）

このディレクトリは、**スキャナが「ちゃんと検出できる」ことを確かめるためのサンプル対象**です。検出されるはずのものを意図的に仕込んであるので、ここを検査して finding が 0 件だったら、それは「安全な対象」ではなく「検査が機能していない」ことを意味します。

## 警告

- ここにある認証情報は、すべて**公式ドキュメントに掲載された例**か**このサンプルのためにでっち上げた偽物**です。実在の認証情報は含まれていません
- `requirements.txt` のバージョンは、既知の脆弱性がある古いものを意図的に選んでいます。**実アプリで使ったり、インストールしたりしないでください**
- 逆に、このディレクトリの値を本物の認証情報に差し替えることも絶対にしないでください

## 仕込んであるもの

| ファイル | 内容 | 検出すべきチェック | 期待される finding の例 |
|---|---|---|---|
| `leaked_config.py` | でっち上げの AWS 形式ダミー（`AKIA` で始まる20文字） | `repo` プロファイル / gitleaks | aws-access-token（gitleaks 8.21.2 で検出を実証済み） |
| `leaked_config.py` | でっち上げの汎用 API キー（ランダムな hex 文字列） | `repo` プロファイル / gitleaks | generic-api-key（同上、実証済み） |
| `leaked_config.py` | AWS 公式ドキュメントの例示キーペア | 参考として同梱 | スキャナによっては文書化された例を allowlist で除外する（gitleaks 8.21.2 では**検出されない**ことを実証済み）。判定には使わないこと |
| `requirements.txt` | requests 2.19.1（脆弱な旧版） | `repo` プロファイル / osv-scanner、`sbom` プロファイル / grype | CVE-2018-18074 など |
| `requirements.txt` | PyYAML 3.12（脆弱な旧版） | 同上 | CVE-2017-18342 など |
| `requirements.txt` | Jinja2 2.8（脆弱な旧版） | 同上 | CVE-2016-10745 など |
| `sast_sample.py` | 危険な書き方5種：`eval`、shell 実行、pickle、SQL 文字列組み立て、危険な YAML ロード | `sast` プロファイル / opengrep | eval-detected、subprocess-shell-true、avoid-pickle、formatted-sql-query、avoid-pyyaml-load（全て実証済み） |
| `iac_sample.tf` | 公開 ACL の S3 バケットと、全開放の SSH セキュリティグループ | `iac` プロファイル / trivy | AVD-AWS-0092（公開 ACL）、AVD-AWS-0107（SSH 全開放）ほか計13件（実証済み） |

CVE の一覧は脆弱性 DB の版によって増減します。表は代表例で、「このパッケージへの finding が 1 件以上あること」が合格条件です。スキャナの版によっては、ドキュメント例示のキーを意図的に除外（allowlist）している場合があります。その場合は他の仕込みで判定してください。

なお、秘密鍵（PEM）の陽性対照は意図的に入れていません。ホスティング側のプッシュ保護で、正当なサンプルでも登録自体がブロックされうるためです。

## 実行方法

リポジトリのルートから：

```bash
docker build -f harness/Dockerfile.scanner -t secute-scanner harness

# 秘密情報と依存脆弱性の両方が出るはず
python3 harness/seccheck.py run \
    --target examples/positive-control --profile repo --out results/

# SBOM 経由でも依存脆弱性が出るはず
python3 harness/seccheck.py run \
    --target examples/positive-control --profile sbom --out results/

# SAST では sast_sample.py の危険な書き方5種が出るはず
python3 harness/seccheck.py run \
    --target examples/positive-control --profile sast --out results/

# IaC では iac_sample.tf の設定ミスが出るはず
python3 harness/seccheck.py run \
    --target examples/positive-control --profile iac --out results/
```

合格条件：どちらの `report.json` でも全体ステータスが `complete` で、`summary.total_findings` が 1 以上、`repo` では gitleaks と osv-scanner の両方に finding があること。

通信監査（traffic_audit）の陽性対照は、このディレクトリではなく組み込みデモが担います：

```bash
python3 harness/traffic_audit.py demo --out results/
# tracker.example へのカナリア流出だけが finding になるはず
```

## 実証記録

Docker を使わず、スキャナイメージにピン留めされたのと同じ版のツールを直接実行して実測した記録（2026-12-01）：

- gitleaks 8.21.2：finding 2 件（aws-access-token、generic-api-key）
- osv-scanner 1.9.0：3 パッケージに計 28 件（Jinja2 14 件、PyYAML 4 件、requests 10 件）
- opengrep 2.1.0（ルールは opengrep-rules のピン留めコミット）：finding 12 件。うち `sast_sample.py` の仕込み5種（eval、shell 実行、pickle、SQL 組み立て、危険な YAML ロード）は全て検出。一般ルールが `leaked_config.py` の秘密情報も重ねて検出する
- trivy 0.58.1（チェック集はイメージ同梱のバンドル）：`iac_sample.tf` に finding 13 件。公開 ACL（AVD-AWS-0092、AVD-AWS-0086 など S3 の公開・暗号化まわり）と SSH 全開放（AVD-AWS-0107）を含む

件数は脆弱性 DB の更新で増減します。ここで固定したいのは件数ではなく、「0 件にはならない」という性質です。

## SeCute 自身を検査するときの注意

このディレクトリは SeCute リポジトリの一部なので、リポジトリ全体を対象に検査すると当然ここへの finding が出ます。それは正しい検出です。「リポジトリ本体がクリーンか」を確認したいときは、このディレクトリを対象から外してください。
