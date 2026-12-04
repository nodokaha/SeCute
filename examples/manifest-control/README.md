# Manifest control（マニフェスト側の陽性対照）

このディレクトリは、`sca-manifest` フォールバックチェックが「検出できること」と「検出できないものを未解決として正直に報告すること」の両方を確かめるためのサンプル対象です。ロックファイルを持たないマニフェストだけを置いてあります。

## 警告

- ここのバージョン指定は、既知の脆弱性がある古いものを意図的に選んでいます。**実アプリで使ったり、ビルドしたりしないでください**（このディレクトリ自体はビルド可能なプロジェクトではありません。宣言の形だけを置いたものです）

## 仕込んであるもの

| ファイル | 宣言 | 期待される扱い |
|---|---|---|
| `Cargo.toml` | `regex = "=1.5.4"`（exact ピン） | **検出される**：RUSTSEC-2022-0013 |
| `Cargo.toml` | `serde = "1"`（範囲指定） | 未解決として coverage に記録（Cargo の caret 範囲） |
| `Cargo.toml` | `helper = { path = "../helper" }` | 未解決（パス依存はレジストリのリリースではない） |
| `app/build.gradle.kts` | `log4j-core:2.14.1`（exact ピン） | **検出される**：CVE-2021-44228 ほか |
| `app/build.gradle.kts` | `platform("...spring-boot-dependencies:3.3.0")` | 未解決（BOM が管理する版はこのファイルから見えない） |
| `app/build.gradle.kts` | `spring-boot-starter-web`（版なし） | 未解決（BOM 供給のはず） |
| `app/build.gradle.kts` | `com.example:dynlib:1.+`（動的版） | 未解決（動的バージョン） |
| `app/build.gradle.kts` + `gradle/libs.versions.toml` | `implementation(libs.guava)` → `guava 31.1-jre` | **検出される**：CVE-2023-2976 ほか |

合格条件：生成される入力 SBOM（`osv-manifest-input.cdx.json`）のコンポーネントが exact ピンの3件ちょうどであること、その3件すべてに脆弱性 finding が出ること、残りの宣言が coverage の `unresolved` に理由つきで残ること。

## 実証記録

Docker を使わず、ハーネスの生成した入力 SBOM に対してスキャナを直接実行した記録（2026-12-04）：

- osv-scanner 1.9.0（現行イメージのピン）：3パッケージ全てに finding（regex 2件、log4j-core 8件、guava 3件）
- osv-scanner 2.7.1（`--offline`、ローカル DB）：同じ3パッケージに同じ finding
- 未解決側はユニットテストで担保（`harness-rs/tests/harness_tests.rs` の `manifest_control_fixture_yields_the_planted_pins` ほか）

件数は脆弱性 DB の更新で増減します。固定したいのは件数ではなく、「exact ピンは検出され、それ以外は黙って消えず未解決として残る」という性質です。
