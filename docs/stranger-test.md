# ストレンジャーテスト記録

「知らない人が README だけで実行できること」を、作った本人では
ない目で確かめるための手順と記録。手順は
`scripts/stranger-test.sh` に固定してあり、誰でも再実施できる。

## 手順

1. リポジトリをまっさらなディレクトリへコピーする
2. 新しい virtualenv を作り、README の指示どおり
   `pip install -r tests/requirements.txt` する
3. `python -m pytest` を実行する
4. Docker がある環境では、スキャナイメージをビルドし、
   陽性対照サンプルを `full` プロファイルで検査して、
   仕込んだ問題が検出されることを
   `scripts/assert_positive_control.py` で確認する
   （Docker が無い環境では SKIP と明示し、CI が担う）

## 実施記録

### 2026-12-02（初回）

- 環境：Linux、Python 3.13 系、Docker なし
- 手順1〜3：**合格**。テスト 69 passed / 2 skipped
  （skip は Docker 統合テストで、Docker のない環境では自動で
  スキップされる設計どおり）
- 手順4：この環境では SKIP。GitHub Actions の CI
  （`.github/workflows/ci.yaml` の scanner ジョブ）が push の
  たびに実施する。アサートスクリプト自体は、実検出を模した
  レポート（陽性）と検出ゼロのレポート（陰性）で検証済み：
  陽性は全アサート通過、陰性は11件の失敗で正しく落ちる
- README との摩擦：なし。venv の作成からテスト実行まで、
  README の記述だけで詰まらずに一周できた

## 再実施の目安

- README のクイックスタートや前提条件を変えたとき
- スキャナイメージの構成（同梱ツール・DB）を変えたとき
- 新しいコンポーネントを足したとき
