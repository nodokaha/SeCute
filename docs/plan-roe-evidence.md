# RoE（実施規則）と証跡パック

管制塔（tower-rs）の統制層に、エンゲージメント記録より細かい
契約と、証跡の受け渡し形式を足す。

既存の仕組みとの分担:

- エンゲージメント（`engagements.json`）: 誰が・どの資産に・
  どの手法を・何日から何日まで許可したか。日付単位の許可。
- 履歴の scope 凍結（harness）: レビューの根拠にする記録の
  範囲を固定するもの。対象範囲の許可ではない。
- RoE（`roe.json`、本書）: 対象範囲（in/out）と時刻単位の
  実行窓を、実行の直前に照合する契約。
- 証跡パック（本書）: 明示選択したファイルだけを、索引と
  チェックサム付きで渡す形式。

## RoE 正本と候補

- `roe.json` が正本で、運用者が所有する。道具やエージェントは
  候補（`roe.candidate.json`）を作れるが、正本は書き換え
  られない。
- `secute-tower roe propose --from <file>`: 候補を検証して
  `roe.candidate.json` に置く。正本には触れない。
- `secute-tower roe adopt --by <name>`: 候補を正本へ昇格する
  人の操作。既存の正本がある場合は `--replace` を明示しない
  限り拒否する（黙って上書きしない）。
- `secute-tower roe validate [--candidate]`: コンパイル検証。
- `secute-tower roe check --asset --target --technique [--at]`:
  判定を JSON で出し、拒否は exit 2。

候補はコンパイルを通らなければ採用できない。次のいずれも
エラーで、許可は一切生まれない（fail-closed）。

- `in_scope` が空、`techniques` が空、`authorized_windows`
  が空
- `in_scope` の項目が `out_scope` に丸ごと覆われている
  （許可と除外の矛盾）。逆に `out_scope` が `in_scope` の
  内側を切り取る形は正当な除外として認め、照合では除外を
  先に見る
- 窓の時刻が UTC ISO-8601（`YYYY-MM-DDTHH:MM:SSZ`）でない、
  または開始が終了以降

範囲の照合は完全一致かパス接頭辞（`entry/...`）のみ。
CIDR の計算はここでは行わない。必要になったら、範囲の
意味論を決めてから足す。

## 時間窓

- 実行（`check-web` / `run` / `session start`）は、認可窓の
  内側かつ blackout 窓の外側でのみ通る。計画と報告は窓の
  外でもよい（ゲートは実行だけにかかる）。
- 正本 `roe.json` がある場合だけ、この照合がエンゲージメント
  ゲートに重なる。正本が無ければ従来どおりエンゲージメント
  だけで判定する（任意の層）。
- 拒否は理由（`blackout_window` /
  `outside_authorized_window` / `target_excluded` /
  `target_out_of_scope` / `technique_not_authorized` /
  `asset_mismatch`）と、時間だけが理由なら再開時刻を添えて
  `gate-events.json` に記録する。止まった実行を成功として
  数えないためで、通過も同じ記録に残る。
- 正本が壊れている（コンパイルできない）場合も実行は止まる。
  読めない規則は、無い規則より安全側に倒す。

## 証跡パック

```bash
secute-tower evidence pack --out pack.zip \
  --file report.json --file notes.txt
```

- 明示選択したファイルだけが入る。ディレクトリ走査はしない
  ので、意図しないファイルが紛れ込まない。
- `INDEX.md`（一覧・サイズ・SHA256）と `SHA256SUMS` を同梱
  する。展開後に `sha256sum -c SHA256SUMS` で検証できる。
- 件数と合計サイズに上限がある（既定 100 件 / 64MiB、
  `--max-files` / `--max-bytes` で変更可）。シンボリック
  リンク、通常ファイル以外、同名の重複、生成する索引と
  同名のファイルは拒否する。出力先の上書きは `--force` が
  要る。
- **伏せ字はしない。** その旨を `INDEX.md` とコンソールの
  両方に警告する。共有前に秘密情報や個人データが混ざって
  いないか、選んだ人が確認する前提の形式である。
- ZIP は無圧縮（stored）で直接書き、依存クレートは増やさ
  ない。エントリの時刻は固定で、同じ選択は同じバイト列に
  なる。
