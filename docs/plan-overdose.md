# オーバードーズモード（Kali 道具束＋対話シェル）

管制塔（tower-rs）に、Kali Linux のペネトレーションツールを
Docker コンテナで使う「オーバードーズモード」を足す。道具を
一斉に回すほど、許可・範囲・負荷の管理が本体になるため、
名前とは裏腹に用量は段階で管理する。

形は2つある。

- **自動束** `secute-tower overdose <asset> --level 1|2
  [--execute]`: 固定した道具・固定した引数だけを回す。
  既定は計画表示のみで、Docker にもネットワークにも触らない。
  実行は `--execute` の明示時のみ。
- **対話シェル** `secute-tower overdose shell <asset>`:
  運用者が Kali 道具を手で使う入口。シェル内は任意コマンドが
  可能であり、その分だけ許可と確認を重くする（後述）。

どちらも URL 資産のみが対象で、実行には専用の engagement
手法タグが要る。正本 `roe.json` がある場合は資産URL・手法・
時間窓を `roe::gate_target` で判定し、拒否は exit 2 で
`gate-events.json` に記録される。拒否時は Docker を起動しない。

## 段階と門

| 段階 | 手法タグ | 中身 |
|---|---|---|
| OD1 偵察束 | `od-recon` | whatweb / wafw00f / sslscan / nmap |
| OD2 能動スキャン束 | `od-active` | nikto / nuclei / ffuf |
| 対話シェル | `od-shell` | 運用者の手作業（任意コマンド） |
| OD3 実証系 | （個別許可） | sqlmap / hydra / metasploit 等。自動束では回さない |

許可は段階ごとに分かれる。`od-recon` は OD2 を覆わず、
`od-recon` / `od-active` はシェルを覆わない。既存の
`blackbox` や `waf-fingerprint` でも通らない。

OD3（sqlmap、hydra、metasploit-framework、commix 等の
実証・認証試行・データ抽出系）は自動束に入れない。
full イメージに入っていても、使うのは `od-shell` の個別許可
のもとでの手作業か、将来の個別アダプタ（対象パラメータと
手法ごとの許可）だけである。

## 自動束の範囲と負荷

任意コマンドは受け付けない。道具ごとの固定引数テンプレート
だけを使い、対象は登録済み資産URLから決まる。シェル文字列の
組み立てはせず、引数配列で直接 exec する。

- **whatweb**: aggression 1（1リクエスト）、
  `--follow-redirect=never`。
- **wafw00f**: `--noredirect` 固定（check-waf と同じ理由）。
- **sslscan**: 資産のホスト:ポートのみ。plain http 資産では
  `not_ready` として記録する（TLS サービスが無いため）。
- **nmap**: 資産URLのホスト・ポートだけ。`-Pn -sT -sV`
  （connect scan＋サービス判定）、NSE スクリプトなし、
  ポート範囲・ホスト範囲のスキャンなし。
- **nikto**: `-nointeractive -ask no -nocheck`、
  Tuning は `123b`（興味深いファイル／設定ミス／情報開示／
  ソフトウェア判定）に限定する。注入・コマンド実行・SQL・
  アップロード・認証回避・DoS のカテゴリは自動束に入れない。
  `-maxtime 10m`、リクエストタイムアウト5秒。
- **nuclei**: レート10 req/s、同時実行5、bulk-size 1、
  リトライ0、更新チェック無効、interactsh 無効
  （外部コールバック先へ出ない）、リダイレクト無効、
  `intrusive,dos,fuzz,bruteforce,default-login` タグと
  headless/code/file/workflow プロトコルを除外する。
  テンプレートはイメージ内 `/opt/nuclei-templates` のみを使い、
  実行時にダウンロードしない。テンプレートが無ければ
  `not_ready` として記録する（空スキャンを「異常なし」と
  読ませない）。
- **ffuf**: レート20 req/s、スレッド5、タイムアウト5秒、
  `-maxtime 600`、再帰なし、リダイレクト追従なし（既定）。
  ワードリストはイメージ内の dirb `common.txt`。

OD2 の道具はオリジン直下のパスも探るため、資産URLのパスが
`/` または空でない場合は拒否する（exit 2）。オリジン全体が
範囲なら、オリジンを別資産として登録すること。

各道具にはタイムアウトがあり、超えたらコンテナを削除して
`timeout` と記録する。一部が失敗しても残りは続行し、最終
exit は全成功0 / 一部失敗・未検査1 / ゲート拒否2。
未導入・未検査を成功扱いにしない。

記録は出力ディレクトリの `manifest.json`（計画、レベル、
対象、ゲート結果、イメージ名と取得できたID、道具ごとの
`ok` / `failed` / `not_ready` / `timeout`、終了コード、
所要時間、出力ファイル）と道具ごとの生出力・ログ。
`findings.json` への取り込みは今回の範囲外で、生出力の
解釈は運用者が行う。

## イメージ（Dockerfile.overdose）

土台は Kali 公式 `kalilinux/kali-rolling`。公式イメージは
既定で道具なしの最小構成のため、必要な道具だけを選別して
入れる。`kali-linux-headless` のような巨大メタパッケージは
入れない（GUI・無線・フォレンジックまで膨らむため）。

ビルド引数 `OD_PROFILE=web|full`（既定 web）:

- **web束**: nmap、whatweb、wafw00f、sslscan、sslyze、
  httpx-toolkit、katana、nikto、nuclei、ffuf、gobuster、
  feroxbuster、dirsearch、wfuzz、wapiti、wpscan、joomscan、
  dirb。
- **full束**: web束に加えて dnsrecon、enum4linux-ng、
  smbmap、netexec、impacket-scripts、hydra、john、hashcat、
  sqlmap、commix、metasploit-framework、exploitdb、masscan、
  naabu、amass、subfinder、assetfinder、theharvester。
  メタパッケージ丸ごとではなく選別リストである。

入れていないものと理由:

- **zaproxy**: 大きな Java アプリケーションのため。
- **seclists**: ワードリスト集として非常に大きいため。
  自動束は dirb の common.txt で足り、シェル作業で要る
  リストは運用者が `/out` へ持ち込む。
- **nuclei テンプレート**: Kali の nuclei パッケージは
  スキャナ本体のみで、テンプレート集のパッケージは確認
  できていない。ビルド時・実行時ともダウンロードしない
  （未記録のネットワーク取得と、判定基準が動くことを避ける
  ため）。テンプレートを使いたい場合は、運用者が検証した
  テンプレートツリーをイメージへ焼き込む形で
  `/opt/nuclei-templates` に置くこと。

イメージは非rootユーザー（uid 10001）で動き、導入した
パッケージ版を `/opt/secute-overdose/packages.txt` に記録
する。Kali は rolling のため版は動く。再現性が要る場合は
`KALI_IMAGE` ビルド引数でベースを digest 固定
（`kalilinux/kali-rolling@sha256:<digest>`）し、ビルドした
イメージIDを記録すること（マニフェストにも残る）。

イメージのビルドは運用者の明示操作である。実行時に
SeCute が pull / build することはない。イメージが無ければ
ビルド手順を示して exit 1（未検査）になる。

```bash
docker build -f Dockerfile.overdose --build-arg OD_PROFILE=web \
    -t secute-overdose:web .
docker build -f Dockerfile.overdose --build-arg OD_PROFILE=full \
    -t secute-overdose:full .
```

## Docker 隔離と egress の限界

道具ごと（シェルはセッションごと）に使い捨てコンテナを使う。

- `--rm --read-only`、tmpfs（`/tmp` と HOME）、
  `--cap-drop ALL`、`--security-opt no-new-privileges`、
  `--pids-limit 256`、`--memory 2g`、`--cpus 2`、
  ホスト uid:gid、作業ディレクトリ `/out`。
- マウントは出力ディレクトリ（`/out`）だけ。ホストのホーム、
  Docker ソケットは渡さない。`--privileged` と host network
  は使わない。
- 環境変数は最小限（HOME、LANG、TZ と、対象を示す
  `SECUTE_ASSET` / `SECUTE_TARGET` / `SECUTE_ORIGIN` /
  `SECUTE_TECHNIQUE`）。秘密情報は渡さない。プロキシ環境
  変数は引き継がない（許可は資産へのリクエストに対する
  もので、暗黙にプロキシ経由になると送信元が変わり、
  プロキシ認証情報も子へ渡るため。check-waf と同じ判断）。
- ネットワークは bridge。対象へ届くことが目的であり、
  **宛先の技術的制限は効かない**。自動束では固定引数が
  宛先を資産に縛るが、シェルでは縛れない。許可と RoE は
  門であって、egress の強制ではない。

将来の課題: 専用 Docker ネットワーク＋ファイアウォール／
プロキシで宛先を資産のホスト:ポートに限定する egress 制限。
宛先が名前解決で動くこと、リダイレクトや外部コールバック
（interactsh 等）をどう扱うかを含め、設計が要るため今回は
実装しない。

raw socket が要る道具（masscan の一部モード等）は
`--cap-drop ALL` のため動かない場合がある。`NET_RAW` の
追加は今回しない。必要になったら、手法タグとセットの
明示オプションとして足すこと。

## 対話シェルの責任分界

シェルは「運用者が手で使う」入口であり、自動束とは責任の
形が違う。

- 許可は専用手法 `od-shell`。RoE がある場合は範囲・時間窓も
  判定する。
- 入口で対象・許可範囲と「シェル内は任意コマンドが可能で、
  宛先の技術的制限は効かない。範囲遵守は運用者の責任」
  という警告を表示し、資産IDのタイプ入力で確認する
  （`--yes` で省略可）。stdin が tty でなく `--yes` も
  無ければ拒否する。
- 記録はセッション manifest（開始・終了時刻、資産、対象、
  イメージ、ゲート結果、終了コード）だけ。
  **コマンド履歴・トランスクリプトは既定で記録しない。**
  運用者が認証情報を打つ可能性があり、記録自体が新たな
  秘密の置き場になるためである。証跡が要る場合は運用者が
  `/out` へ明示的に保存し、必要なら evidence pack に入れる。
- `/out` だけが残り、コンテナ内の他の変更は破棄される。

## 限界

- 実イメージのビルドと実道具の出力形式は、運用環境での
  確認が要る（試作は偽 docker で検証している）。
- Kali の rolling 性のため、同じ Dockerfile でも時期で
  道具の版と挙動が変わる。マニフェストのイメージIDと
  イメージ内の packages.txt で後から辿れる形にしてある。
- 自動束の結果は生出力であり、重大度の判定や findings 化は
  しない。「検出なし」は道具が何も報告しなかったという
  意味で、安全の証明ではない。
