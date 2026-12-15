English: [DESIGN-v0.5.md](en/DESIGN-v0.5.md)

前の版の設計：[DESIGN-v0.4.x.md](DESIGN-v0.4.x.md)（v0.4.1〜v0.4.25）・[DESIGN-v0.4.md](DESIGN-v0.4.md)（v0.4.0）

# v0.5 の設計: DTLS の終端の既定を dtls13 にする

> **決めた設計（2026-12-11、オーナーの決定）**。v0.5.0 は、形をまとめて決め直すマイナーではなく、既定の切り替え 1 つのためのマイナー。細かい設計は docs/DESIGN-v0.4.x.md の 28.（`tls.dtls_engine`）と 28.1（既定を dtls13 にする）にあり、ここには移さない。

## 1. v0.5.0 で変わること

- udp の `terminate` のルールで `tls.dtls_engine` を省略したときの実装が `dtls13`（[max3584/dtls13](https://github.com/max3584/dtls13)。DTLS 1.3 と 1.2、X25519MLKEM768、状態を持たない cookie）になる。v0.4 までの webrtc-rs の DTLS 1.2 は `dtls_engine: webrtc` と書いたときだけ（#452、DESIGN-v0.4.x.md の 28.1。v0.5.3 で外した：7.）。
- `tls.dtls_engine`（#450）と、`GET /capabilities` の `features.dtls_engines`・`features.dtls_engine_default` も v0.5.0 で出す（master に入ったのは v0.4.25 の後で、v0.4 のパッチでは出していない）。
- ほかの設定・制御 API・DB・引き継ぎの状態の形は v0.4.25 と同じ。保存したルールは書いた値だけを持つので、移行は要らない（28.1 の「形」）。

## 2. マイナーにする理由

docs/RELEASING.md の「v0.4.0 の後」の決まり：形を足すだけならパッチで出し、今の設定の動きを変えるもの（既定の切り替え）は次のマイナーにまとめる。`tls.dtls_engine` を書いていない DTLS の終端のルールの動きが変わるので、v0.4.26 ではなく v0.5.0 で出す（オーナーの決定）。

- マイルストーン v0.5.0：#450（`tls.dtls_engine` をオプトインで）・#451（Interop の場合を足す）・#452（既定を dtls13 に）。
- リリースしていない v0.4.26 のマイルストーンは閉じ、v0.4.x のマイルストーンは v0.5.x に名前を変えた。

## 3. 更新のしかた

- **v0.4.x から v0.5.0 への更新は再起動**。引き継ぎ（handoff）は同じマイナーの中だけで、新しいプロセスが major.minor の違いで断る（docs/UPGRADE.md）。.deb の `postinst` は restart する。つながっている接続・セッションは切れる。
- **コンテナの自動更新**（`rproxy-api launch`）は同じ X.Y の中だけを追うので、v0.4.x のイメージは v0.5.0 に上がらない（イメージを v0.5 にする）。v0.5 に上げた後の自動の戻しも v0.5 の中だけ。
- v0.4.x に戻すとき（戻す前に `dtls_engine` を外す）は、28.1 の「やめ方」と docs/API.md の「DTLS の実装（`dtls_engine`）」。前の動き（webrtc-rs の DTLS 1.2）を `dtls_engine: webrtc` で続けられたのは v0.5.2 まで（7.）。

## 4. v0.5.x の進め方

v0.5.0 の後も v0.4.0 の後と同じ決まり（docs/RELEASING.md）：形を足すだけの変更はパッチ（v0.5.1、v0.5.2、…）、既定の切り替えと破壊的な変更は次のマイナー。同じマイナーの中の引き継ぎは今までどおり保証する。v0.5.x で足す設計はこの文書に続けて書く。

## 5. v0.5.1

形は変えず、dtls13 を既定にした後に見つかったものを直す（細かいことは DESIGN-v0.4.x.md の 28.）：

- 転送先につながるまでのクライアントのデータに上限（`SESSION_QUEUE_BYTES`、#455）。
- 引き継ぎ（同じマイナーの handoff）で、古いプロセスが終端している DTLS のセッション（両方の実装）は close_notify を送ってすぐ終える。クライアントはすぐに新しいプロセスにつなぎ直す（v0.5.0 までは `udp_idle` まで止まったセッションに見えた。docs/UPGRADE.md）。
- 断片の ClientHello の記憶は、次の ClientHello を待たずに時間が過ぎたら返す（受信のループのタイマー）。

## 6. v0.5.2

形を足す（省略したときの動きは v0.5.1 と同じ）：

- 転送先への DTLS（udp の `terminate` の `upstream.tls`）で dtls13 のクライアント（DTLS 1.3 と 1.2、X25519MLKEM768）を選べる `tls.upstream.dtls_engine`（`webrtc` / `dtls13`、省略は `webrtc`）と、`GET /capabilities` の `features.dtls_upstream_engines`・`features.dtls_upstream_engine_default`。オーナーの決定（2026-12-12）でオプトイン。既定を dtls13 にして webrtc を外すのは後のマイナー（v0.6.0）の予定だったが、2026-12-13 のオーナーの決定で v0.5.3 に前倒しした（7.）。細かいことは DESIGN-v0.4.x.md の 28.2。

## 7. v0.5.3：webrtc-rs の DTLS を外す

> **決めた設計（2026-12-13、オーナーの決定）**。webrtc-rs の `dtls`（取り込んで手を入れた `vendor/dtls`、#432）を外し、DTLS は終端も転送先への再暗号化も dtls13 だけにする。v0.6.0 ではなく **v0.5.x のパッチ**で出す（dtls13 への切り替えの作業を v0.5.x にまとめ、リリースノートを一続きにするため）。#442 を閉じる。細かいことは DESIGN-v0.4.x.md の 28.3。

- **理由**：DTLS の実装を 1 つにして、試験・Interop・保守を絞る。取り込んだクレート（上流の PR を待つ `vendor/dtls`・`[patch.crates-io]`）と、それに付いてきた依存の勧告の例外（`deny.toml` の RUSTSEC-2026-0441・RUSTSEC-2026-0620）をなくす。dtls13 は v0.5.0 から終端の既定、v0.5.2 からクライアントもあり、`webrtc` を選ぶ理由がなくなった。
- **形は変えない（足すだけ）**：`tls.dtls_engine`・`tls.upstream.dtls_engine` の `webrtc` は**非推奨の値**として残し、設定ファイル・DB の行・引き継ぎの状態・API のどれでも読める。表示（`GET /rules`）も書いたとおり。動くのは dtls13（`DtlsEngine::effective`）。そのルールが動き始めるたびに `warn` の `rule.deprecated`（`field`・`value`・`runs`）、`--check-config`・`--check` は項目ごとに警告。引き継ぎの状態の形は変えない（v0.5.2 とのあいだで双方向に引き継げる）。
- **`GET /capabilities`**：`features.dtls_engines`・`dtls_upstream_engines` は選べる値として `["dtls13"]`（`webrtc` を外す。UI が選択肢に出さないように）。足す印 `features.dtls_engines_deprecated: ["webrtc"]` が「読めるが非推奨で既定の実装で動く値」。UI は `features.dtls_engines` にない今の値を選択肢に残すので（`dtlsEngineChoices`）、`webrtc` と書いたルールはそのまま保存できる。rproxy-gateway は `features` の DTLS の印を読まない。
- **変更（既定の切り替え）**：`tls.upstream.dtls_engine` の既定（`features.dtls_upstream_engine_default`）が `webrtc` から `dtls13` になる。省略したルールの転送先への DTLS は、webrtc-rs（DTLS 1.2、古典的な鍵交換）から dtls13（DTLS 1.3 と 1.2、既定で X25519MLKEM768 を先に）に変わる。RELEASING.md の決まりでは既定の切り替えは次のマイナーだが、webrtc の実装を外すと既定も dtls13 になるほかなく、オーナーが v0.5.x に入れると決めた（パッチの例外）。ClientHello を 1 つのデータグラムでしか受けない転送先は `key_exchange: classic` で今までどおりつながる（DTLS 1.2 だけの転送先は 1.2 で）。リリースノートの「変更」に書く。
- **外すもの**：`vendor/dtls`、直下と `fuzz/` の `[patch.crates-io]`、依存の `dtls`・`webrtc-util`・`async-trait`、`src/tls/dtls.rs`（`SessionConn`・`opens_handshake`・`hellos_are_safe`。udp の `sni` の ClientHello の読み取りは `tls::sni`・`tls::udp_sni` の自前のもので、共有していない）、`l4/udp.rs` の webrtc のセッション（`dtls_session`、5 秒の cookie の待ち）と `Upstream::Dtls`、`TlsRuntime` の `dtls_server_config`・`dtls_client_config`、`tls::install_default_provider`（rustls の `ring` の機能を入れていたのは `dtls` だけで、rustls は aws-lc-rs だけで組まれる。`cargo tree -e features -i rustls` で確かめた）、`dtls_private_key`（DTLS の鍵の確かめは dtls13 の `CertifiedKey::from_der`、`KeyedCert::dtls`）。
- **鍵**：受ける鍵は変えない（PKCS#8 の ECDSA P-256・P-384・Ed25519、RSA は #433 の文で断る）。確かめが dtls13 になるので、keyUsage に `digitalSignature` のない証明書・長すぎるチェーンは、`webrtc` と書いた終端のルールと、転送先への DTLS（省略・`webrtc`）の `upstream.cert_file` でも `tls_config`（ルールは `failed`、`--check-config` は誤り）。
- **使えなくなる相手（変更）**：webrtc-rs が受けていた RSA の証明書（RSA の署名・ECDHE_RSA）と CBC の暗号スイートは dtls13 にない（DTLS で RSA は使わない、オーナーの方針）。そのような転送先と、`webrtc` と書いた終端のルールのそのようなクライアントは、上げた後にハンドシェイクが毎回失敗する。対処は相手の証明書を ECDSA P-256・P-384・Ed25519 にすること。失敗の行に `hint`。細かいことは DESIGN-v0.4.x.md の 28.3。
- **試験**：webrtc-rs のクライアント・サーバを使っていた試験は、dtls13 のクライアントと DTLS の転送先（`tests/common/dtls.rs`）、dimpl、rproxy 自身の終端に移した。webrtc の実装だけの動きの試験（`dtls_sessions_start_with_a_client_hello_and_need_a_second`、`tls::dtls` の単体テスト）は外した。interop の `dtls.sh`・`media.sh` は `webrtc` と書いたルールが dtls13 で動くこと（と警告）を確かめる。webrtc-rs を相互接続の相手として dev-dependency に残すことはしない（DTLS 1.2 の別の実装との相互接続は dimpl・OpenSSL・coturn・ブラウザ（`webrtc.sh`）で確かめている）。

## 8. v0.5.4：dtls13 を crates.io の 0.1.0 に

形は変えない。dtls13 を git の固定の rev（32abec7）から crates.io の 0.1.0 にする（`deny.toml` の `sources.allow-git` を外す。直下と `fuzz/` の `Cargo.lock`）。

- dtls13 の側の変更：ライブラリのクレートが 1 つ（`dtls13`）になった（公開のパスは同じ）。公開の API を絞り（dtls13 #32）、中身は機能 `unstable-internals` の後ろになった。rproxy は公開の API だけで組め、`unstable-internals` は入れない（semver の外）。
- 直したもの（dtls13 の修正）：転送先への DTLS 1.2 のハンドシェイクで、偽のハンドシェイクのメッセージが本物のサーバの flight 4 を押しのけてハンドシェイクを失敗させることがあった（dtls13 #29）。DTLS 1.3 で順番の違うハンドシェイクのメッセージは、本体を読む前に unexpected_message で断る（状態機械の学習で見つかったもの）。
- 同じマイナーなので引き継ぎ（handoff）で上げられる。

## 9. トークンのグループ・`updated_by`・ルールの `If-Match`・http のルールに重ねる passthrough（v0.5.5 の予定）

> **設計（決定済み・実装済み、v0.5.5）**（2026-12-15、オーナーの求めと決定。9.2〜9.4 の実装は 9.9、9.5 は 9.5.3）。4 つとも形を足すだけの v0.5.x のパッチで、既定は変えない（グループを書かないトークン・`If-Match` を送らないクライアント・passthrough を重ねない重ねる分は v0.5.4 とまったく同じ）。オーナーの決定は 9.8。

| 項目 | 形 | `features` | 既定 |
|---|---|---|---|
| トークンのグループ（9.2） | トークンファイルの各トークンに `group`（1 つ） | `token_groups` | なし（持ち主は作ったトークンだけ、今までどおり） |
| 実際に変えたトークン（9.3） | ルールの表示に `updated_by`・`updated_at`（組・重ねる分・`rproxy_*` の表にはもうある） | `rule_etag` | — |
| ルールの `ETag`（9.4） | `GET /rules/{key}` の `ETag` と表示の `etag`、`PATCH` / `DELETE /rules/{key}` の `If-Match`（任意）。合わなければ `412 precondition_failed` | `rule_etag` | `If-Match` なしは今までどおり |
| http のルールに重ねる passthrough（9.5） | 固定の `http` の `terminate` のルールの重ねる分に、すべて `passthrough: true` の `tls.routes` | `overlay_http_passthrough` | 今は断る（`tls.routes cannot be added to an http rule`） |

### 9.1 使う場面（CloudServer）

- CloudServer は環境ごとにトークンを 1 つ持つ（`dev`・`prod`）。グローバルの IP が 1 つなので、2 つの環境が同じ入口のルールに経路を足す：
  - 固定ルール（設定ファイル）の 443 の `http` のルールの重ねる分に、利用者の独自ドメイン（9.5）。
  - API で開いた TLS（`sni`）のルールに、環境ごとのドメインの `tls.routes`（`PATCH`）。
- 今は重ねる分・ルール・組の持ち主は作った 1 つのトークン（`created_by`、#401）で、ほかのトークンは `403 not_owner`。`dev` が作ったものを `prod` が直せない。
- この設計で：`dev` と `prod` を同じグループ（例 `gate`）に入れ、どちらも同じ重ねる分・ルールを直す（9.2）。同時に直すときは `If-Match` で後の方が `412` を受けて読み直す（重ねる分は今も、ルールは 9.4）。誰が直したかは `updated_by` と監査に残る（9.3）。

### 9.2 グループ（`group`）

```yaml
tokens:
  - name: cloudserver-dev
    sha256: 2c26b46b...
    scopes: [rules:read, rules:write]
    allow_listen_ports: "443"
    group: gate                  # v0.5.5：同じグループのトークンが作ったものも直せる
  - name: cloudserver-prod
    sha256: fcde2b2e...
    scopes: [rules:read, rules:write]
    allow_listen_ports: "443"
    group: gate
```

| 項目 | 形 | 既定 |
|---|---|---|
| トークンの `group` | グループの名前 1 つ（`[A-Za-z0-9._-]{1,64}`） | なし（グループに入らない） |

- **持ち主は今までどおり作ったトークン**（ルール・`rproxy_rules` は `created_by`、組は `owner`、重ねる分は `created_by`）。グループを保存する列は作らない。直せるかは、そのリクエストを認めたときのトークンファイルで判断する：

  `Principal::may_change(owner)` = `admin` ／ 持ち主が自分 ／ **持ち主のトークンが自分と同じ `group`**（どちらにも `group` がある）／ `Owner::Restored` は `allow_restored`（今までどおり）。

  `Principal` に `group` と、その版のトークンファイルの「トークンの名前 → グループ」の表（`Arc`）を持たせる。ルールの表の鍵の中の確かめ（#401 の `OwnerCheck`、`take_as`・`update_as`・`put_overlay`・組の `check_owner`）も同じ表で行うので、読み直しの途中でもリクエストの中で判断がずれない。
- 1 つのトークンに 1 つのグループ（オーナーの書いた形）。複数にすると、作るときにどのグループのものかを選ぶ口・グループを保存する列・移す口が要る。強い理由は見つからなかった（同じ人が 2 つの環境の組を持つなら、トークンを 2 つにすればよい）。
- グループで変わるのは **誰のものを直せるか** だけ。何をしてよいかは今までどおり **直すトークン** の制限で決まる：`scopes`、`allow_listen_ports`（変えるルールの今の範囲も、M2）、`allow_rulesets`、`allow_certs`、`allow_freebind`、`acme:write`。`max_rules`・`max_rulesets` は今までどおり作ったトークンごとに数える（ほかのメンバーのものを直しても数は動かない）。グループ全体の上限は作らない（9.8 の決定 4）。
- 組・重ねる分も同じ判断。組の `allow_rulesets` は直すトークンの名前の先頭で確かめる。重ねる分がなければ、今までどおり `rules:write` とポートのあるトークンなら誰でも作れる（作ったトークンのものになる）。
- **メンバーはトークンファイルだけで決まる**。読み直しはトークンと同じ（SIGHUP、`RPROXY_TOKENS_CHECK_SECS`。誤りのある版は読まない）。API・DB で変える口は作らない。メンバーを変えられるのはトークンファイルを書ける者（root・運用）だけで、`admin` のトークンも変えられない（`admin` はもともと何でも直せるので困らない）。
- 入る・抜ける・消すの結果（持ち主を保存しないので、いつも今のトークンファイルのとおり）：
  - あるトークンが後からグループに入ると、そのトークンが前に作ったものも、すぐにグループで直せるようになる（オーナーの「同じグループのトークンが作ったもの」のとおり。9.8 の決定 1）。
  - 抜ければ、そのトークンのものは本人（と `admin`）だけに戻る。
  - トークンをファイルから消すと、そのトークンのものはグループがあっても `admin` だけ（今までどおり。消したトークンのグループは分からない。9.8 の決定 2）。トークンの入れ替えは今までどおり名前を変えずに `sha256` を替える。
- 秘密のファイル（#323、`409 file_in_use`）：同じグループのトークンのものは **同じ持ち主として** 比べる（`protected::Owner::is` に同じ表を渡す）。グループの中では鍵・秘密を分け合え、ほかのグループ・グループのないトークンのものは今までどおり断る（9.7）。
- 誤り：`403 not_owner` のまま。文は「ほかのトークン（このトークンのグループの外）のもの」で、相手の名前・グループは出さない。
- `GET /groups` のような新しい口は作らない（グループはトークンファイルの 1 項目だけで、メンバーの一覧を API で見せる必要がない）。
- `rproxy-api --check`（`control::auth::check_file`・`entry_problems`）：`group` の名前の形を誤りに、`admin` のトークンの `group` は注（効かない）、メンバーが 1 つだけのグループは注。`--check-config` は設定ファイルだけなので変えない。
- 保存・引き継ぎ：何も足さない（グループはトークンファイルにだけある）。DB の migration も要らない。
- 戻すとき：v0.5.4 以前は知らない項目のあるトークンファイルを丸ごと読まない（`deny_unknown_fields`。`allow_restored` と同じ）ので、先に `group` を外す。
- 監査（`event: "audit"`）：直したトークンに `group` があれば `group`、直したものの持ち主が直したトークンと違えば `created_by`（持ち主）を足す。

### 9.3 `updated_by`（実際に変えたトークン）

`created_by` は作ったトークンのまま、`updated_by` は最後に変えたトークン。

| 置き場所 | 今 | v0.5.5 |
|---|---|---|
| ルールの表示（`GET /rules`・`GET /rules/{key}`・変更の答え） | `api` のルールだけ `created_by`・`created_at` | `api` と API で作った `dynamic` のルールに `created_by`・`created_at`・`updated_by`・`updated_at`。`forward_rules` から戻したもの（作ったトークンが分からない）・固定ルール・組のルールには出さない（組のルールは組の `updated_by`） |
| `rproxy_rules` | `updated_by`・`updated_at` の列があり、変えたトークンを書いている | 変えない（表示で読むだけ） |
| ルールの組（表示・`rproxy_rule_sets`） | `updated_by`・`updated_at`、持ち主は `owner` | 変えない |
| 重ねる分（表示・`rproxy_rule_overlays`） | `created_by`・`created_at`・`updated_by`・`updated_at` | 変えない |
| 監査のログ | `token`（実際に変えたトークン） | `token` のまま（これが `updated_by`。名前を変えるとログを読む側が壊れるので、同じ値の項目は足さない）。9.2 の `created_by`・`group` を足す |
| UI のリポジトリの `db/` | — | **migration は要らない**（3 つの表に `updated_by` はもうある） |

- `dynamic` のルールの作った・変えたトークンと時刻はメモリ（`Registry.owners` をキー → `{created_by, created_at, updated_by, updated_at}` に広げる）。引き継ぎの状態の `owners` の `RuleOwner` に `created_at`・`updated_by`・`updated_at` を足す（`#[serde(default)]`、足すだけ。古いプロセスからは空、表示しない）。`api` のルールは `persist::Meta` に `updated_by`・`updated_at`（行から読む）を足し、表示の形で引き継ぎの状態に入る。
- 表示に足す項目（`updated_by`・`updated_at`・`etag`）は `config::plan::shape` の除く一覧（`rule::RuleView` の表示だけの項目）に足す（本文の形・差分・組の etag を変えない）。
- UI：`components/rproxy.ts` の `RproxyRule` に `updated_by?`・`updated_at?`・`etag?`。「API のルール」の画面に出してよい（後で）。

### 9.4 ルールの `ETag` と `If-Match`

- `etag`：ルールの本文の形（`config::plan::shape`、`POST /rules` の形 = `rproxy_rules.spec`）を正規の JSON にした SHA-256 の先頭 16 桁に `r-` を付けたもの（`"r-3f2a…"`）。状態・統計・持ち主・時刻は入れない（設定が同じなら同じ値）。保存も引き継ぎもしない（毎回本文から作る）。検証に通らなかった戻したルール（#327）は保存されていた本文から。
- `GET /rules/{key}` の `ETag` ヘッダ、表示（一覧も）の `etag`、`POST` と `PATCH` の答えの `ETag`。
- `PATCH` / `DELETE /rules/{key}`（`dry_run` も）の `If-Match`：**任意**。あれば、ルールの表の鍵の中（`update_as`・`take_as`、持ち主の確かめと同じところ）で今の `etag` と比べ、違えば `412 precondition_failed`（組・重ねる分と同じ `code`）。`*` は「ルールがあれば」、ルールがなければ `412`。値は引用符つきでも本文の `etag` のままでも、`W/`・カンマ区切りも受ける（組と同じ読み方）。`If-None-Match` は `PATCH` / `DELETE` では `400`（重ねる分と同じく、意味がない）。
- 判断の順：`404` ・ `409 static` / `409 owned` → 持ち主（`403 not_owner`）→ `412` → ポート・ファイル・上限。持ち主でないトークンに `etag` が合うかを教えない。
- ABA（A → B → A）は通る（同じ本文なので、読んだときと同じものを変えることになる）。
- グループのメンバーにも要求しない（任意のまま。9.8 の決定 5）。古いクライアント・UI・rproxy-gateway は送らないので今までどおり。
- 固定ルールにも `ETag` を付ける（`PATCH` は `409 static` のまま。重ねる分は自分の `ETag` を持つ）。

### 9.5 http のルールに重ねる passthrough の `tls.routes`

> **実装済み（v0.5.5、`features.overlay_http_passthrough`）**。実装で変えたところは 9.5.3。文書は API.md の「固定ルールの待ち受けに重ねる分」、GUIDE の 17.5。試験は `tests/static_overlay.rs`（http のルールの passthrough、ファイルの `Host`・`tls.routes`・証明書の名前・ワイルドカード、`HostRegexp`、`*`、passthrough でない route、読み直し、dry run）と `tests/http3.rs`（HTTP/3 で閉じる）、`core::overlay` の単体テスト。

- 今：`core/overlay.rs` の `merge` が、`http` のある `terminate` の固定ルールに重ねる `tls.routes` を `tls.routes cannot be added to an http rule (they would skip its routes)` で断る。設定ファイルは `http` のルールに `passthrough: true` の `tls.routes` を書ける（`rule::check_http_tls` は passthrough でないものだけ断る）。
- 求め：重ねる分の `tls.routes` が **すべて** `passthrough: true` なら通す。passthrough でないものが 1 つでもあれば今までどおり断る。`tls.client_auth` のあるルールは今までどおり断る（passthrough はクライアント証明書の確かめも飛ばす）。

#### 9.5.1 主張の確かめ（コードを読んだ結果）

- **SNI の振り分けは http より先**：`l4/tcp.rs` の `handle` は、`terminate` で `rt.has_passthrough()` なら先に `sni::read_client_hello` で読み、`Runtime::select` が passthrough の宛先を返せばそのまま L4 で流す（`relay_hello`）。ほかは読んだバイトを `Prefixed` で `handle_http` → `accept_tls` → `http::serve` に渡す。passthrough の名前の接続は http のルート・ミドルウェア（認証・`ip_allow`・`rate_limit`・ミドルウェアの `crowdsec`・アクセスログの `http.access`）を一切通らない。ルールの `allow_from`・`geoip`・`limits`・`bandwidth`・`proxy_protocol` は `handle` の前の方なので通る。
- **重ねる分の名前は 2 番目**：`Runtime::select` はファイルの route（`RouteTarget.overlay` が偽、先頭）を先に `best_match` し、当たらなければ重ねる分の route を見る。`merge` はファイルの `tls.routes` が覆う重ねる分の名前を外す（`covers`、`shadowed`）。
- **しかし「ファイルの持たない名前だけ」はファイルの `tls.routes` についてだけ成り立つ**。`http` のルールのファイルの名前は、ほとんどが `http.routes` の `match`（`Host(...)`）と証明書にあり、`tls.routes` は空のことが多い（`http.default` は残りのどの名前にも答える）。`covers` はそれらを見ないので、今のまま passthrough を許すと、ファイルが `Host(admin.example)` に認証のミドルウェアを付けていても、重ねる分の `admin.example`・`**.example`・`*` の passthrough がその TLS の接続を http より先に持っていく（認証を飛ばす・名前を取る）。**このまま通すのは安全でない**。
- 対処（設計）：重ねる分に passthrough があるときだけ、ファイルの名前を「ファイルの終端の route」として `routes` の先頭（ファイルの側）に入れる。宛先は http（`Target.passthrough` が偽、`tcp.rs` は今の http の道へ）。`select` はファイルの側を先に見るので、重ねる分のワイルドカードが重なっても、ファイルの名前はファイルのまま（`**.example` を重ねても `admin.example` は http へ）。ファイルの名前に入れるもの：
  1. ファイルの `tls.routes`（今までどおり）。
  2. `http.routes` の各ルートの `match` にある `Host(...)` の名前（式のどこにあっても、`!` の中でも。`Host` を含まないルートは名前を持たない）。
  3. ルールの証明書の名前（`tls.certificates` のファイル・保存した証明書・ACME の DNS の SAN。読み直し・更新で証明書が変われば作り直す）。rproxy が証明書を持つ名前は、ファイルが終端するつもりの名前とみなす。
  - `HostRegexp` は名前の並びにできないので、ファイルに `HostRegexp` があれば、重ねる分の passthrough のワイルドカード（`*.`・`**.`）は外す（`shadowed`、理由 `the settings file matches hosts by regexp`）。名前そのものはその正規表現に当たれば外す。
  - 重ねる分の `*`（どの名前にも当たる）は形の誤り（`400 invalid`）。
  - 重ねる分の中で、自分の `http.routes` の `Host` と同じ名前を passthrough にもしたら、passthrough が先なので http の方が動かない。形の誤り（`409 overlay_conflict`）にする。
  - ファイルの名前に覆われて外した名前は今までどおり `shadowed`。ワイルドカードがファイルの名前と一部重なるときは外さず、表示の `shadowed` に「この名前はファイルのまま」（`reason: the settings file serves some such names`）と出す。
  - ファイルの読み直しで名前が増えれば、ファイルの終端の route も作り直すので、ファイルが勝つ（今の重ねる分の決まり「ファイルが先」のまま）。
- **ファイルの名前でない名前**：`Host` を持たないルート（パスだけ）と `http.default` は、どの名前にも答えるが、名前を持たない。重ねる分の passthrough はこれらの名前（新しい独自ドメイン）を取れる。これが CloudServer の使い方（ファイルの知らない利用者のドメインを足す）で、取られる名前はもともとファイルが名指ししていない（9.8 の決定 6）。
- **HTTP/3**：`l7/h3.rs` は QUIC のハンドシェイクの後、`select` が passthrough を返す名前の接続を閉じる（`0x0100`、`passthrough name`）。passthrough は TCP だけ。重ねる分の名前も同じ（ファイルの名前はファイルの終端の route なので h3 で答える）。そのため：
  - その名前で QUIC を試すクライアント（DNS の HTTPS レコードの `alpn=h3`、passthrough の先の転送先が自分の応答に付けた `Alt-Svc: h3=":443"`）は閉じられ、TCP に戻る（遅れる。ブラウザはその Alt-Svc を壊れたものとして覚える）。rproxy 自身の `Alt-Svc` は rproxy が答える http の応答にだけ付くので、passthrough の名前には付かない。
  - QUIC のハンドシェイクは rproxy の証明書で行われてから閉じる（その名前の証明書がなければハンドシェイクで失敗する。どちらでも閉じる）。
  - 動きは変えず、API.md に「http3 のルールで passthrough にする名前は、転送先が同じポートの h3 を広告しないこと・HTTPS レコードに h3 を書かないこと」を書く。
- **ファイルの名前の接続への影響**：重ねる分に passthrough があると、ルールのすべての TCP の接続が先に ClientHello を読む（`has_passthrough`）。ファイルの名前は読んだバイトから rustls で終端する（設定ファイルに passthrough を書いたときと同じ道で、試験がある）。壊れた ClientHello は rustls より前に `conn.error` で閉じる。

#### 9.5.2 形・保存

- 重ねる分の形（`OverlaySpec`）は変えない（`tls.routes` はもうある）。DB（`rproxy_rule_overlays`）・引き継ぎの状態も変えない。
- passthrough の route の `targets`・`balance`・`source_ip`（#297）は設定ファイルと同じ。route の `upstream` は passthrough では使えない（今の検証）。
- ポートは増えない（固定ルールのポートのまま）。秘密のファイルを持たない。
- 誤り：passthrough でない route → `400 tls_config`（`only passthrough tls.routes can be added to an http rule`）、`client_auth` のルール → 今の文、`*` → `400 invalid`、自分の http と同じ名前 → `409 overlay_conflict`。
- 戻すとき：v0.5.4 以前は、保存した重ねる分を戻すと形の断り（`not_applied`、`shape`）でファイルの分だけで動く（重ねる分は消さない。今の「効かなければファイルの分だけ」の決まり）。

#### 9.5.3 実装での設計との違い

- **ファイルの終端の route**：`routes` の先頭に route として入れず、`Runtime.routes` の `Routes.file_names`（ファイルの `Host(...)` の名前（`Header(`Host`, …)`・`HeaderRegexp(`Host`, …)` も。HTTP/1.1 の `Host` をヘッダとして見るもの）と ACME の `domains`、`overlay::FileNames`）と `TlsRuntime.names`（読んだ証明書の DNS の名前）にした。`Runtime::select` は、ファイルの route に当たらず重ねる分の route に当たった名前が、このどちらかに当たれば、route がないときと同じ道（http）にする。動きは設計の「ファイルの側を先に見る」と同じで、route の番号（`stats.tls_routes`・`route_upstreams`）がずれず、証明書の名前は更新（ACME・SIGHUP）の後も接続ごとに今の証明書で決まる。`file_names` は http のルールで重ねる分に `tls.routes` があるときだけ持つ（ほかのルールの `select` は変わらない）。`file_names` は route と同じ値（`Routes`、1 つの `Arc`）で入れ替えるので、`select` が重ねる分の route を見るときは、必ずそれを守る名前も同じ版のものを見る（重ねる分の削除・`not_applied` で名前だけが先に消える間はない。名前が変われば `apply_as` が route も入れ替える）。証明書の名前は `TlsRuntime` から接続ごとに読む（ルールの組み直しでは TLS を route より先に入れ替える）。
- **外した名前**：ファイルの `tls.routes`・`Host`・ACME の `domains`・`HostRegexp` に覆われた名前は `merge` で外す（今までどおり）。証明書の名前に覆われた名前は証明書を読んでから（`Merged::certificates`）`shadowed` に足し、`PUT`・dry run は `409 overlay_conflict`。読み直しでは route を外さずに残すが、`select` が http に回すので外したのと同じ。`shadowed` の表示はルールを組み直したとき（読み直し・重ねる分の変更・再起動）に作るので、証明書の更新だけで名前が増えたときは、接続は直ちにファイルのものになり、表示は次に組み直したときに出る。
- **一部重なるワイルドカード**：`Shadowed` に表示しない `partly` を足し、外したものと分けた（`PUT` は断らない、ルールの表示の `overlay.shadowed` の数・`tls_routes` の数に入れない、ログは `info`）。`GET …/overlay` の `shadowed` には設計の `reason` で出る。証明書の名前との一部の重なりも同じ。
- **読み直し**：ファイルの `http` だけが変わったときも、重ねる分に `tls.routes` があれば `tls.routes` を組み直す（`apply_as`。`Host` が増えて外れた名前の route を外すため。効かなくなった重ねる分の passthrough が残らないようにも）。
- **passthrough でない route の誤り**：文は今の `tls.routes cannot be added to an http rule` と設計の `only passthrough tls.routes can be added to an http rule` の両方を含み、どの route かを書く。読み直しでは `not_applied`（`shape`）。`client_auth` のルールは http のあるなしにかかわらず先に断る（今の文）。
- **自分の `Host` との重なり**：passthrough の名前がその `Host` の名前を **すべて** 取るとき（`covers`）だけ `409 overlay_conflict`。自分の `Host(`**.x`)` の中の 1 つの名前を passthrough にするのは、届かない名前が一部なので通す。
- **`*`**：`OverlaySpec::check`（`PUT` の最初、dry run も）で `400 invalid`。sni・http のないルールの重ねる分でも同じ（もともと `*` は `tls.routes` の名前の形の誤り）。

### 9.6 互換と出し方

- v0.5.5（形を足すだけのパッチ）。`features` に `token_groups`・`rule_etag`・`overlay_http_passthrough` の 3 つ。既定の切り替えはない。
- `group` を書かないトークンは今までと同じ判断。`If-Match` を送らない変更は今までと同じ。passthrough を重ねない重ねる分は今までと同じ。
- 表示に足す項目（`etag`・`updated_by`・`updated_at`、`dynamic` のルールの `created_by`・`created_at`）は足すだけ。UI・rproxy-gateway は知らない項目を読み飛ばす。
- DB の migration は要らない。引き継ぎの状態は `RuleOwner` に足すだけ（同じマイナーで両方向に引き継げる）。
- 戻すとき：トークンファイルの `group` を先に外す。保存した passthrough の重ねる分は古い版で効かない（消えない）。
- rproxy-gateway：変わらない（1 つのトークン、組だけ、`If-Match` は組で今も使う）。
- 試験：`tests/rule_owners.rs` に続けて（同じグループの直す・消す、グループの外の `not_owner`、トークンファイルの読み直しで入る・抜ける、消したトークン、秘密のファイルのグループの間・中、組・重ねる分）、`tests/rule_etag.rs`（`ETag`、`412`、`*`、ルールの表の鍵の中の確かめ、`If-None-Match` の `400`、`updated_by`、引き継ぎ）、`tests/static_overlay.rs`（http のルールの passthrough、ファイルの `Host`・証明書の名前・`HostRegexp` が勝つ、ワイルドカード、HTTP/3 で閉じる、読み直し）、`tests/check_all.rs`（`--check`）。

### 9.7 セキュリティの見直し

- **メンバーはトークンファイルからだけ**：トークンが自分をグループに入れる道はない。変えられるのはトークンファイルを書ける者だけ。グループは秘密を持たず、取り消し・入れ替え・期限・`client_cert` はトークンごとのまま。盗まれたトークン 1 つだけを消せば、ほかのメンバーとグループのもの（そのトークンが作ったものは `admin` だけに戻る）は残る。
- **盗まれたメンバーのトークンでできること**：同じグループのトークンが作ったルール・組・重ねる分を、そのトークンのスコープ・ポート・ファイルの制限の中で、直す・消す（宛先を自分に向ける・消す）。グループの秘密のファイルを自分のルールで指す（中身を API で読む口はない）。できないこと：ほかのグループ・グループのないトークンのもの、メンバーを変える、自分のポート・上限を超える。監査の `token` で何をしたか分かる。
- **ほかのグループの秘密のファイル（#323）**：持ち主の比べ方を「同じトークン」から「同じトークンか同じグループ」に広げるだけ。グループの違うトークンのルールが指す鍵・秘密は `409 file_in_use` のまま。グループの中で分け合えるのは、オーナーの求め（同じ入口のルールを一緒に直す）のため。グループに入れることが、秘密を分け合うことでもある（文書に書く）。
- **後から入るトークン**：入れた時点で前に作ったものもグループのものになる（9.2）。前に作ったものを分けたくないトークンはグループに入れない（文書に書く）。
- **ポート・freebind**：直すトークンの制限で判断するので、グループで広がらない。ポートの広いメンバーが作ったルールは、ポートの狭いメンバーには直せない（今の M2 の確かめ）。
- **競合**：持ち主の判断は、リクエストを認めたときのトークンファイルの表で、ルールの表の鍵の中でもう一度（#401）。`If-Match` も同じ鍵の中で比べるので、確かめてから変えるまでの間にほかのメンバーが変えたものを上書きしない。
- **passthrough**：9.5.1 のとおり、ファイルの名前（`tls.routes`・`Host`・証明書）はファイルの終端の route が先に取るので、重ねる分は http のルート・認証を飛ばせない。取れるのはファイルが名指ししない名前だけ。`*` は断る。passthrough の接続にもルールの `allow_from`・`geoip`・`limits`・`bandwidth` は効く。

### 9.8 決定（2026-12-15、オーナー）

> 9.8 の問いにオーナーが答えた。どれも推した答えのとおり。

1. **後からグループに入ったトークンが前に作ったもの**：すぐにグループで直せるようになる。今のトークンファイルで判断し、持ち主のグループは保存しない。
2. **ファイルから消したトークンが作ったもの**：グループのメンバーは直せない（`admin` だけ、今までどおり。持ち主が分かっているルールなので `allow_restored` も効かない）。入れ替えは名前を変えずに `sha256` を替える。
3. **グループの間でルールを移す口**：作らない（`admin` でないトークンは移せない）。
4. **`max_rules`**：トークンごとのまま（作ったトークンに数える）。グループ全体の上限は作らない。
5. **`If-Match`**：グループのメンバーにも任意。合わなければ `412 precondition_failed`。
6. **`Host` を持たないルート・`http.default` だけが答える名前**：重ねる分の passthrough が取ってよい。`*` は断り、ファイルの `tls.routes`・`Host`・証明書の名前はファイルのまま。
7. **証明書の名前**：ファイルの名前に数える。

### 9.9 実装（9.2〜9.4、v0.5.5）

> **9.2（グループ）・9.3（`updated_by`）・9.4（ルールの `ETag`・`If-Match`）は実装済み**（`features.token_groups`・`rule_etag`）。9.5（http のルールに重ねる passthrough）は別の PR で実装した（9.5.3）。実装での設計との違いと、決めたこと：

- **持ち主の判断**：`Principal` に `group` と、そのトークンファイルの版の「名前 → グループ」の表（`Arc`）。`Principal::same_owner`（自分か、同じグループ）を `may_change`・秘密のファイルの比べ（`rule_files::owners`）・重ねる分（`Registry::put_overlay`・`delete_overlay` の `may_change`）・組（`PutOptions::group`、`take_ruleset`）が使う。`admin` のトークンの `group` は読むときに外す（表に入れない）：`admin` が作ったものは `admin` だけのまま、と 9.2 の「効かない」をそのまま形にした。
- **ルールの表の鍵の中**：`Registry::update_checked`・`take_checked` に `ChangeCheck { owner, if_match, by, base }` を渡す（持ち主 → `If-Match` の順。`update_as`・`take_as` は `if_match` なしでそのまま）。`If-Match` の `etag` は鍵の中のルールから作る（検証に通らない戻したルールは保存されていた本文から）。
- **変更の元のルール（ABA）**：`PATCH` は鍵の外で読んだルール（`updated_spec` の今の形、検証に通らないルールは保存されていた本文）に本文を重ねて作る。`If-Match` があれば、鍵の中のルールがその元のルールのままか（`ChangeCheck::base`、元の etag）も比べ、違えば `412`。A → B（ほかのトークン）→ A の間に B から作った変更が、`If-Match` の A に合って B を戻してしまうことを防ぐ。`If-Match` のない変更は今までどおり（比べない）。
- **`updated_by` は変更と一緒に**：`updated_by`・`updated_at` は `apply_as`（と検証に通らないルールの直しの `create_spec_in`）の中、ルールの表の鍵を持ったまま書く。同じルールへの 2 つの `PATCH` は、後から鍵を取った方が `updated_by` に残る。
- **グループは認めたときのトークンファイルで（TOCTOU、決めたこと）**：グループは、そのリクエストを認めたときのトークンファイルの版の表で判断し、鍵の中の確かめも同じ表を使う。リクエストの途中でトークンファイルを読み直しても、そのリクエストの判断は変わらない（#401 の持ち主の確かめ、トークンを消したときの扱いと同じ。読み直しの後のリクエストから新しい表）。
- **ルールがないときの `If-Match`（違い）**：9.4 の判断の順は `404` が先だが、同じ節の「ルールがなければ `412`」（RFC 9110 の `If-Match` と同じ）をとった。`If-Match` を付けた `PATCH` / `DELETE`（dry run も）は、キーにルールがなければ `412`。付けなければ今までどおり `404`。読んでから消された・作り直されたルールを、送った側に「変わった」として返すため。
- **`max_rules`（決めたこと）**：ほかのメンバーの組の `PUT` では、組のルール（組の持ち主のもの）を持ち主のほかのルールと合わせた数を、**直すトークンの `max_rules` と持ち主の `max_rules` の両方**で確かめる（増やすときだけ）。9.8 の決定 4 のとおり数えるのは持ち主で、「制限はトークンごと」を控えめに読んだ：直すトークンは自分の上限を超える数を持ち主に作らせず、メンバーが持ち主の上限を超えさせることもない（持ち主の `max_rules` は認めたときのトークンファイルの表から、`Principal::member_max_rules`・`ruleset::Member`）。`admin` は今までどおり確かめない。
- **`persist` はグループで広がらない（決めたこと）**：`admin` でないトークンがほかのメンバーの重ねる分・組を直すとき、保存するか（`stored`、組は DB に行があるか）は今のまま（広げも狭めもしない）。`persist: true` のメンバーが `persist: false` のメンバーのものを直しても保存されず、逆に保存されたものを `persist: false` のメンバーが直しても保存は続く（持ち主が戻せなくなることがないように）。重ねる分は `registry::Storing`（`Token` / `Admin`）、組は `ruleset_api::persist_set`。`admin` は今までどおり（`persist: true` なら保存する）。ルールは `origin`（`api` / `dynamic`）を作ったときに決め、変更では変わらないので、もともと広がらない。
- **断りの文**：グループのあるトークンへの `not_owner` は「ほかのトークン（このトークンのグループの外）のもの」で名前を出さない。グループのないトークンへの組の断りは今までどおり持ち主の名前を出す。重ねる分の断りの文は、グループのないトークンにも「its group」を含む文になった（`code` は同じ）。
- **監査**：`group` と `created_by` は値があるときだけの項目（ないときは行に出ない）。`created_by` は `admin` が直したときも出す（持ち主が直したトークンと違えば）。持ち主は鍵の中の確かめが見たもの（`api::Whose`）。
- **`updated_by`**：`dynamic` のルールは作ったときに `updated_by` = 作ったトークン（`rproxy_rules` の行と同じ）。`Registry.owners` は `Made { created_by, created_at, updated_by, updated_at }`。`update_checked` の答えは `get` で読み直した表示（`updated_by` が入る）。引き継ぎの状態は `RuleOwner` の `created_at`・`updated_by`・`updated_at` と `InvalidSnapshot` の `updated_by`・`updated_at`（どれも `#[serde(default)]`）。
- **ETag**：表示の `etag` は引用符なし（組と同じ）、ヘッダは引用符つき。`POST` の答え（201）にも `ETag`。`etag`・`updated_by`・`updated_at` は `config::plan::shape` と組の `spec_json` の除く一覧に入れた（`dry_run` の差分・組の etag・`rproxy_rules.spec` は変わらない）。
- **ほか**：`rule.overlay`（`action: delete`）のログに `token` を足した（`put` と同じ。重ねる分の持ち主の確かめが名前を使わなくなったため）。
- **試験**：`tests/rule_owners.rs`（グループの直す・消す・dry run、グループの外、ポート・`max_rules`、組・重ねる分、トークンファイルの読み直しで入る・抜ける・消す、鍵の中の確かめ、監査、`features`）、`tests/rule_etag.rs`、`tests/cert_api.rs`（グループの中の鍵のファイル）、`tests/check_all.rs`（`--check`）、`tests/handoff_freeze.rs`（引き継ぎ）、`tests/persist.rs`（MariaDB の `updated_by`）、`control::auth` の単体テスト、`core::registry` の単体テスト（`ChangeCheck` の `base`）。`tests/rule_owners.rs` に持ち主の `max_rules`、`persist` が広がらないこと。`updated_by` の書く順は鍵の中で決まるが、2 つの `PATCH` の割り込みを決まった順で起こす口がないので、試験は書く場所（`apply_as`）を通る `PATCH` の結果だけ。
