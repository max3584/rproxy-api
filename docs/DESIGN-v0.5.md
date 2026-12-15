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
