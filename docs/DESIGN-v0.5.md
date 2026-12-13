English: [DESIGN-v0.5.md](en/DESIGN-v0.5.md)

前の版の設計：[DESIGN-v0.4.x.md](DESIGN-v0.4.x.md)（v0.4.1〜v0.4.25）・[DESIGN-v0.4.md](DESIGN-v0.4.md)（v0.4.0）

# v0.5 の設計: DTLS の終端の既定を dtls13 にする

> **決めた設計（2026-12-11、オーナーの決定）**。v0.5.0 は、形をまとめて決め直すマイナーではなく、既定の切り替え 1 つのためのマイナー。細かい設計は docs/DESIGN-v0.4.x.md の 28.（`tls.dtls_engine`）と 28.1（既定を dtls13 にする）にあり、ここには移さない。

## 1. v0.5.0 で変わること

- udp の `terminate` のルールで `tls.dtls_engine` を省略したときの実装が `dtls13`（[max3584/dtls13](https://github.com/max3584/dtls13)。DTLS 1.3 と 1.2、X25519MLKEM768、状態を持たない cookie）になる。v0.4 までの webrtc-rs の DTLS 1.2 は `dtls_engine: webrtc` と書いたときだけ（#452、DESIGN-v0.4.x.md の 28.1）。
- `tls.dtls_engine`（#450）と、`GET /capabilities` の `features.dtls_engines`・`features.dtls_engine_default` も v0.5.0 で出す（master に入ったのは v0.4.25 の後で、v0.4 のパッチでは出していない）。
- ほかの設定・制御 API・DB・引き継ぎの状態の形は v0.4.25 と同じ。保存したルールは書いた値だけを持つので、移行は要らない（28.1 の「形」）。

## 2. マイナーにする理由

docs/RELEASING.md の「v0.4.0 の後」の決まり：形を足すだけならパッチで出し、今の設定の動きを変えるもの（既定の切り替え）は次のマイナーにまとめる。`tls.dtls_engine` を書いていない DTLS の終端のルールの動きが変わるので、v0.4.26 ではなく v0.5.0 で出す（オーナーの決定）。

- マイルストーン v0.5.0：#450（`tls.dtls_engine` をオプトインで）・#451（Interop の場合を足す）・#452（既定を dtls13 に）。
- リリースしていない v0.4.26 のマイルストーンは閉じ、v0.4.x のマイルストーンは v0.5.x に名前を変えた。

## 3. 更新のしかた

- **v0.4.x から v0.5.0 への更新は再起動**。引き継ぎ（handoff）は同じマイナーの中だけで、新しいプロセスが major.minor の違いで断る（docs/UPGRADE.md）。.deb の `postinst` は restart する。つながっている接続・セッションは切れる。
- **コンテナの自動更新**（`rproxy-api launch`）は同じ X.Y の中だけを追うので、v0.4.x のイメージは v0.5.0 に上がらない（イメージを v0.5 にする）。v0.5 に上げた後の自動の戻しも v0.5 の中だけ。
- 前の動き（webrtc-rs の DTLS 1.2）を続けるとき・v0.4.x に戻すとき（`dtls_engine: webrtc` を書く時期、戻す前に外す）は、28.1 の「やめ方」と docs/API.md の「DTLS の実装（`dtls_engine`）」。

## 4. v0.5.x の進め方

v0.5.0 の後も v0.4.0 の後と同じ決まり（docs/RELEASING.md）：形を足すだけの変更はパッチ（v0.5.1、v0.5.2、…）、既定の切り替えと破壊的な変更は次のマイナー。同じマイナーの中の引き継ぎは今までどおり保証する。v0.5.x で足す設計はこの文書に続けて書く。

## 5. v0.5.1

形は変えず、dtls13 を既定にした後に見つかったものを直す（細かいことは DESIGN-v0.4.x.md の 28.）：

- 転送先につながるまでのクライアントのデータに上限（`SESSION_QUEUE_BYTES`、#455）。
- 引き継ぎ（同じマイナーの handoff）で、古いプロセスが終端している DTLS のセッション（両方の実装）は close_notify を送ってすぐ終える。クライアントはすぐに新しいプロセスにつなぎ直す（v0.5.0 までは `udp_idle` まで止まったセッションに見えた。docs/UPGRADE.md）。
- 断片の ClientHello の記憶は、次の ClientHello を待たずに時間が過ぎたら返す（受信のループのタイマー）。

## 6. v0.5.2

形を足す（省略したときの動きは v0.5.1 と同じ）：

- 転送先への DTLS（udp の `terminate` の `upstream.tls`）で dtls13 のクライアント（DTLS 1.3 と 1.2、X25519MLKEM768）を選べる `tls.upstream.dtls_engine`（`webrtc` / `dtls13`、省略は `webrtc`）と、`GET /capabilities` の `features.dtls_upstream_engines`・`features.dtls_upstream_engine_default`。オーナーの決定（2026-12-12）でオプトイン。既定を dtls13 にして webrtc を外すのは後のマイナー（v0.6.0）で、急がない。細かいことは DESIGN-v0.4.x.md の 28.2。
