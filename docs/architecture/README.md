English: [architecture.md](../en/architecture.md)

# 構成図

## まとめ（v0.5.5）

rproxy-api・TCP-UDP-rproxy-ui・rproxy-gateway・dtls13 の 4 つがどうつながるかと、1 つの接続が rproxy の中で通る道です。下の「詳しい図」も v0.5.5 のコードに合わせてあります。

![4 つのリポジトリのつながり](system.svg)

- 利用者の通信は青の太線だけを通ります。UI と rproxy-gateway は rproxy の制御 API を呼ぶだけで、データの経路には入りません。
- VIP は rproxy が持たず、keepalived・MetalLB・クラウドの LB などプラットフォームに任せます。
- **rproxy-api**：1 つのプロセスがデータの経路と制御 API（TCP と Unix ソケット）を持ちます。設定ファイルの読み直しや再起動なしの引き継ぎ（SIGUSR2）でも、開いている接続は切りません。
- **TCP-UDP-rproxy-ui**：ルールを MariaDB の `forward_rules` に持ち、各ノードへ制御 API で送ります。rproxy は起動時にこのテーブル（複数ノードではノードごとのビュー）を読んで戻します。
- **rproxy-gateway**：Kubernetes の Gateway API をルールセットに変え、`PUT /rulesets` で各 Pod に送ります。UI には発見の Secret で Pod を見せます（UI からは見るだけ）。Traefik の設定の読み替えには rproxy-api の `crates/rproxy-traefik` を git のタグで使います。
- **dtls13**（[max3584/dtls13](https://github.com/max3584/dtls13)）：crates.io で公開している DTLS 1.3 / 1.2 のライブラリ（0.1.0）。rproxy-api は udp の DTLS の終端と転送先への DTLS に使います（v0.5.3 から dtls13 だけ、v0.5.4 から crates.io の版）。データの経路では rproxy-api の中で動き、別のプロセスではありません。

![1 つの接続が rproxy の中で通る道](request-path.svg)

断られる接続はできるだけ手前で落とします（TLS を解く前に allow_from・limits）。上限に達した宛先は選ばず、すべてが上限なら TCP は閉じ、UDP は捨て、HTTP は 503 を返します。`cache` の HIT はミドルウェアで答え、サービスへは行きません。`terminate` の http のルールに passthrough の route（重ねる分も、v0.5.5）があると ClientHello を先に読み、passthrough の名前は L4 で流します。設定ファイルの名前（`Routes.file_names` の `Host`・ACME と証明書の名前）は重ねる分に取られず（`Runtime::select`）、HTTP/3 は passthrough の名前の接続を閉じます。

### 設定をどこで変えるか

| 何を | どこで変える | 保存先 | 反映 |
|---|---|---|---|
| 固定のルール | 設定ファイル（`RPROXY_CONFIG`） | ファイル | 読み直しで即時 |
| UI のルール | UI（`origin: dynamic`） | UI の DB `forward_rules` | 即時 |
| API のルール | 制御 API `POST /rules`（`origin: api`） | `rproxy_rules` | 即時 |
| ルールセット | rproxy-gateway `PUT /rulesets` | `rproxy_rule_sets` | 即時・まとめて |
| 固定のルールに重ねる分 | 制御 API `PUT /rules/{key}/overlay`（v0.4.23、#397。ファイルのルートの後に照合） | `rproxy_rule_overlays` | 即時 |
| global（変わる値） | 制御 API `PATCH /config/global`・UI の global の画面 | `rproxy_global` | 即時（`trusted_proxies`・`access_log`・`crowdsec`・`http.timeouts`・UDP のセッション上限・`cache_max_memory`） |
| global（固定の値） | 設定ファイル・環境変数（API より強い） | ファイル・環境 | 一部は再起動（`acme`・`geoip`・`performance`・`files`・制御 API の待ち受け） |
| トークン | トークンファイル | ファイル | 変化を見て読み直す |

## 詳しい図（v0.5.5）

今の構成（v0.5.5）を図にしたものです（SVG）。図は SVG を直接直します（PlantUML のソースはリポジトリに置きません）。モジュールや状態を変えたら図も直します。

| 図 | 内容 |
|---|---|
| [system.svg](system.svg) | 4 つのリポジトリのつながり（上の「まとめ」）。dtls13 は rproxy-api が Cargo で使う crates.io のライブラリ。MariaDB の `rproxy_rules`・`_rule_sets`・`_rule_overlays`・`_global` |
| [request-path.svg](request-path.svg) | 1 つの接続が rproxy の中で通る道（上の「まとめ」）。待ち受けの fd の枠、http のルールは `pre_routing` の後にファイルのルート → 重ねる分のルートの順で照合、重ねる分の passthrough の名前と HTTP/3。udp の DTLS の終端は crates.io の `dtls13` 0.1.0（cookie → 受け入れ → セッション）、転送先へは平文か DTLS（dtls13） |
| [overview.svg](overview.svg) | 全体。rproxy-api の中は、制御 API（ルール・重ねる分・global・ルールの組・証明書・ACME・上限）、Registry（`registry.rs`・`ruleset.rs`・`overlay.rs`・`proxy.rs`）、保存と引き継ぎ（`persist.rs`・`db.rs`・`reload.rs`・`upgrade/`）、データプレーン（受け付けの判定・L4 の TCP / UDP・dtls13 の DTLS・cache とミドルウェアのある L7、任意の AF_XDP・DPDK）、共通（証明書ストア・ACME・GeoIP・CrowdSec）。外は UI・MariaDB・rproxy-gateway・Keycloak・トークン / 設定 / 証明書のファイル・リリース・dtls13（crates.io）・CrowdSec・OIDC・ACME の CA と DNS・転送先 |
| [internals.svg](internals.svg) | rproxy-api のモジュールの構成：起動と定期処理（`main.rs`・`startup_check.rs`・`performance.rs`・`shutdown.rs`・`supervise.rs`）、制御プレーン（`api.rs`・`auth.rs` のトークンの group・`ruleset_api.rs`・`cert_api.rs`・`acme_api.rs`・`rule_files.rs`・`upgrade/`・`quota.rs`）、設定と保存（`check.rs`・`plan.rs` の etag・`global.rs`・`reload.rs`・`db.rs`・`persist.rs`・`offload.rs`）、Registry（`registry.rs` の owners・invalid・overlays・`ChangeCheck`、`overlay.rs`・`ruleset.rs`・`proxy.rs`・`budget.rs`）、受け付けの判定と宛先、L4（`udp/dtls13.rs`・`udp/dtls13_upstream.rs`・`dpdk.rs`・`net/offload/`）、TLS（`tls/dtls13.rs`・`certstore.rs`・`chain.rs`・`named.rs`）、共通、外のクレート（dtls13・`crates/rproxy-dpdk`・`crates/rproxy-traefik`）、L7 |
| [connection.svg](connection.svg) | TCP の 1 つの接続の流れ：fd の枠（`Ticket`）→ `proxy_protocol` の前段なら PROXY ヘッダ（`proxy_in::read`）→ allow_from → GeoIP → CrowdSec → 宛先の満杯 → limits。passthrough の route のある `terminate` は `read_client_hello` → `Runtime::select`（ファイルの route → 重ねる分の route、`file_names`・証明書の名前は http へ）→ passthrough の名前は `relay_hello`、ほかは読んだバイトから終端。http のルールは `accept_tls` → `Conn::handle`、L4 は `connect`（balance の順・満杯は飛ばす）、outlier_detection、中継。HTTP/3 と STARTTLS の注 |
| [rule_state.svg](rule_state.svg) | ルールの状態（rproxy の running / failed、検証に通らない戻したルールの failed（invalid）、UI の paused / missing / unknown）。`PATCH`・`DELETE` で確かめる順（キー → 持ち主：作ったトークン・同じ group・admin・`allow_restored` → `If-Match` と etag → ポート・ファイル・上限 → `updated_by` を書く）、固定ルールに重ねる分の applied / not_applied、origin ごとの持ち主と保存先、conditions・dry run・引き継ぎ |

![全体](overview.svg)
![モジュール](internals.svg)
![接続の流れ](connection.svg)
![ルールの状態](rule_state.svg)
