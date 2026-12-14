English: [DESIGN-v0.4.x.md](en/DESIGN-v0.4.x.md)

次の版の設計：[DESIGN-v0.5.md](DESIGN-v0.5.md)（v0.5.0：DTLS の終端の既定を dtls13 に。詳細はこの文書の 28.・28.1）

# v0.4.x の設計: SIGTERM での終わり方、証明書の API、組の保存

> **決めた設計（2026-10-08、オーナーの了承）**。v0.4.0 の受け入れテスト（rproxy-gateway）で分かった穴と、#240・#241 のうち rproxy-api の分。rproxy-gateway・UI の分は、それぞれのリポジトリの設計に書く。実装で変えたところは最後の「6. 実装での設計との違い」に足していく。

## 1. 方針

| 項目 | 決めたこと |
|---|---|
| 版 | **v0.5.0 は作らない**。すべて v0.4 のパッチで出す（v0.4.1、v0.4.2、…。docs/RELEASING.md の「v0.4.0 の後」）。足すだけの形（設定・API・スコープ・`features`・DB の新しい表）はパッチでよく、次のマイナーは破壊的な変更のためにとっておく。28. の DTLS の既定を dtls13 にする変更は今の設定の動きを変えるので、v0.5.0 で出す（2026-12-10、オーナーの決定。28.1） |
| 進め方 | 項目ごとに 1 つの PR で、形と中身を一緒に入れる。`GET /capabilities` の `features` に新しい印を足して、入れたときから true にする（v0.4.0 のように形だけを false で先に入れない） |
| 互換 | 足すものはすべて省略でき、省略したときの動きは v0.4.0 と同じ。**今の環境（VM・.deb・コンテナ）の動きを変えない**（E の既定も「すぐ止める」のまま） |
| 引き継ぎ | 同じマイナーの中の引き継ぎ（`handoff`）は保証したまま。渡す状態は足すだけ（この設計の項目は引き継ぎの形を変えない） |
| 戻すとき | 新しいパッチで足した設定（トークンファイルの `allow_certs`・`certs:*` のスコープ、`RPROXY_SHUTDOWN_*`、`RPROXY_CERT_STORE`）は、それを知らない古いパッチでは誤りになることがある（トークンファイルは知らない項目を誤りにする）。古いパッチに戻すときは先に外す。v0.4.23 のトークンの `allow_restored`（#401）も同じで、v0.4.22 以前ではトークンファイル全体が読めず、すべてのトークンが通らなくなる |

| 項目 | 版 | `features`（`GET /capabilities`） | rproxy-gateway | UI |
|---|---|---|---|---|
| E. SIGTERM での終わり方 | v0.4.1 | `graceful_shutdown` | managed・fleet の Pod に `5s`・`25s` を渡し、readiness を `/readyz` に | — |
| D1. #240 証明書の API | v0.4.2 | `cert_store` | 使わない | 画面は作らない（後で） |
| D2. #241 組の保存 | v0.4.2 | `ruleset_persistence` | 使わない | migration 012、読むだけの表示 |
| G1. 421 Misdirected Request（7.1） | v0.4.3 | `http_options` の `misdirected` | 同じポートの HTTPS のリスナーの名前を `tls.misdirected` に（`GatewayHTTPSListenerDetectMisdirectedRequests`、v0.4.5） | — |
| G2. 転送先ごとの `cors`・リダイレクト・`mirror`（7.2） | v0.4.3 | `server_middleware_kinds` | backendRef の `CORS`・`RequestRedirect`・`RequestMirror` のフィルタ（v0.4.5） | — |
| G3. 外部の認可（`forward_auth` の拡張、7.3） | v0.4.3 | `forward_auth` | HTTPRoute の `ExternalAuth` フィルタ（HTTP・gRPC、v0.4.5） | — |

## 2. E. SIGTERM での終わり方（v0.4.1）

### 2.1 今

`src/main.rs` の終わりの処理（`wait_for_shutdown` の後）：SIGTERM なら `/readyz` を `draining` にし、制御 API を 5 秒で閉じ、`registry.shutdown()` ですべてのルールを**すぐに**止める（接続も切る）。今の接続の終わりを待つのは引き継ぎ（`handed`）のときだけ（`drain_all`、`RPROXY_HANDOFF_DRAIN`）。そのため Kubernetes では、Pod を Service から外す（EndpointSlice → kube-proxy・MetalLB・LB）より先に待ち受けが消え、rollout restart・node drain で失敗が出る。

### 2.2 形

| 引数 / 環境変数 | 既定 | 意味 |
|---|---|---|
| `--shutdown-delay` / `RPROXY_SHUTDOWN_DELAY` | `0s` | SIGTERM の後、`/readyz` を `draining` にしたまま、これだけ今までどおり受け付ける（ロードバランサ・Service から外れるのを待つ） |
| `--shutdown-drain` / `RPROXY_SHUTDOWN_DRAIN` | `0s` | その後、待ち受けを閉じて（新しい接続を受けない）、今の接続の終わりをこれだけ待つ。過ぎたら切る |

- 値は `RPROXY_HANDOFF_DRAIN` と同じ書き方（`30s`・`2m`・秒の数）。上限はそれぞれ 1 時間（超えると起動を止める設定のエラー）。
- **既定は両方 `0s` で、今と同じ「すぐ止める」**（オーナーの決定）。VM・.deb の `systemctl stop` / `restart` は遅くならない。使うときは引数・環境変数で選ぶ。rproxy-gateway は自分の Pod に `5s`・`25s` を渡す。
- 順：SIGTERM → `/readyz` 503 `draining`、`event=shutdown.start` → `delay` の間は今のまま受け付ける → 待ち受けを閉じる（引き継ぎの `drain_all` の道筋。引き継ぎの終わり方と同じ）→ TCP・HTTP の接続の終わりを `drain` まで待つ → 止める（残りを切る）。両方 `0s` なら今の処理そのもの。
- HTTP：`drain` に入ったら、処理中のリクエストの応答に `Connection: close`（HTTP/2 は GOAWAY）を付けて閉じ、アイドルの keep-alive の接続はすぐ閉じる（hyper の `graceful_shutdown`。引き継ぎと同じ）。HTTP/3 は新しい QUIC の接続を受けず、今の接続は続く。
- UDP：`delay` の間は今のまま。`drain` に入ったら新しいセッションを作らず（そのデータグラムは `stats.dropped`）、今のセッションは `drain` の終わりまで続ける（kube-proxy は外れた宛先の UDP の conntrack を消すので、多くは新しい Pod へ移る）。
- 制御 API：`delay`・`drain` の間も、読むだけの API（`GET`）と `/healthz`・`/metrics` は答える（UI の利用量が最後まで取れる）。変更の API（`POST`・`PUT`・`PATCH`・`DELETE`）は `503 shutting_down`。制御 API は止める直前に閉じる。
- 2 回目の SIGTERM・SIGINT（Ctrl-C）：残りを待たずにすぐ止める（今と同じ動き）。
- ログ：`shutdown.start`（`delay_secs`・`drain_secs`）、`shutdown.drain`（待ち受けを閉じたとき。残りの接続・セッションの数）、`shutdown.done`（切った接続の数 `cut`）。
- 引き継ぎ（SIGUSR2）は今のまま（`RPROXY_HANDOFF_DRAIN`）。引き継いだ後の古いプロセスに来た SIGTERM も今のまま（待ちを短くする）。
- `features.graceful_shutdown: true`。

### 2.3 systemd（VM・.deb）で使うとき

.deb・`install.sh` の既定は変えない（すぐ止まる）。使うなら `/etc/rproxy/rproxy.env` に書く：

| 前にあるもの | `RPROXY_SHUTDOWN_DELAY` | `RPROXY_SHUTDOWN_DRAIN` |
|---|---|---|
| なし（クライアントが直接つなぐ） | `0s` | `10s`（HTTP のリクエストは終わり、長い TCP は 10 秒で切る） |
| ヘルスチェックで外すロードバランサ（`/readyz` を見る） | ヘルスチェックの間隔 × 外すまでの回数 + 1 秒（例 `5s`） | `10s`〜`25s` |
| keepalived などの VIP（`/readyz` で VIP を手放す） | VIP が移るまでの時間（例 `3s`） | `10s` |

- `TimeoutStopSec`（systemd の既定 90 秒）は `delay + drain + 5 秒` より長くしておく（超えると systemd が SIGKILL で止める）。
- `systemctl restart` もこの分だけ遅くなる。バイナリの更新は引き継ぎ（SIGUSR2、.deb の更新は同じマイナーなら引き継ぎ）を使えば、`delay`・`drain` を待たずに接続を切らずに入れ替わる。

### 2.4 Kubernetes（rproxy-gateway）

- managed：`RPROXY_SHUTDOWN_DELAY=5s`・`RPROXY_SHUTDOWN_DRAIN=25s`、`terminationGracePeriodSeconds` を `delay + drain + 5`（35）、readiness の probe を `/readyz` に（`draining` ですぐ外れる）。
- fleet：chart の値で同じ既定。hostNetwork なので外の LB・VIP の外れ方に合わせて `delay` を決めることを gateway の文書に書く。
- コントローラは終わりかけ（`deletionTimestamp` あり）の Pod に PUT しない（今と同じ）。変更の API が `503 shutting_down` になっても、次の Pod で揃う。

### 2.5 試験

結合の試験（`tests/shutdown.rs`）：SIGTERM の後、`delay` の間は新しい接続が通り `/readyz` は 503、`drain` に入ると新しい接続は断られ、前からの TCP の転送は最後まで届く、`drain` を過ぎると切る、2 回目の SIGTERM ですぐ止まる、HTTP/1.1 の keep-alive に `Connection: close`、`delay` の間の読むだけの API と変更の `503 shutting_down`、既定（`0s`・`0s`）ではすぐ止まる。

## 3. D1. #240 証明書の API（v0.4.2）

### 3.1 エンドポイント

| メソッドとパス | 本文 | 成功時 | 説明 |
|---|---|---|---|
| `PUT /certs/{name}` | `{"cert": "<PEM>", "key": "<PEM>", "chain": "<PEM>"?}` | 201（新しく）/ 200（差し替え） | 確かめて保存する：PEM が読める、鍵と証明書が合う、期限内（切れていれば `400 invalid`、`--cert-warn-days` 以内は `warnings`）。`If-Match`（指紋）を受ける（違えば `412 precondition_failed`）。応答は `GET` の 1 件の形 |
| `GET /certs` | | 200 | `[{"name","sans","not_before","not_after","fingerprint_sha256","issuer","used_by":[<ルールのキー>],"updated_at","updated_by"}]`。鍵は返さない |
| `GET /certs/{name}` | | 200 | 上の 1 件（なければ `404 not_found`） |
| `DELETE /certs/{name}` | | 204 | 使うルール（設定ファイル・API・組を含む）があれば `409 in_use`（本文に `used_by`） |

- 名前：`[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?`（パスにそのまま使えるもの。外は `400 invalid`）。本文は 1 MiB まで。
- 鍵が流れるので、**TCP の制御 API は TLS のときだけ**受け付ける：loopback の平文と Unix ソケットは許し、それ以外の平文の TCP からの `PUT` は `403 tls_required`。
- `features.cert_store: true`。ストアが使えない（ディレクトリを作れない・書けない）ときも印は true で、`PUT` が `503 cert_store_unavailable`。

### 3.2 ルールから使う

- `tls.certificates[]` に `{"cert": "<name>"}`（`cert_file`・`key_file`・`chain_file`・`acme` の代わり。どれか 1 つ）。API・設定ファイル・DB・組のどれでも同じ形。`client_auth`・転送先（`services[].tls`）の証明書にはまだ使わない。
- 名前がストアになければ、API の作成・変更・組の PUT は `400 tls_config`（`certificate "<name>" is not in the certificate store`）。起動時・再読み込みのルールは `failed`（`conditions` の `ResolvedRefs: False`、`CertificateUnreadable`）。あとから `PUT` されたら、その名前を待っていた `failed` のルールを組み立て直す。
- 差し替え（同じ名前の `PUT`）：使っているルールは接続を切らずに新しい証明書になる（証明書のストアの読み直しの道筋。`RPROXY_CERT_CHECK_SECS` を待たずに、`PUT` がすぐ読み直させる）。

### 3.3 保存

- 置き場所：`--cert-store` / `RPROXY_CERT_STORE`（既定 `/var/lib/rproxy/certs`。.deb の `StateDirectory`）。DB には置かない（鍵を DB に入れない）。
- 形：`<store>/<name>/<指紋の先頭 16 桁>/{tls.crt,tls.key,chain.crt}` に一時ファイル → fsync → rename で書き、`<store>/<name>/current` のシンボリックリンクを一時のリンク → rename で付け替える。古い版は付け替えの後に消す。`updated_by`・`updated_at` は `<name>/meta.json`。
- ファイルの持ち主：rproxy が自分で書くので `rproxy-api` のもの。**ディレクトリは 0700、ファイルはすべて 0600**（.deb の UI は `rproxy` のグループに入っているので、グループに読ませない）。`global.files.owner_check: strict` をそのまま通る。`trusted_dirs` の下には置けない（起動を止める設定のエラー）。
- 起動時：ストアのディレクトリがなければ作る。作れない・書けないときは `--cert-store` を指定していれば `event=degraded`（`part: "cert_store"`）、既定のままなら info のログだけ（証明書の API を使わない今の環境にログの誤りを増やさない）。
- 引き継ぎ（#174）：ファイルなので何も渡さない。複数の rproxy（gate1 / gate2）では、呼ぶ側がノードごとに `PUT` する。

### 3.4 権限と監査

- スコープ：`certs:read`（`GET`）、`certs:write`（`PUT`・`DELETE`）、`admin` はすべて。
- トークンに `allow_certs`（名前の接頭辞の一覧、`allow_rulesets` と同じ形）。外の名前の `PUT`・`DELETE` は `403 forbidden`。
- ルールで `{"cert": name}` を使うには、`rules:write` と、その名前が `allow_certs` の内であること（ほかの人の証明書でなりすまさないため）。`GET /certs` は `allow_certs` の内だけを返す。
- 監査：`event=audit`、`action: cert.put|cert.delete`、名前と指紋だけ（PEM・鍵はログ・誤りの文に出さない）。
- **rproxy-gateway は使わない**：鍵を制御 API に流さない（gateway の設計の「選ばなかった形」）。Secret のボリュームと certsync のまま。

### 3.5 試験

`tests/cert_api.rs`：PEM・鍵の不一致・期限切れ・大きさ・名前、`allow_certs`、`409 in_use`、差し替えで接続を切らずに新しい証明書になる、ファイルのモード（0600・0700）、`owner_check: strict` で使える、ストアに書けないとき、平文の TCP の `403 tls_required`、監査ログに鍵がない。

## 4. D2. #241 組の保存（v0.4.2）

- 印：組の保存はトークンの `persist` で決める（#144 と同じ。`PUT` の本文には足さない）。`persist: true` のトークンで `PUT`・`DELETE` した組を保存する。応答・`GET /rulesets`・`GET /rulesets/{name}` に `persisted`（保存した組だけ）。コントローラのトークンは `persist` を持たないので、gateway の組は今までどおりメモリだけ。
- 書くとき：`PUT` の応答の前に 1 行を upsert（`generation` が DB の値より小さければ書かない）。`DELETE` で行を消す。書けなければ組は動かしたまま `persisted: false`、`event=degraded`（`part: "db"`）。`dry_run` は書かない。
- 起動時：設定ファイル → UI の表 → `rproxy_rules` → `rproxy_rule_sets` の順に戻す。前のものと同じキーのルールはそのルールだけ `failed`（`restore.conflict`）、組の残りは当てる（`PUT` と同じ）。`/readyz` は戻し終わってから ready（今と同じ）。持ち主（`owner`）・`generation`・`etag` も戻す。戻すときのファイルの確かめ（`owner_check`・`trusted_dirs`）は今と同じ。
- 表（UI のリポジトリの `db/migrations/012_rproxy_rule_sets.sql`）：

```sql
CREATE TABLE IF NOT EXISTS rproxy_rule_sets (
  node         VARCHAR(255) NOT NULL,     -- RPROXY_NODE_NAME（rproxy_rules と同じ）
  name         VARCHAR(253) NOT NULL,     -- 組の名前
  generation   BIGINT UNSIGNED NOT NULL,
  etag         VARCHAR(64)  NOT NULL,
  owner        VARCHAR(255) NOT NULL,     -- 組の持ち主のトークンの名前（セキュリティレビュー M3）
  rules        JSON         NOT NULL,     -- PUT の本文の rules と同じ形
  spec_version INT UNSIGNED NOT NULL DEFAULT 1,
  updated_by   VARCHAR(255) NOT NULL,
  updated_at   DATETIME(3)  NOT NULL,
  PRIMARY KEY (node, name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
-- GRANT SELECT, INSERT, UPDATE, DELETE ON rproxy.rproxy_rule_sets TO 'rproxy'@'...';
-- GRANT SELECT ON rproxy.rproxy_rule_sets TO 'rproxy_ui'@'...';
```

- 1 つの組を 1 行（JSON）：組の `PUT` は全部か何もなしなので、1 行の書き込みで揃う。大きさ：`PUT` の本文は 32 MiB まで、MariaDB の `max_allowed_packet` の既定（16 MiB）より大きいときは書けない（`persisted: false`）。
- 表がない（migration 012 の前）ときは、保存の印のある `PUT` だけが `persisted: false` と `degraded` になる。起動時の読み込みは表がなければ何もしない（今の環境の起動ログを変えない）。
- ノードの間で分けあわない：`node` は自分の名前で、戻すのも自分の行だけ。gate1 / gate2 では呼ぶ側が両方に `PUT` する（組の `PUT` は冪等）。rproxy が DB を見張る形にするなら別の issue。
- `features.ruleset_persistence: true`。
- UI：`rproxy_rule_sets` を読むだけで、保存した組を管理者にだけ出す（`rproxy_rules` と同じ扱い）。
- **rproxy-gateway は使わない**：正は etcd にあり、rproxy の再起動後はコントローラが `/readyz` を待って PUT し直す。保存すると、止まっている間に消した Gateway のルールが戻ってくる。
- 試験（`tests/persist.rs` の MariaDB の試験と同じ仕組み）：保存 → 再起動 → 戻る（`generation`・`etag`・`owner`）、古い `generation` を書かない、ほかのノードの行を戻さない、衝突のルールだけ `failed`、`persist` のないトークンの組は書かない。

## 5. 決めたこと（2026-10-08、オーナーの了承）

| # | 決めたこと |
|---|---|
| 版 | v0.5.0 は作らず、v0.4 のパッチで出す（E は v0.4.1、D1・D2 は v0.4.2） |
| E の既定 | rproxy のバイナリの既定は `delay 0s`・`drain 0s`（今と同じくすぐ止める）。引数・環境変数で選ぶ。rproxy-gateway は `5s`・`25s` |
| #240 の鍵のモード | ファイルはすべて 0600、ディレクトリは 0700（issue の 0640 だと `rproxy` のグループの UI のプロセスが読める） |
| #240 の名前の制限 | トークンの `allow_certs`（名前の接頭辞）を付ける |
| #241 の保存の印 | トークンの `persist`（#144 と同じ。gateway のトークンには付けない） |
| #241 のノードの間 | 分けあわない（ノードごと、呼ぶ側が両方に PUT） |

## 6. 実装での設計との違い

- **#241 の起動時の取り合い（オーナーの了承、2026-10-08）**：4. では「前のものと同じキーのルールはそのルールだけ `failed`」としていたが、ルールの表はキーごとに 1 つなので、同じキーの 2 つ目のルールは `failed` としても登録できない。そこで、前に戻したルールとキー・待ち受けが重なるルールは**その組から外して** `restore.conflict`（ファイルを読めないなど、ほかの理由で当てられないルールは `restore.skip`）を出し、組の残りを当てる。外したときは組の `etag` が保存したものと変わり、`ruleset.restore` のログに新しい `etag` と保存した `stored_etag` の両方を出す。DB の行はそのままにする（次の `PUT` で揃う）。

## 7. Gateway API の残り（v0.4.3、rproxy-gateway v0.4.5）

rproxy-gateway が名乗っていない Gateway API の機能（rproxy-gateway の docs/CONFORMANCE.md の「名乗っていないもの」）のうち、rproxy に口が要るもの。どれも省略でき、省略したときは v0.4.2 と同じ（オーナーの依頼、2026-10-08）。v0.4.0 の 16.（docs/DESIGN-v0.4.md）と同じく、Gateway API の形を rproxy の一般の設定にして、コントローラが写す。

### 7.1 421 Misdirected Request（`tls.misdirected`）

- 困ること：rproxy-gateway は同じポートの HTTPS のリスナー（ホスト名が違う）を 1 つのルールにまとめ、証明書を SNI で選ぶ。ブラウザは証明書の SAN にある別の名前のリクエストを同じ HTTP/2 の接続で送る（connection coalescing、RFC 9113 §9.1.1）ので、SNI で選んだリスナーとは別のリスナーのルートに届く。Gateway API（`Listener.hostname` の説明、conformance の `HTTPRouteHTTPSListenerDetectMisdirectedRequests`）は、Host がほかのリスナーに当たるなら 421、どのリスナーにも当たらなければ 404 を求める。
- 形：`tls.misdirected: {groups: [[パターン, ...], ...]}`。パターンは `tls.routes` と同じ（完全一致・`*.`・`**.`）に、どの名前にも当たる `*` を足したもの。名前は最も近いパターンのグループに入る（`tls::config::best_match` と同じ順で、`*` が最後）。SNI と Host がどちらもグループに入り、違うグループなら 421。どちらかがどのグループにも入らない・SNI がないときは確かめない（ルートで選ぶ）。
- 「リスナー」を rproxy の言葉にしない：rproxy はリスナーを知らないので、名前の集まりとして渡す。コントローラはリスナーごとに 1 つのグループ（ホスト名のないリスナーは `*`）を作る。
- どこで：`server.rs` の `Conn::handle` で、ルートを選ぶ前に。ルートもミドルウェアも通らない（ほかのリスナーのルートのミドルウェア（認証など）を、この接続の名前で動かさない）。HTTP/1.1・HTTP/2・HTTP/3 のどれも同じ（421 は HTTP/1.1 でも正しい）。
- 検証：`http` と `tls.mode: terminate` のルールだけ。同じパターンを 2 か所に書けない。`features`：`http_options` の `misdirected`。
- 試験：単体（conformance の組み合わせ）、`tests/gateway_l7.rs`（1 つの HTTP/2 の接続で複数の `:authority`、HTTP/1.1）。

### 7.2 転送先ごとの `cors`・リダイレクト・`mirror`

- 困ること：Gateway API の backendRef の `filters`（その backend に送るときだけ働く）は、rproxy の `servers[].middlewares`（#229）に写しているが、使える種類が書き換えだけ（`headers`・`replace_host`・パスの書き換え）なので、`CORS`・`RequestRedirect`・`RequestMirror` のフィルタのルートは `UnsupportedValue` だった。
- 形：`servers[].middlewares` に使える種類へ `cors`・`redirect_scheme`・`redirect_regex`・`mirror` を足す（形は増やさない）。`features.server_middleware_kinds` に使える種類の一覧（コントローラはこれで古い rproxy を見分ける。`http_options` の `server_middlewares` は前のまま）。
- `cors`・リダイレクト：もともと `on_request` で答え、`on_response` でヘッダを付けるので、`server.rs` の `forward` の転送先ごとの処理でそのまま動く（答えたら送り直さない）。
- `mirror`：写しの本文と送り先のサービスが要るので `forward` が扱う。転送先を選んだ後、その転送先のミドルウェアを順に通し、`mirror` のところでその時の形を写す（転送先へのヘッダ（`X-Forwarded-*`・証明書）を付けた後なので、写しを送るときに付け直さない：`mirror::Copy.forwarded`）。`retry` の送り直しでは、最初に `mirror` のある転送先に当たったときだけ写す（1 つのリクエストで 1 回）。
- 写しの先のサービスは先に組み立てる必要がある（`Service::compile_with`）。転送先が `mirror` を持つサービスを後に組み立て、`mirror` の先のサービスの転送先が自分で `mirror` を持つことは断る（写しを写さない。順が決まる）。
- 試験：`tests/gateway_l7.rs` の `per_server_cors_redirects_and_mirrors`（2 つの転送先の片方が CORS と写し、片方がリダイレクト。写しは送った転送先の分だけ・`X-Forwarded-For` は 1 つ・本文の長さ、プリフライト、断る形）。

### 7.3 外部の認可（`forward_auth` の拡張）

- 困ること：Gateway API の `ExternalAuth` フィルタ（experimental、Envoy の ext_authz の形）は、HTTP なら「クライアントのメソッド・パス（`http.path` の接頭辞の後ろ）・Host で問い合わせ、200 だけを通し、`allowedResponseHeaders` が空なら応答のヘッダをすべて写す、`forwardBody.maxSize` まで本文も送る」、gRPC なら Envoy の `envoy.service.auth.v3.Authorization/Check`。rproxy の `forward_auth` は Traefik の形（`GET` に `X-Forwarded-Uri`、2xx で通す、書いたヘッダだけ写す）だけだった。
- 形：新しいミドルウェアを作らず `forward_auth` に項目を足す（認証の口を 1 つに保つ。Traefik の形はそのまま）：`service`・`path`（Kubernetes では宛先が Pod の IP の一覧で、`address` の 1 つの URL では足りない。ルールのサービスを使えば `balance`・`health_check`・BackendTLSPolicy の `tls` もそのまま）、`client_request`、`allow_status`、`response_headers: ["*"]`、`forward_body: {max_size}`、`protocol: grpc`。`features.forward_auth` に使える項目の名前。
- `["*"]` で写さないヘッダ：応答そのものを表すもの（ホップごと、`Host`・`Content-Length`・`Content-Type`・`Content-Encoding`・`Transfer-Encoding`・`Date`）。写すと転送先へのリクエストの本文の長さや種類が壊れる。
- `forward_body`：大きいものは Gateway API の型の説明（「`maxSize` で切って送る」）とフィルタの説明（「4xx で断る」）が食い違う。Envoy の既定（`allow_partial_message: false`）と同じく 413 で断る。読んだ本文は `buffering` と同じく転送先にもメモリから送る。
- gRPC：protobuf のコード生成の依存を足さず、使う欄だけを手で書いた（`l7/middleware/ext_authz.rs`。知らない欄は読み飛ばす）。HTTP/2 は転送先の HTTP/2（#233）をそのまま使う（`address` は h2c だけ、TLS は `service` の `protocol: h2`・`tls`）。`ok_response.headers` の `append` がないときは置き換え（Envoy の ext_authz の決まり）。`response_headers_to_add` はクライアントへの応答に付ける。gRPC の誤り（`grpc-status` が 0 でない・応答が読めない）は 403（Envoy の `status_on_error` の既定）、つながらない・時間切れは HTTP の `forward_auth` と同じ 502・504。
- 転送先ごと：`servers[].middlewares` にも `forward_auth` を書ける（backendRef の `ExternalAuth`）。`service` を使う `forward_auth` を転送先が持つサービスは、7.2 の `mirror` と同じく後に組み立て、その先のサービスの転送先が自分で別のサービスへ送ることは断る。
- 試験：単体（`ext_authz` の組み立てと読み取り、`copy_answer` の `["*"]`）、`tests/ext_authz.rs`（Envoy の HTTP の形：メソッド・パス・Host・`Content-Length`・本文・ヘッダの選び方・`["*"]`・200 だけ・413、gRPC：`address` と `service`、ヘッダの付け外し・応答に足すヘッダ・断り・gRPC の誤り、転送先ごと、断る形）。
- 守り：認証サーバへのヘッダは今までどおりクライアントの証明書のヘッダを rproxy の見たものにする（#238）。gRPC の `ok_response` が `Host` を変える・外すことは受け付けない（ルートを選んだ後の宛先を変えさせない）。

## 8. G. Kubernetes の fleet の VIP とノードの喪失（v0.4.3）

rproxy-gateway の v0.4.4（fleet の Pod が VIP を持つ）の後に分かった 2 つの穴のうち、rproxy-api の分。gateway の側は rproxy-gateway の docs/DESIGN-v0.4.x.md に書く。

| 項目 | 形 | `features` | 既定 |
|---|---|---|---|
| まだホストにない VIP で待ち受ける | ルールの `listen_freebind: true`（`IP_FREEBIND` / `IPV6_FREEBIND`） | `listen_freebind`（Linux） | false（今までどおり、ホストにないアドレスは bind に失敗） |
| 止まったノードの宛先を早く諦める | L4 の `tcp` のルールの `connect_timeout`（`100ms`〜`10m`） | `connect_timeout` | なし（ほかに宛先があれば 5 秒、なければ OS の既定） |

- `listen_freebind` は自動にしない（「ホストにないアドレスなら自動で」は、打ち間違えたアドレスを黙って受け付ける）。権限は要らないので、`IP_TRANSPARENT`（`CAP_NET_ADMIN`）は使わない。ルールごとの印にしたのは、fleet の Pod を作り直さずにコントローラが Gateway ごとに選べるように（プロセス全体の設定にすると DaemonSet の入れ替えが要る）。
- `0.0.0.0` / `::` と同じポートの特定のアドレス：今までどおり `409 already_exists` で断る（`SO_REUSEADDR` で狭いほうが勝つ形にはしない。届く先がアドレスの有無で変わり、取り合いが見えなくなる）。誤りの文に、重なる相手のルールの組と理由を足した。
- `connect_timeout` は PATCH でその場で変えられる（次の接続から）。`listen_freebind` は変えられない（ソケットを開き直すので作り直し）。
- 引き継ぎ・保存：ルールの形に足すだけ（`GET /rules` の形・`rproxy_rules.spec` に入る。古いパッチは知らない項目を無視して読む）。
- UI の DB（`forward_rules`、`config/db.rs`）の `options` の `connect_timeout` は v0.4.21 から読む（#379、UI #184）。`Options` は知らないキーの行を断るので、それより前の rproxy にこの行を戻させないよう、UI は `features.db_connect_timeout` を返す rproxy にだけ書く（`connect_timeout` の印は v0.4.3 からあり、DB から読むかは見分けられない）。
- 試験：`scripts/test-freebind.sh`（名前空間の実経路。CI の transparent のジョブ）、`tests/listen.rs`、`tests/targets.rs`（SYN を捨てる宛先）。

## 9. PROXY protocol を受け取る（v0.4.13、#296）

前段（ロードバランサ・別の rproxy・Kubernetes の Gateway）が付けた PROXY protocol v1 / v2 のヘッダを読み、本当のクライアントのアドレスとして使う。今までの `net::source` は書くだけだった。

| 項目 | 形 | `features` | 既定 |
|---|---|---|---|
| PROXY ヘッダを受け取る | `tcp` のルールの `proxy_protocol: {"from": [<CIDR>, ...], "required"?: bool}` | `proxy_protocol_in` | なし（今までどおり、ヘッダは読まない） |

- 信じる相手：`from` は TCP の接続元（すぐ前の段）で判定し、ヘッダの中のアドレスでは判定しない。`from` は必須で空にできず、`/0` も断る（誰のヘッダでも信じる設定を作らせない）。`required` は既定 `true`。
- `from` の外からヘッダらしきもの（v2 の署名・`PROXY `）で始まる接続：**断る**（issue の「決めること」。前段の設定ミスに気づけ、ヘッダがデータとして転送先に流れて、ヘッダを信じる転送先にアドレスを偽られることもない）。`conn.denied` の `reason: proxy_protocol_untrusted`。ほかの接続は今までどおり。
- 最初のバイトの待ち方：クライアントから先に送るルール（TLS の `sni`・`terminate`、`http`）は、外からの接続でも最初のバイトを待つ（どのみち rproxy が最初に読む）。平文の TCP と STARTTLS はサーバから先に送ることがあるので待たず、受け付けたとき（と平文の TCP では転送先につながったとき）に届いているバイトだけを見る（外からの接続を遅らせないため。取りこぼしはありうる）。
- 上限：v1 は 107 バイト（仕様）。v2 は長さの欄が 16 ビット（65535）まで言えるが、固定の 16 バイトの後を 4096 バイトまでにした（アドレスは最大 216 バイト（AF_UNIX）、AWS の VPC エンドポイント ID・GCP の PSC の ID・HAProxy の SSL の TLV・unique ID はどれもずっと小さい）。時間の上限は受け付けてから 5 秒（変えられない。TLS のハンドシェイクの 10 秒より短く、前段は接続の直後に送るので足りる）。
- 読み方：`peek` で見て判断してから、ヘッダの分だけを読む（ヘッダの後のバイトを読みすぎないので、後の処理（ClientHello の読み取り・splice・STARTTLS）はそのまま）。細切れに届くときは届くのを待つ。
- TLV は読み飛ばす（転送先へは rproxy 自身が見たものを書く）。`LOCAL`・`UNKNOWN`・`AF_UNSPEC`・`AF_UNIX` は接続元のアドレスのまま。TCP の接続の `DGRAM` は断る。
- 本当のクライアントを使うところ：`allow_from`・`geoip`・`crowdsec`・`limits`・`bandwidth`、ログの `client`、`X-Forwarded-For`・`X-Real-IP`（`global.trusted_proxies` の判定も）、転送先への `source_ip`（`proxy_v1` / `proxy_v2` / `transparent`）。前段はログの `proxy_peer`（L4 はタスクローカル `net::proxy_in::PROXY_PEER`、`http` は `Conn.proxy_peer`）。転送先へのヘッダの宛先は今までどおり rproxy が受けたアドレス。
- 順序：`from` の前段からはヘッダを読んでから `allow_from` などを確かめる（それまでの「`allow_from` は PROXY ヘッダより前」は、`proxy_protocol` のないルールと `from` の外の接続でだけ成り立つ）。
- PATCH でその場で変わる（次の接続から）。組の PUT・設定ファイルの再読み込みも `in_place`。引き継ぎ・保存：ルールの形に足すだけ。DB の `options` にも同じ形で書ける。
- 対象外（後の段階）：UDP の PROXY v2（データグラムごとのヘッダ。v0.4.16 で入れた、12.）。HTTP/3 の QUIC にはヘッダがない。
- 試験：単体（`net::proxy_in`：解析・上限・細切れ・時間切れ・検証）、`tests/proxy_protocol.rs`（`allow_from`・`limits`・`X-Forwarded-For` とアクセスログ・PROXY v2 で受けて PROXY v2 で送る・`LOCAL`・`required`・外からのヘッダ・形と PATCH）、ファジングの `proxy_header_in`。

## 10. `tls.routes[]` ごとの `source_ip`（v0.4.13、#297）

1 つのポートの `terminate`（`http` のルールを含む）のルールで、L7 の部分（PROXY のヘッダを受けない転送先）と、そのまま流す名前（Kubernetes など、PROXY v2 でクライアントを受けたい転送先）とで送信元の渡し方を分ける。

| 項目 | 形 | `features` | 既定 |
|---|---|---|---|
| route ごとの送信元の渡し方 | `tls.routes[].source_ip`（`proxy`・`proxy_v1`・`proxy_v2`） | `route_source_ip` | なし（ルールの `source_ip`） |

- 書ける route：L4 で転送先へつなぐもの（`terminate` の `passthrough: true` の route、`sni` のルールの route。`tcp`・`udp`）。PROXY のヘッダはクライアントのバイト（ClientHello）の前に置くので、終端せずに流す接続でだけ意味がはっきりする。rproxy が終端する route は `unsupported`（issue の「まずルールのもの、要るなら後で」）。
- `transparent` は route ごとには選べない（`unsupported`）：`IP_TRANSPARENT` のソケット・ポリシールーティング・転送先からの戻りの経路の準備がルールの単位で、名前ごとに変えると戻りの経路が合わない。`udp` の route の `proxy_v1` もルールと同じく `unsupported`。
- `transparent` のルールの route に `proxy*` を書いたとき：その route の転送先へは rproxy のアドレスからつなぐ（route の値をそのまま使う。ルールの `transparent` を残して PROXY ヘッダを足す形にはしない）。
- 実行時は route の `RouteTarget.source_ip` → `Target.source_ip`、`Runtime::source_ip_for` / `bind_as_for`（`tcp.rs` の `relay_hello`・`connect`、`udp.rs` の `session`）。PATCH・組の PUT・再読み込みは route の差し替え（`install_routes`）なので `in_place`（ルールの `source_ip` は今までどおり作り直し）。
- `proxy_protocol`（#296）で受けた接続では、ヘッダのクライアントを書く（ルールの `source_ip` と同じ）。
- 引き継ぎ・保存：ルールの形（`tls.routes[]`）に足すだけ。DB の `options.tls` にも同じ形で書ける。Traefik の変換は、ルーターごとに違う `proxyProtocol.version` を route の `source_ip` にする（終端しないルーターだけ）。
- 試験：単体（`tls::config` の検証、`config::plan` の round trip と `in_place`）、`tests/route_source_ip.rs`。

## 11. API の保存の書き込みの列（v0.4.14、#303）

kill -9 の直後に起動し直したプロセスが、止まったプロセスの書き込みの確定より先に `rproxy_rules` を読み、行はあるのにルールが動かない、が起きた（CI の `stored_rules_survive_kills_with_mariadb`）。直し方（オーナーの決定）：

- DB への仕事はすべて 1 本の列を通り、1 つの係が 1 本の接続とノードのロック（`GET_LOCK`）を持って順に実行する（`config::persist::queue`）。API は入れて確定を待つ。読み込み（起動時・照合）も同じ列を通るので、プロセスの中で古いものを読まない。
- 書き込みは時間に上限のあるトランザクション（`max_statement_time`・`innodb_lock_wait_timeout` 3 秒、`wait_timeout` 30 秒と ping）。止まったプロセスの書き込みも上限のうちに終わるので、起動はロックをその間（8 秒）だけ待って読む。`KILL CONNECTION` は使わない。取れなければ読めるもので始め、取れたら照らし直す。
- 定期の照合（既定 60 秒）は、列が空で API の変更が途中でないときに、ロックを待たずに取れたら：書けなかったものを書き直し、行に合わせて `origin: api` のルールだけを直す。取れなければ次の回へ。
- 同じ `node` の名前のプロセスからはロックを取り上げない。起動時に生きている接続（待つあいだに文を送っている）がロックを持ち続けていれば、`persist.duplicate_node` を出して起動をやめる（オーナーの決定：名前は一意。引き継ぎの新しいプロセスは確かめない）。DB に届かないあいだに起動して後から分かったときは、書き込みを `persisted: false` にして `persist.duplicate_node` を出す。
- 照合が行を正とするのは行が最新と分かっているルールだけ（書き込みは列に入れる前に「書きかけ」として覚える）。書き直しは API の変更を止めずに行い、照合の単独の区間は比べて当てるところだけ。drain を待つ削除は、行の削除を drain の前に列に入れ、drain のあいだ変更の共有の鍵を持たない（引き継ぎの `release` を止めない、待つのも 10 秒まで）。
- 列は trait（`PersistQueue`）の後ろに置き、今はプロセスの中の実装だけ（依存を足さない）。外の列（Redis など）に替えても呼び出し側は変わらない。
- 組（`rproxy_rule_sets`）も同じ列で書く。照合は書けなかった組を書き直すだけで、動いている組を行に合わせて変えることはしない（持ち主・世代の扱いが要るため）。

### 11.1 引き継ぎの写し・組の行・同じ名前の判定（v0.4.15、#305・#306・#307）

- 引き継ぎの写し（#305）：古いプロセスは写しを取る前に、API の変更（ルール・組の作成・変更・削除。`api::changing` の共有の鍵を持つもの）と照合の当てる区間が終わるのを `FREEZE_WAIT`（10 秒）まで待ち、変更の鍵（`changes`）を単独で持ったまま写しを取る（`handoff::prepare`・`Store::freeze`）。鍵は引き継げたら `release` まで持ち、引き継げなかったら（`handoff.refused` / `handoff.failed`）放す（`thaw`）。待っても終わらない変更があれば引き継ぎをしない（`handoff.failed`。古いプロセスが動き続け、変更はそこで最後まで動いて書かれる。バイナリのせいではないので、自動更新はその版を悪い版にしない）。引き継ぎが始まった後に鍵を得た変更（`guard` を引き継ぎの前に通ったもの）は、何も変えずに `503 upgrading` で断る。引き継ぎが失敗した後は断らずに続ける。
  写しから `release` までに失われるものがないこと：
  1. API の変更：写しの前に終わったもの（写しに入り、行は書けたか、書けていなければ `Unwritten` から `persist_pending` で渡る）と、何も変えずに断ったものしかない。写しから `release` までに古いプロセスでだけ動く変更はない。前の `RELEASE_WAIT` を超えた変更（古いプロセスにだけ入り `persisted: false`）は、もう起きない（`release` は凍らせた鍵をそのまま使い、待たない）。
  2. 写しの前に列に入った書き込み：古いプロセスの列が `Release` の前に終える（順番どおり、`Release` が最後）。書き込みは列に入れる前に `Unwritten` に覚えるので、写しの時点で終わっていなければ `persist_pending` に入り、新しいプロセスが同じ中身を書き直す（古いほうが先に通っていても、中身が戻ることはない）。新しいプロセスはロックが空くまで書けないので、2 つのプロセスの書き込みが入れ違うこともない。
  3. 照合：単独の区間（行に合わせてルールを変える）は鍵が要るので写しから `release` まで動かない。書き直し（鍵なし）は動いているルール＝写しの中身を書くだけ。`release` の後は列が閉じて止まる。
  4. drain を待つ削除：行の削除は drain の前に列に入っている（2. と同じ）。ルールは写しにない。
  5. 保存と関係のない変更（証明書・トークン・設定ファイル）は今までどおり `guard` が引き継ぎ中の新しい要求を断る。設定ファイルの固定ルールは写しに入れず、新しいプロセスがファイルから読む。DB の設定がなくても `Store` はあり（行を書かないだけ）、同じように待って止める。`Store` が作れなかったとき（`RPROXY_DATABASE_URL` の誤り、`degraded`）だけは待たないが、順番を待っていた変更はやはり断る。
  引き継ぎの状態の形は変えない（足すものもない）。
  引き継ぎをしなかったとき（写しの前の待ちが上限を超えた・マイナーが違う・新しいプロセスにつなげない・タスクの panic）は、どの道でも `handoff::Running` の drop が引き継ぎの印を外し、鍵を放し、自動更新に知らせる（`Upgrader::set_on_abort`）。自動更新は `upgrader.start` の前に書いた試し（`trial`）を、その版のものなら取り下げる（`end_trial`。動かなかった版なので悪い版にもしない）。前は試しが残り、起動役が動いていない版を、関係のない終わり方で悪い版にしたり、`promote` が今の版を良い版にしなかったりした。
- 組の行（#306）：組の行の中身（`ruleset_row`）は、行を列に入れるのと同じ `order` の中で読む（`Store::save_set(registry, name, by)`。ルールの `save_rule` と同じ形。PUT の後も照合の書き直しも）。同じ `generation` の PUT が重なっても、照合の書き直しと PUT がぶつかっても、最後に列に入った書き込みが最後に読んだ中身なので、SQL の `>=` で古い中身が勝つことはなく、`persisted: true` は行と動いている組が同じときだけになる。`ruleset_row` は組の書き込みの鍵（`rulesets.write`。PUT が新しい世代と etag を入れ終わるまで持つ）の下で読むので、ある版の etag と別の版のルールが混ざらない。
- 同じ名前の判定（#307）：
  - 起動時は、ロックを取った直後から（復元の前に）ping を始める（`Store::spawn_keepalive`）。復元に `LIVE_IDLE`（15 秒）より長くかかっても、もう 1 つのプロセスからは生きて見える（前は ping が復元の後の `spawn_background` からで、2 つ目が起動していた）。引き継ぎの新しいプロセスは、古いプロセスが放すまでロックを取れないので、今までどおり復元の後から（早く始めると `DUPLICATE_AFTER` を早く数え始めてしまう）。
  - 判定（`Holder::liveness_since`）は、`PROCESSLIST.TIME` が文の始まりと終わりで数え直されることを使う。同じ状態のまま `TIME` が戻った・何もしていない状態から文が始まった：生きている（死んだクライアントは文を送れない）。「1 回目は文の途中、2 回目は何もしていない（`LIVE_IDLE` より短い）」は決められない（`Unsure`）：MySQL（文に時間の上限がない）で、落ちたホストの長い文が間に終わったときにこう見える（前は生きているとみなして断っていた）。
  - 決められないときは、断らずに `DUPLICATE_LOOK_AGAIN`（20 秒）待ってもう 1 回見る（`after_looks`）。その間に、生きているものは ping し、死んだものは何もしないか `wait_timeout` で切られてロックが空く。3 回目でも決められなければ断らずに `restore.wait` で起動を続ける：重なっても、後のプロセスはロックを取り上げず、書き込みが `persisted: false` と `persist.duplicate_node`（`DUPLICATE_AFTER`）になるので、警告にとどめる方を選んだ。断るまでの時間は最長で約 60 秒（決められないときだけ。ふだんは今までどおり約 40 秒）。

## 12. UDP で PROXY protocol v2 を受け取る（v0.4.16、#312）

多段の構成（外側の rproxy → 内側の rproxy → 転送先）で、UDP でもクライアントのアドレスを保つ。外側の `source_ip: proxy_v2` はもともとデータグラムごとに PROXY v2（DGRAM）のヘッダを付けて送れたが、内側が読めなかった。

| 項目 | 形 | `features` | 既定 |
|---|---|---|---|
| UDP の PROXY ヘッダを受け取る | `udp` のルールの `proxy_protocol`（形は 9. と同じ） | `proxy_protocol_in_udp` | なし（今までどおり、ヘッダは読まない） |

- 形と意味は TCP と同じ（`from` は必須・空と `/0` は不可、`required` は既定 `true`）。新しい設定の項目はない。
- 解析：`net::proxy_in::parse_dgram`。v2 の DGRAM（`0x12`・`0x22`）、`LOCAL`、`AF_UNSPEC`（と転送の種類の指定なし、AF_UNIX）だけを受け付け、v1・STREAM・データグラムの中で終わらないヘッダは誤り。上限は TCP の解析と同じ（`V2_MAX_PAYLOAD` 4096 バイト）。TCP の `parse` と同じ `parse_v2` を使い、違いは転送の種類の判定だけ。データグラム 1 つの判断（信じる前段か・ヘッダのクライアント・外す長さ・捨てる理由）は純粋な関数 `datagram` で、ファジングの `proxy_header_in` も通す。
- どこで読むか：`l4::udp::serve` の、データグラムを受けたところ（`allow_from` より前）。前段からのデータグラムは、ヘッダを外した残り（受信のまとまりのバッファの中の位置をずらすだけ。写しは今までどおりセッションの列に入れる 1 回だけ）をセッションに渡す。DTLS・QUIC の名前の読み取り（`sniff`・`renamed`）も、DTLS の終端もヘッダのないデータグラムを見る。
- セッションの鍵：`Peer { from, local, named }`（前段のアドレス・ポート、受けたアドレス、ヘッダのクライアント）。返事は `from`（前段のソケット）へ、ヘッダなしで返す。外側の rproxy はセッションごとに転送先へのソケットを持つので、内側では前段のポートがクライアントごとに分かれる。同じ前段のポートのヘッダのクライアントが変わったら別のセッション（前のものは `udp_idle_secs` で終わる。決めたこと：ヘッダを付け替える前段はふつうないので、作り直さずに分ける方を単純にした）。
- 速さ：`proxy_protocol` のないルールは、データグラムのまとまりごとに relaxed load 1 回（`proxy_in::Slot`、`limits` と同じ形）で、データグラムごとの処理は変わらない。`Peer` の `Hash` はヘッダのクライアントがないとき、今までの（アドレス, 受けたアドレス）の組と同じものだけを混ぜる。ヘッダを読む道は、信じる前段の判定・解析・外す位置だけで割り当てなし（`benches/parse.rs` の `proxy_dgram`：手元で 1 データグラムあたり約 40〜45 ns。`benches/dataplane.rs` の `l4_udp/roundtrip_1KiB_proxy_protocol` は loopback の往復のばらつきの中で、ヘッダなしの `roundtrip_1KiB` と区別できない）。
- 拒否：`stats.denied` と `conn.denied`（`warn`、`reason: proxy_protocol` / `proxy_protocol_untrusted`、`error`、外からのものは `version`）。UDP のほかの拒否と同じく `Runtime.denied_log` で前段ごとに間引く（送信元を偽れる UDP で、ログをあふれさせない）。
- ヘッダのクライアントを使うところ：`allow_from`・`geoip`・`crowdsec`・`limits`（データグラムとセッション）・`bandwidth`、ログの `client`（前段は `proxy_peer`。データグラムの判定は `proxy_in::sync_with_peer`、セッションのタスクは `with_peer`）、`source_ip`（`proxy_v2` はヘッダのクライアントを書き、`transparent` はヘッダのクライアントで bind する）、route の `source_ip`（#297）。
- DPDK の道（`Bound::Dpdk`、実験の機能 `dpdk`）：ヘッダを読まない。どの道でも断る（`dpdk::proxy_protocol_refused`）：作成と作り直しは `dpdk::claim` が `bind_failed`、PATCH（と dry run）は `Registry::updated_spec` が同じ誤り、組の PUT と設定ファイルの再読み込みは `config::plan::in_place` が偽になって作り直し（`claim` で `failed`）。その場で変えて DPDK の道がヘッダを付けたままのデータグラムを流すことはない（なお付いていれば、DPDK の道の新しいセッションは作らず、`conn.error` は送信元ごとに間引く）。読めるようにするのは、実機の確かめと一緒に後で。
- 対象外：`http` のルールの HTTP/3（quinn の UDP）は今までどおりヘッダを読まない。
- PATCH・組の PUT・再読み込みは `in_place`（次のデータグラムのまとまりから）。引き継ぎ・保存はルールの形のまま（UDP のセッションは引き継ぎで作り直し）。
- 試験：単体（`net::proxy_in` の `parse_dgram`・`datagram`・`Slot`、`config::plan` の round trip と `in_place`、`l4::dpdk` の `dpdk_refuses_proxy_protocol_on_its_addresses`（機能 `dpdk`、CI の `dpdk.yml`））、`tests/proxy_protocol_udp.rs`（2 段の rproxy・`allow_from`・`required`・外からのヘッダ・壊れたヘッダ・送信元ごとの `limits`・QUIC の `sni` と route の `source_ip`・DTLS の終端・PATCH での付け外し・検証）、ファジングの `proxy_header_in`（DGRAM の seeds）、ベンチマーク。

## 13. 照合の前のパスと Host の正規化・身元のヘッダ・接続の時間の上限（v0.4.17、#320）

脆弱性の点検（2026-10-23）の高 C と中 M1。`RequestInfo.path` を生のまま照合していたので、`/%61dmin`・`//admin`・`/x/../admin` が `PathPrefix(`/admin`)` に付けた `basic_auth`・`oidc`・`forward_auth`・`ip_allow` を素通りして認証のないルートに流れた。Host の末尾のドットも当たらなかった。身元のヘッダ（X-Forwarded-User など）は認証のミドルウェアの中でしか消していなかった。HTTP の接続には、hyper-util の `auto` の判定・HTTP/2 のアイドル・リクエストの本文に待ち時間の上限がなかった。

| 項目 | 形 | `features` | 既定 |
|---|---|---|---|
| パスの正規化 | なし（いつも）。`http.raw_path: true` で止める | `http_options` の `path_normalize`・`raw_path` | **正規化する**（オーナーの決定で既定を変える。「省略したときは前のパッチと同じ」の例外） |
| Host の正規化 | なし（いつも） | `path_normalize` | 小文字・末尾のドットを落として照合 |
| 身元のヘッダを消す | なし（いつも） | `identity_headers` | 認証のミドルウェアのあるルールで消す |
| 接続の時間の上限 | `global.http.timeouts`（`tls_handshake`・`first_byte`・`request_headers`・`idle`・`request_body_idle`・`http2_ping_interval`・`http2_ping_timeout`） | `http_timeouts` | `10s`・`10s`・`30s`・`180s`・`60s`・`60s`・`20s` |

- パス（`l7::normalize::path`）：Traefik v3 の `sanitizePath` に合わせる。unreserved（RFC 3986 2.3）のパーセント符号化だけを戻し、ほかは符号化のまま 16 進を大文字に（`%2F` は区切りにしない。Go の Traefik は `%2F` を戻した `URL.Path` で `..` を解くが、rproxy は符号化のままのパスで解く：`/a%2F..%2Fadmin` は 1 つの区切りのまま。区切りを増やさない方が安全なので、ここだけ違う）、`.`・`..`・空の区切りを解き、ルートより上は `/` で止め（決めたこと：400 にせずに切り詰める。Go の `path.Clean`・RFC 3986 の remove_dot_segments と同じ）、末尾の `/` は元のパスにあれば残す。`%` の後に 16 進が 2 つないものは 400（決めたこと：Go の HTTP サーバも 400）。クエリは変えない。
- どこで：`server.rs` の `Conn::handle` の最初（HTTP/1.1・HTTP/2・HTTP/3 が通る 1 か所）で `normalize_target` が `Uri` を置き換える。以後の照合・ミドルウェア（`strip_prefix` など）・`forward_auth`（`X-Forwarded-Uri`）・`mirror`・転送先・アクセスログはどれも正規化したパスを見る。速さ：すでに正規化されたパスは 1 回なめるだけで `Cow::Borrowed`（割り当てなし、`Uri` もそのまま）。`benches/parse.rs` の `path_normalize`：手元（ほかの作業と共有の機械）で normal が約 70 ns、作り直しが約 750 ns（`matcher/route_table_7` の約 1 µs と同じ程度の機械）。
- `raw_path`（ルールの `http`）：Traefik の `entryPoints.<name>.http.sanitizePath: false` の代わり（URL をパスに埋める転送先など、`//` を残したいとき）。パスでの認証・`ip_allow` と組み合わせると安全でないと文書に書く。Host の正規化と身元のヘッダは `raw_path` でも変わらない。変換ツール（`rproxy-traefik-convert`）は `sanitizePath: false` を `raw_path: true` と注意書きにする。
- Host（`request_host`）：ポートを除き、小文字に、末尾のドットを 1 つ落とす。照合（`Host`・`HostRegexp`）と `tls.misdirected` が使う。転送先へ送る `Host`・`X-Forwarded-Host` はクライアントが送ったまま（決めたこと：転送先の仮想ホストの扱いを変えない。Traefik も送られたまま渡す）。
- 身元のヘッダ（`Router.identity_headers`、`Router::compile` で一度だけ作る）：ルールの `http.middlewares` のすべて（`servers[].middlewares` だけで使うものも）から、`basic_auth` の `user_header`、`oidc` の `IDENTITY_HEADERS`、`forward_auth` の `response_headers`、`*` と gRPC の `forward_auth` はよく使われる名前（oauth2-proxy・Authelia・Authentik）。認証に使う `Authorization`・`Proxy-Authorization`・`Cookie`・`Host` と、どれかの `forward_auth` の `request_headers` の名前は除く（消すと認証が通らない）。`Conn::handle` の最初（ACME・`oidc` のコールバック・照合より前）にどのルートでも消す。空ならなにもしない。
- 接続の時間の上限（`l7::timeouts`）：`HttpGlobal.timeouts`（`main` が `global.http` から入れる。再起動まで効かない）。
  - `tcp.rs` の `handle_http`：TLS のハンドシェイクは `tls_handshake`（L4 の `terminate` は今までの 10 秒のまま）。
  - `server.rs` の `serve`：接続ごとの `Activity`（始まったリクエストの数・処理中の数・最後に終わった時刻）。`service_fn` が `begin` し、応答の本文を包む `Tracked` が終わり（drop）で `Busy` を放す（応答の型を変えるだけで、もう 1 回は箱に入れない）。`Activity::expired` が、最初のリクエストの前は `first_byte`（`Metered` の rx が 0 のまま）と `request_headers`、いつも `idle`（処理中がないまま）を見て、過ぎたら `graceful_shutdown` と 1 秒の猶予の後に閉じる（`conn.close` の `reason`）。HTTP/1.1 の 2 つめからのヘッダは hyper の `header_read_timeout`（= `request_headers`）。HTTP/2 は `keep_alive_interval` / `keep_alive_timeout`（PING。PING に答えるクライアントは `idle` で閉じる）。
  - リクエストの本文：`IdleBody` が、読もうとして待つときだけタイマーを作り（本文のない GET は作らない）、フレームが届くたびに止め、待つあいだに `request_body_idle` が過ぎたら誤りで終える（`deadline::until` と同じく、正常な終わりに見せない）。転送先が読まないあいだ（背圧）は読もうとしないので数えない。
  - HTTP/3（`h3.rs`）：QUIC のハンドシェイクは `tls_handshake`、リクエストのヘッダ（`resolve_request`）は `request_headers`、本文を読むタスクの `recv_data` は `request_body_idle`（過ぎたら `stop_sending` と誤り）、処理中のリクエストのない接続は `idle` で GOAWAY（`h3.accept()` の待ちは接続に状態を持つので、`select!` で手放してよい）。
- レビューで足したこと：
  - `request_body_idle` は応答のヘッダを送った後（`timeouts::Responded`、`serve` と `h3.rs` の `request` が `handle` の後に立てる）と、`content-type: application/grpc…` のリクエスト（`is_grpc`）には効かない。最初のメッセージの後に黙る gRPC の双方向のストリーム（etcd の Watch・xDS）を既定で切らないため（GRPCRoute）。
  - 身元のヘッダは `forward_auth` の `request_headers` でも除かない（消すのはミドルウェアより前の 1 回なので、`oidc` の付けた値は後の `forward_auth` に届く。除くとその名前をルール全体で偽れた）。除くのは `Authorization`・`Proxy-Authorization`・`Cookie`・`Host` だけ。Authentik の `X-Authentik-*`、oauth2-proxy の `X-Auth-Request-Access-Token` を足した。`_` を `-` と読んで同じになる名前も消す（CGI・WSGI）。前の信頼する認証のプロキシの付けた同じ名前も消える（文書に書く）。
  - 転送先の解釈で残る回り込み（`..;/`・`\`・`%5C`・`%2F` を戻す転送先・二重の復号）を文書に書き、`http.strict_path`（既定は無効）で `%2F`・`%5C`・`%3B`・`%25`・`;`・`\` を含むパスを 400 にできるようにした（`normalize::risky`、`features.http_options` の `strict_path`。後の課題にせずここで入れた）。
  - 上限で閉じるとき、処理中のリクエストがあれば終わるまで待つ（`Activity::in_progress`。なければ 1 秒）。
  - アクセスログに `raw_path`（正規化でパスが変わったときだけ、送られたままのパス。検知のルールが `../` を見られるように）。
- 試験：単体（`l7::normalize`・`l7::timeouts`・`config` の `global.http`）、`tests/path_normalize.rs`（`/%61dmin`・`//admin`・`/x/../admin`・`/admin/.` などと末尾のドットの Host を HTTP/1.1・HTTP/2・HTTP/3 で、転送先が受け取るパス、400、`raw_path`、認証のないルートでの身元のヘッダ、何も送らない接続・slowloris・HTTP/2 の前置きだけ、HTTP/2 のアイドル、遅いアップロードが通ることと止まった本文）、`tests/http_semantics.rs`（転送先へのパスとクエリ）、ベンチマーク `path_normalize`。

## 14. API のルールが指せるファイル（v0.4.17、#319）

脆弱性の点検（2026-10-23）の高 A・中 M2・M3：`rules:write` のトークンは、ルールのファイルの項目に rproxy が読めるどのファイルでも書けた（所有者の確認 `net::files` は rproxy のものなら通す）。証明書のストアや ACME の保存先の鍵で TLS を終端でき（`allow_certs`・`acme:write` の回り込み）、`oidc.client_secret_file` に別の秘密（ほかのルールの cookie の秘密、CrowdSec のキー）を書くと、issuer を自由に書けるので自分の token endpoint に送らせられた。

| 項目 | 形 | `features` | 既定 |
|---|---|---|---|
| API のルールのファイルの制限 | 新しい設定はない。誤りの `code`：`403 protected_file`・`403 file_not_allowed`・`409 secret_reuse` | `protected_files` | いつも（設定ファイルのルールは今までどおり） |

- どこで：`control::rule_files::check`（`POST` / `PATCH /rules`・`PUT /rulesets/{name}`、`dry_run` も。`acme_api::check_rule_scope` の後）。ファイルの一覧は `net::protected::refs`：`tls` と `http` を JSON にして、`*_file` の項目をすべて拾う（項目を足しても名前が `_file` で終われば入る。終わらない名前でファイルを指す項目を足すときはここを直す）。
- 守るもの（`net::protected::current`）：証明書のストア（`tls::named::dir`、木）、ACME の保存先（木）と `Acme::protected_files`（DNS のプロバイダの秘密・EAB・`storage` の外のアカウントの鍵。CA のファイルは除く：ルールの CA と同じものを使ってよい）、CrowdSec のキー（`Bouncer::key_file`）、オプションの `RPROXY_TOKEN_FILE`・`RPROXY_TLS_KEY`（`set_process`、`main` が `--check-config` の前にも入れる）。
  - 決めたこと：秘密のファイルはディレクトリではなくそのファイルだけ。既定の `/etc/rproxy` にトークンのファイルと `users_file`・証明書が並び、ディレクトリで断ると今の使い方が動かなくなる。
- 比べ方（`resolve`）：`O_PATH` で開く（読む権限は要らない、FIFO で止まらない）→ `/proc/self/fd` の本当のパスと（デバイス, inode）。木は本当のパスの前方一致（要素ごと）、ファイルは inode（開けなければパス）。開けないパスは、ある親までの本当のパスに残りを `..` を除いて足したもの（後で保存される `<store>/<name>/current/tls.key` も今断る）。ファイルを読む時（`net::files::read`）には比べない：API は文字列しか渡せず、リンクを作れないので、確かめた後に行き先が変わるのは管理者がディスクを変えたときだけ。
- `allow_certs` のあるトークンはファイルを書けない（`Principal::limited_to_stored_certs`）：ストアの外の鍵でも、名前の制限を回り込む道になるため。
- OIDC（M2）：`net::protected::secret_conflicts`。client secret のファイルは、同じ（issuer, client_id）の client secret としてだけ使える。比べる相手は動いているすべてのルール（`Registry::file_refs`。PATCH は置き換える部分（`tls` / `http`）、組の PUT はその組のルールを除く）と、同じ変更の中のルール。今あるルールどうしの重なりは、その変更の誤りにしない。
- M4（cookie の秘密を使い回したときに別のルールのセッションが通る）：セッションと state の cookie の AES-256-GCM の関連データを cookie の名前・issuer・client_id にした（`oidc::Oidc::aad`）。今のセッションは上げたときに一度だけ無効になる（受け入れた：古い形を受け付けると回り込みが残る）。
- 設定ファイルのルール：断らない（ホストの管理者のもの）。`--check-config` が同じ判定を警告にする（`check.rs`）。DB・組の保存から戻すルール、引き継ぎで渡すルールも断らない（前の版で受け付けたもの。次の変更で確かめる）。
- 試験：単体（`net::protected`：木・ファイル・リンク・`..`・ハードリンク・まだないパス、項目の拾い方、client secret の使い道。`oidc`：別の issuer・client の cookie は開かない）、`tests/cert_api.rs`（`rule_files_may_not_reach_the_store`：ストアのファイル・リンク・`..`・後で保存されるもの、dry run・PATCH・組の PUT・サービスの `ca_file`、トークンのファイル、ほかの場所はよい、`allow_certs`、設定ファイルのルールは動く）、`tests/acme.rs`（`rules_may_not_name_acme_files`）、`tests/crowdsec.rs`（`rules_may_not_name_the_key_file`）、`tests/http_auth.rs`（`oidc_client_secrets_keep_to_one_use`）、`tests/check_config.rs`（`files_the_api_may_not_name_are_warnings`）。
- レビューで足したもの：カーネルのファイルシステム（`/proc`・`/sys`・`/dev`、`statfs` の種類）を断る（`/proc/self/environ` の環境変数・`/proc/self/fd/N`）。木は（デバイス, inode）でも比べる（bind mount）。戻したルールは `Registry::warn_protected` が `rule.protected_file` を出す（`restore_as`・組の復元・引き継ぎの組）。PATCH は `Registry::updated_spec` で出来上がるルール全体を確かめる。確かめは 1 つずつ（`CHECKS`）で、通った変更のファイルは `Intent` として変更が終わるまで後の確かめに数える（変更の名前解決の間は誰も待たせない。ファイルのない変更は何も取らない）。`net::files::read` も開いた fd がカーネルのファイルシステムなら断る（後の読み直しを `/proc` へ向けられない）。ファイルを見るのは `spawn_blocking`、`Registry::file_refs` はロックの下では写すだけ。`409 secret_reuse` の文にほかのルールのことは出さない。`PUT /rulesets` の断りも監査に残す。`RPROXY_DIFF_TOKEN_FILE` も守る。
- 残したもの：ほかのテナントのルールの鍵のファイル（守るファイルではないもの）を別のトークンが指せること（#323、15. で扱った）。

## 15. ほかの持ち主の鍵・秘密のファイル・戻すときに検証で落ちたルール（v0.4.18、#323・#327）

| 項目 | 形 | `features` | 既定 |
|---|---|---|---|
| ほかの持ち主の鍵・秘密のファイル（#323） | 新しい設定はない。誤りの `code`：`409 file_in_use` | `file_owners` | いつも（`admin` のトークンと設定ファイルのルールは今までどおり） |
| 戻すときに検証で落ちたルール（#327） | `GET /rules` の `state: failed`・`error`（形は今までの `failed` のルールと同じ）、`conditions` の `Accepted` が `False`（`Invalid`） | `invalid_restored` | いつも（前はログだけ） |

- #323 の持ち主（`net::protected::Owner`、`Registry::owner_of`）：設定ファイルのルールは `Static`、組のルールは組の持ち主（`Rulesets::owner`）、API で作ったルールは作ったトークン（`Registry.owners`。`create_by` が入れ、`take` で消す。`api` のルールで覚えていなければ `persist::Store::created_by`）、それ以外（`forward_rules` から戻したもの）は `Restored`（どのトークンとも違う）。PATCH で持ち主は変えない（作ったトークンのまま）。
- 比べるもの：`FileRef::is_secret`（`key_file` で終わる項目・`secret_file` で終わる項目・`users_file`）。証明書・チェーン・CA は公開のものなので比べない（`ca-certificates.crt` を全員が使えるように）。同じかは `Resolved::same`（inode。開けなければパス）。
- どこで：`rule_files::check` の `judge` → `owners`。守るファイルの確かめの後、`secret_conflicts` の前。`admin` のスコープ（`Principal::has(Admin)`、トークンファイルがないときも）は飛ばす。`PENDING` の `Intent` も変更のトークンを持つ。
- 決めたこと：PATCH・組の PUT は、置き換えるルールが今指すファイル（`Replacing` で外したルールのファイル）を比べない。宛先だけの PATCH が、前からの共有で断られないように（ポートの制限がそのルールの境界で、ファイルを新しく足すときだけ手が広がる）。
- 誤りの文は相手のことを出さない（キー・持ち主・項目）。前の版で作られた共有は断らず、`Registry::warn_shared_files`（`restore_as`・組の復元・引き継ぎの後）が組み合わせごとに 1 回 `rule.shared_file`。
- 引き継ぎ：状態に `owners`（足すだけ）。再起動では `dynamic` のルールの持ち主は残らない（`forward_rules` に列がない）。
- #327：`Registry.invalid`（キー → `Invalid { request, origin, error }`）。`Entry` には入れない（`RuleSpec` がないので、`Entry::spec` を使うところを変えずに済むように。待ち受けもポートも持たない）。`list`・`get` が `RuleView::invalid`（本文から作る）で出し、`create_spec`・`check_start` は同じキーを `409 already_exists`（`refuse_invalid_key`）、`take`（`DELETE`）は消すだけ、`update`（`PATCH`）は `rule::patched_request` で本文に重ねて `fix_invalid`（検証に通らなければ何も変えない。通れば `create_spec_in(.., fixing)` が表に入れるときに消す）。`insert_failed` はそのキーを失敗したルールのものにする。
- 戻す道：`restore_as` の検証の誤り → `note_invalid`（`listen_addr` が読めなければログだけ。キーが取られていれば `rule.duplicate`）。照合は `api` の行が変われば `forget_invalid` してもう一度、行がなくなれば消す。引き継ぎは状態の `invalid_rules`（保存されていたままの本文、足すだけ）を渡し、新しいプロセスが `restore_as` でもう一度検証する（`rules` には入れない：表示の形から戻すと既定で埋めた項目が変わるため）。
- レビューで足したもの：検証で落ちたルールのファイルも `Registry::file_refs` に入れる（持ち主は `owner_of_key`。直す PATCH は、そのルールを PATCH できるトークンならどれでも `kept` にする。動いているルールと同じ）。消す・行がなくなる・変わる・組に譲るときは `drop_invalid` が持ち主も忘れ、`forget_invalid` は照合の `Store.invalid` も消す（同じ行が戻れば出し直す）。持ち主は `create_spec_in` が表に入れるときに覚える（同じトークンの同時の作成が `409` にならないように）。戻す組のルールと同じキーは、組を当てる間だけ外し（`stash_invalid`）、組がそのキーを取ったものだけ消して `restore.conflict`（持ち主と行の `created_by` も忘れる）、ほかは戻す（`settle_invalid`）。組の `PUT` の計画は、検証で落ちたルールのキーも組の外のルールと同じく先に断る。`/metrics` の `failed` と `rproxy_rule_up 0` に数える。
- 試験：`tests/cert_api.rs`（`key_files_keep_to_their_owner`）、`tests/persist.rs`（`invalid_rules_keep_their_files_and_count`・`rows_that_do_not_validate_are_failed_rules`：メモリのストア、`rows_that_do_not_validate_with_mariadb`：本物のバイナリと MariaDB）、`tests/handoff_freeze.rs`（`invalid_rules_and_owners_carry_over`）。

## 16. 応答のキャッシュ（v0.4.19、#340）

| 項目 | 形 | `features` | 既定 |
|---|---|---|---|
| 応答のキャッシュ | ミドルウェア `cache`（`ttl` は必須。`stale_on_error`・`max_body`・`max_entries`・`max_memory`・`vary`・`status`・`share_credentials`・`share_after_auth`・`header`）。`stats.http.cache`・`rproxy_http_cache_*`・アクセスログの `cache` | `middlewares` の `cache` | 書いたルートだけ |

- 置き場所：`l7/middleware/cache.rs`。状態（`Store`：キー → `Slot { entry, flight }`、古い順の `order`、バイト数）は組み立てた `Router` のミドルウェアにあり、`http` を変えると空から（`rate_limit` と同じ。引き継ぎでも渡さない。数だけ `HttpCounters.cache` で渡す、足すだけ）。
- 道筋：`server.rs` の要求側で `Cache::request` がメモリから答える（`HIT`。後ろのミドルウェアは動かず、前のものの応答側は動く）か、`Pending` を `Sent.caches` に入れて先へ進む。応答側の `Cache::response` が持つかを決める。まとめ方は `tokio::sync::watch`：持っていないキーの最初のリクエストが `Lead`（`Slot.flight`）になり、同じキーのほかは待つ。`Lead` が答えを持てば `Fresh`、古い答えを返せば `Stale`、持てなければ `Uncacheable`（待っていたものはそれぞれ転送先へ。並ばせない）、drop（クライアントが切れた）なら `Abandoned`（待っていたものがもう一度見て、1 つが代わりに行く。3 回まで）。
- 決めたこと：
  - 持たないもの：GET・HEAD 以外、`Authorization`・`Cookie`・`Proxy-Authorization`（`share_credentials` で持つ）、`Range`・`Upgrade`・本文のあるリクエスト。`status` にない状態コード（選べるのは RFC 9110 §15.1 の既定でキャッシュできるもののうち 200・203・204・300・301・308・404・410）、`Set-Cookie`・`Cache-Control` の `no-store`・`private`・`no-cache`・`Vary: *`・`Content-Range`・`max_body` を超える本文・トレーラー・途中で切れた本文の応答。
  - 時間は `ttl` だけ（転送先の `max-age` などは見ない。運用で決めた短い時間を守るため）。クライアントの `Cache-Control` も見ない（だれでも転送先へ毎回送らせられないように）。
  - 認証：ルートで `cache` の後ろに通すかを決める種類（`GATES`：`ip_allow`・`geoip`・`crowdsec`・`basic_auth`・`forward_auth`・`oidc`）を置けない、前の利用者を確かめる種類（`SIGN_IN`）は `share_after_auth` が要る、ルートのサービスの転送先の `forward_auth` は断る（`HttpSpec::check_cache_route`）。キャッシュは利用者を区別しないので、利用者ごとに違う答えを別の利用者に見せないことを形で守る。
  - `Vary`：応答の `Vary` の名前（`Content-Encoding` があれば `Accept-Encoding` も）と答えたリクエストの値を持ち、合わないリクエストには使わない。キーごとに 1 つだけ持つ（値の多いヘッダは `vary` でキーを分ける）。
  - `max_memory`（既定 64 MiB）は issue になかったが足した：既定の `max_entries`（1024）× `max_body`（1 MiB）が 1 GiB になり、メモリを少なくする方針に合わないため。
  - 古いものから捨てる：`ttl` はミドルウェアごとに同じなので、入れた順が期限の順。入れるたびに `stale_on_error` まで過ぎたものを先頭から捨て、超えた分も先頭から。
  - 条件つきのリクエスト：先に行くリクエストからは `If-None-Match`・`If-Modified-Since` を外して全体を取り、`If-None-Match` だけ rproxy が 304 で答える。
- レビューで足したもの（#343）：
  - キーにルートの名前（同じミドルウェアを書いたルートどうしで答えを混ぜない。`Header` で分けたベータ版のルート、`ip_allow` の後ろのルート）、受けた方式とポート、`tls.client_auth` のルールではクライアント証明書（`X-Client-Verify` と `X-Forwarded-Client-Cert` の中身）を入れる（`cache::Ask`）。証明書を出したリクエストは資格情報（`share_credentials` なしは `BYPASS`）。
  - HTTP/2・HTTP/3 で `Content-Length` なしに DATA フレームを送る GET：`cache::settle` が本文を 1 秒まで見て（読んだものは戻す）、あれば `BYPASS`。
  - 認証のミドルウェアが応答に付けるもの（`oidc` の `Set-Cookie`、gRPC の `forward_auth` の `response_headers_to_add`）は、そのミドルウェアの応答側（チェーンの位置ごと）で付ける。前は応答側の前に全部付けていたので、後ろのキャッシュが持って別の利用者に返していた。後ろのミドルウェアの応答側はもうこれを見ない（`headers` の `remove` で消すなら前に置く）。
  - `cors`（と `headers` の `cors`）は許さないオリジンにも `Vary: Origin`（後ろのキャッシュが許さないオリジンへの答えを許したオリジンに返さないように）。
  - 持てない答えのキーは `ttl` のあいだ並ばせない（`Store.passes`、`max_entries` まで）。古い答えのない 5xx は待っていたものに渡す（`Done::Error`）。待つのは `WAIT_LIMIT`（10 秒）まで、本文を読むのは `COLLECT_LIMIT`（5 秒）まで、`text/event-stream` は持たない。
  - 落ちている間：`Slot.failed` から `ttl` は転送先へ行かずに `STALE`、その後は 1 つが試し、ほかはすぐ `STALE`。
  - `header` にホップごと・本文の形・キャッシュのヘッダを使わせない。`MISS` は転送先の `Age` を残す。`/metrics` の数は期限を過ぎたものを捨ててから。If-None-Match は引用符の中の `,` を読む。`Accept-Encoding` は符号化の名前の組で比べる。`oidc` の後ろで `share_credentials` のない `cache` は `--check-config` の警告（`HttpSpec::warnings`）。
  - 単体テストは止めた時計（`tokio::time::pause`、`Instant` は `tokio::time::Instant`）で時間を進める。
- 2 回目のレビュー（#343）：
  - `passes` は 1 人のクライアントでキャッシュを止められた（転送先が断るヘッダで 406、`Set-Cookie`、遅い本文）。答えそのものが理由のもの（`Verdict::Strike`：`Cache-Control`・`Set-Cookie`・`Vary: *`・大きさ・`text/event-stream`）だけを数え、`STRIKES`（3）回続いたら（前から `ttl` 以内）`ttl` のあいだ待たせない。リクエストのせいでも起きるもの（`Verdict::Reset`：`status` の外・`Content-Range`、遅い・切れた本文）は数え直し。`Pass` は答えの `Vary` の値を持ち、合うリクエストだけに効く。新しい答えを先に返す。`Pass` の大きさは `max_memory` に数え、期限を過ぎたものは `purge` が捨てる。
  - `settle` はヘッダで BYPASS にならないとき（`Cache::admits`）だけ。`Expect` は BYPASS（HTTP/1.1 で `100 Continue` を送らせない）。空の DATA フレームは読み飛ばす（HTTP/2 で HEADERS に END_STREAM がなく、空の DATA で終わるもの）。HTTP/3 の本文 `ChannelBody` に `is_end_stream`（読み手が終わりまで送った）。
  - 古い答えのない 5xx は待っていたものに渡すだけ（`Done::Error`、持たない）。待たずに 1 人で行ったリクエストが落ちたのを見ても `Slot.failed` を付け、すぐ `STALE` の時間が始まる。
  - `cors` の `Vary: Origin` は、どのオリジンでも許して資格情報を許さない（`*`）ときも付ける：`Origin` のないリクエストの答え（CORS のヘッダなし）を、`Origin` のあるリクエストに返さないため（後ろのキャッシュ）。
- プロセス全体の上限（#349、`features.cache_process_memory`）：`max_memory` はミドルウェアごと（16 GiB まで）なので、ルールを何本も作って `cache` を付けるとプロセスのメモリを使い切れる（UI #172 のレビュー）。すべての `cache` の持つ量（答えと `passes`）の合計を `RPROXY_CACHE_MAX_MEMORY`（`--cache-max-memory`、既定 512 MiB、`0` でなし）までにする。
  - 数え方：プロセスに 1 つの `cache::Budget`（原子的な `used` と `limit`）。`Store` が増やすとき（`insert`・`strike`）は先に `Budget::reserve`（比べて足すのを 1 つの CAS）、減らすとき（`take`・`sweep`・`unpass`）と `Store` の drop（`http` を変えた・ルールを消した）で戻す。`Store` は `Arc<Mutex<Store>>` にして `Budget` が `Weak` で持つ。
  - 入らないとき：まずほかの `cache` の `stale_on_error` を過ぎた答えを捨てる（しばらく使われていない `cache` は期限を過ぎた答えを持ったままなので。ほかの `Store` は `try_lock` だけで待たない：2 つの `cache` が同時にしても止まらない）、次に自分の古い答えから捨てる。比べるのは自分の答えのバイトだけ（`passes` は捨てられないので `pass_memory` を除く）で、捨てるたびに見直す（ほかの `cache` も同時に取るので）。自分のほかの答えを全部捨てても入らないなら捨てずに持たない（ほかの `cache` の答えは消さない）。同じキーの古い答えは、新しい答えの分（差だけ、`grow`）を取れてから入れ替える（入らなければ古い答えが残り、`stale_on_error` で返せる。レビュー #350）。ほかの `cache` の期限内の答えは取らないので、`ttl` の長い・大きい `cache` は期限まで上限を占められる（`rproxy_http_cache_memory_bytes` で見る）。引き継ぎの間は古いプロセスと新しいプロセスがそれぞれの上限を持つ。持たない答えも返す（`MISS`）。持てない理由は答えのせいではないので `passes` の数には入れない。`passes` の記録が入らなければ記録しない（待つのが前と同じになるだけ）。
  - 下げたとき：持っている答えは期限か、場所を空けるまで残る。新しい答えは入るときだけ持つ。
  - `0` を既定にしないのは、既定のままでルールを増やしてもプロセスを落とせないようにするため（前のパッチは上限なし。512 MiB は既定の `max_memory` 64 MiB の 8 個分）。
  - `global` の API の live の項目 `cache_max_memory`（`RPROXY_UDP_MAX_SESSIONS` と同じく環境変数の項目で、ファイルの鍵はない。与えたら `409 static`）。入れ替えは `cache::set_max_memory`（原子的な値 1 つ）。
  - `/metrics`：`rproxy_http_cache_memory_bytes`（合計。ルールごとの数を取るときに期限を過ぎたものを捨てた後）・`rproxy_http_cache_memory_limit_bytes`。
  - 答えのある道（`HIT`）は変えない（`Store` の場所が 1 つ間接になるだけ。`Entry`・`Cache` の大きさは変えない）。
- 測るもの：`benches/dataplane.rs` の `l7_cache/hit`（PR の `Benchmarks` が比べる。最初に 1 回埋めて、測るものはすべて `HIT` を確かめる）。
- 試験：`tests/http_cache.rs`、`tests/http_cache_budget.rs`（プロセス全体の上限。上限がプロセスで 1 つなので別のテストのバイナリ）、`src/l7/middleware/cache.rs` の単体テスト。

## 17. global の設定の API（v0.4.19、#342）

| 項目 | 形 | `features` | 既定 |
|---|---|---|---|
| `GET` / `PATCH /config/global` | `admin`。本文は設定ファイルの `global` の形、`null` で消す。誤りの `code`：`409 static`・`restart_only`・`in_use`、`403 protected_file`、`502 crowdsec_unavailable`、`503 not_loaded`。テーブル `rproxy_global`（UI の migration 013）。`RPROXY_API_ACCESS_LOG_DIR` | `global_api` | API で何も入れなければ今までどおり（ファイル・環境変数・既定） |

- オーナーの決定：ファイル（と環境変数）に書いた項目はファイルが勝つ。API は書いていない項目だけ。
- 持ち主：`config::global::Settings`（`Registry::global`）。ファイルの項目（`Values::of_file`：書いたかは `ConfigDoc::global_raw` で見る。`trusted_proxies: []` も書いたうち）・環境変数の項目（`RPROXY_UDP_MAX_SESSIONS`・`RPROXY_CACHE_MAX_MEMORY`（#349）を与えたか：`main` が clap の `value_source` で見る）・API の値（効かせていないもの `failed` も）・保存されていたがこの版が読まないもの（`kept`）・効いている値（`Live`）と出どころ。決め方は項目ごとに ファイル → 環境変数 → API → 既定。
- 入れ替え：`HttpGlobal` の中の `Snapshot`（`trusted_proxies`・アクセスログの行き先・CrowdSec の bouncer・`timeouts`）を丸ごと 1 回で差し替える（`HttpGlobal::update`）。`server.rs` の `Conn::handle` はリクエストの始めに写しを 1 つ取り、`Forwarded` の判定・`client_ip`・アクセスログ（`Logged`）まで同じものを使う。`timeouts` は接続の始めに読む。UDP は `udp::set_max_sessions`。
- 組み立てと差し替え：先にすべて組み立て（ファイルを開く・新しい bouncer を動かして最初の取得を `BOUNCER_SYNC_WAIT` 10 秒まで待つ）、差し替えは `Registry::under_rules_lock` の中で行う（そこでルールが CrowdSec を使うかを読む）。ルールの作成・変更は表に入れる直前（`start`・`apply`、ルールの鍵の下）に `crowdsec_gate` でもう一度確かめるので、`crowdsec` を外す変更とそれを使うルールが入れ違うことはない（レビュー M3、`tests/global_api.rs` の `clearing_crowdsec_never_crosses_a_rule_that_needs_it`）。取得できない bouncer は入れず、古いものを残す（API は `502`、読み直しは `config.global_kept`）。古い bouncer は入れ替えた後に止める（`NewBouncer` は使われなければ drop で止まる）。戻すとき（DB・引き継ぎ・照合が後から読んだとき）は `HANDOFF_SYNC_WAIT`（2 秒）まで待ち、取れなくても入れる（設定ファイルの `crowdsec` を起動のときに入れるのと同じく、取れるまではルールの `on_error`）。
- 起動のときだけの項目（`performance`・`files`・制御 API の待ち受け。`geoip`・`acme` は v0.4.22 から live、24.・25.）は表示だけ。表示は秘密を伏せる（`redacted`、#347：`acme` は形だけ、ほかはヘッダの値・`body`・秘密らしい名前・URL の利用者とクエリを `***`）。`acme`・`geoip` は #345 で（大きいので後に回した）。`files`（所有者の確認）は API で弱められないよう、これからも API では変えない案。
- 秘密・信頼に関わる項目（`Item::unix_only`：`trusted_proxies`・`access_log`・`crowdsec`、後の `acme`）は `RPROXY_API_RELOAD_UNIX_ONLY` の下で Unix ソケットからだけ（dry run も。断ったものも監査の行）。パスは絶対パスで、`net::protected::protecting`（rproxy の秘密・ストア・カーネルのファイルシステム）を通す。アクセスログは任意のファイルを書けてしまい（例：`/etc/profile.d` に要求の中身）、tracing-appender の古いファイルの削除で同じ名前で始まるファイルを消せる（レビュー M1）ので、`RPROXY_API_ACCESS_LOG_DIR`（既定なし。rproxy のアクセスログだけのディレクトリ）のすぐ下の、リンクでない、拡張子が空（`x.`）でない（削除が名前で始まるすべてのファイルに及ぶ、#347）、rproxy のログと名前の重ならない、削除が `<名前>.<YYYY-MM-DD>.<拡張子>` の形でないファイルに及ばないものだけ（`State::access_log_allowed`。確かめは PATCH のとき）。戻した値にも同じ確かめをする。API で入れたキーのファイルも `protected::current` に入る。
- 読み直し：`ConfigReloader::reload` が `Settings::prepare_file`（組み立て）→ `Registry::validate_static`（ルール）→ `commit_file`（差し替え）→ `reload_static`。`prepare_file` が取った順番（`turn` の所有の鍵、`FilePrepared` が持つ）を `commit_file` まで放さないので、その間の PATCH は後に回る（2 回目のレビュー M1。`a_patch_during_a_reload_is_not_undone`）。ルールの誤りでも live の項目の誤りでも何も変えない（レビュー M5）。ルールが使う `crowdsec`（`appsec` の `appsec_url`）をファイルが外したら残す（`kept_crowdsec`、`GET` の `kept`、ほかの PATCH でも残し、引き継ぎで渡す。使うルールがなくなった後の差し替えで外す）。書けないアクセスログは主のログに出し（`access_log_fallback`）、`reload` のたびに `retry_access_log`。`restart_needed` は起動のときだけの項目だけ（前は live の項目も出していた）。`plan_config` に `global_changes`。
- 保存：`persist::Store::save_global`（`order` の中で値を読んで列に入れる。`Unwritten.global`・`latest_global`、引き継ぎの `Pending.global`）。行は項目ごとに読み（`Values::read_stored`）、読めない値・知らない項目は `kept` に残して書き戻す（`GLOBAL_SPEC_VERSION` は `rproxy_global` だけの番号。新しい版の行も知っている項目だけ読む）。照合は書き直すだけ（行は rproxy だけが書くので、行を正にしない）。起動は `forward_rules` を読んだ後・ルールを戻す前に `load_global` → `Settings::restore`。読めなければ（行が読めない形も）`set_not_loaded`：`PATCH` は `503 not_loaded`、`stored` は None で書かない（書けば保存したものを消す、レビュー M4）。照合が先に読み直す。`crowdsec` が効かないあいだに `crowdsec_gate` で起動できなかったルール（誤りの理由 `error::Reason::NeedsCrowdsec`。`ApiError::needs_crowdsec` が `crowdsec_gate`・`build_parts`・`crowdsec::check_refs` で付け、`Failed.reason` が持つ。文は `NEEDS_CROWDSEC` から作る、#347）は、`crowdsec` が効いたとき（戻す・PATCH・読み直し）に `Registry::retry_waiting_for_crowdsec` で動かし直す（2 回目のレビュー M2）。動かし直し（名前解決を含む）は `turn` を放してから行う（ルールごとに世代と `crowdsec_gate` をルールの鍵の下で確かめ直すので、その間の変更と入れ違わない。その場で変わったルールは `spec` も比べて古い形を動かさない。名前をまだ引けなければ `insert_failed` と同じく `retry_start` で試し直す、#347）。戻す bouncer（起動のとき・引き継ぎ・定期の照合が後から読んだとき）は最初の取得を `HANDOFF_SYNC_WAIT`（2 秒）まで待ってから、取れなくても入れる。そのため LAPI が答えないと、起動（ルールを戻す前）と照合はそれぞれ最大 2 秒遅れる。
- 引き継ぎ：状態の `global`（足すだけ。`Handoff`：保存の形の値（知らない項目も）・書いた人・時刻・`persisted`・`not_loaded`・`kept_crowdsec`）を `State::restore_rules` がルールより先に戻す。v0.4.19 より前への引き継ぎでは渡らない（DB の行は残る）。
- 試験：`tests/global_api.rs`（入れ違い・読み直しの誤りで変わらない・読めないときの PATCH・取得できない bouncer・`appsec` の読み直し・`conf.d` の 2 つ目のファイルの `global` も）、`tests/persist.rs`（`global_values_survive_a_restart_with_mariadb`）、`src/config/global.rs` の単体テスト（アクセスログの場所・項目ごとの読み込み）。

## 18. 宛先ごとの上限（v0.4.19、#341）

| 項目 | 形 | `features` | 既定 |
|---|---|---|---|
| 宛先ごとの上限 | L4 の `targets[].max_connections`（`tls.routes[].targets[]` も）・`http.services.<名前>.servers[].max_connections`（1 以上の整数）。断った `reason`：`target_full` | `target_max_connections` | なし（上限なし。今までと同じ） |

- 出口の送信量で選ぶ方式は、つなぐ時点で量が分からず遅れて揺れるので採らない（#341）。宛先ごとの帯域の上限は次の段階（別の issue）。
- L4：`balance::Member` の `active`（`Arc<AtomicU64>`）と `max`。`Lease::take` が比べて足すのを 1 つの CAS で行う（上限のない宛先は今までどおり `fetch_add` 1 回）。`Pool::order` はいっぱいの宛先を down と同じく選ぶ候補から外し、最後に並べる（それまでに空けば使える。`Lease::take` が断れば飛ばす）。上限のない `Pool`（`capped` が偽）では数を見ない。
- 断る：TCP は `tcp.rs` の `handle_client` で `limits` の `admit` の前に `Pool::all_full`（`tls.routes` のないとき）、`connect` で試せる宛先がどれも `Lease::take` で断られたら `TargetFull`（何も送らずに閉じる。リセットしない）。UDP は `serve` の新しいセッションの前に同じく、`pick` が `Miss::Full` ならセッションを作らない。DTLS を終端するセッションと `tls.routes` の宛先も数える（UDP の route の宛先はこれまで数えていなかった）。HTTP は `forward` が `Service::pick`（いっぱいの転送先を飛ばす）→ `Server::admit`（`Hold::counting_below` の CAS）。取り合いで負けたら選び直す。どれも `limits::refused`（`Reason::TargetFull`）。
- 数の正しさ：数は `Lease` / `Hold` の drop だけで減らすので、どの終わり方（誤り・`kill`・UDP のアイドル・移動）でも戻る。PATCH で `Pool` を作り直すときは同じアドレス・ポートの宛先に `active` を渡す（`Pool::counter_for`。`tls.routes` は同じ名前の route）。UDP のセッションは渡った宛先が up なら移らない（`Lease::carried_to` / `move_to`。DPDK の道も）。
- 引き継ぎの状態：`Counters.limited` は `[u64; 4]` のまま（前の版のプロセスが読めるように）、`target_full` を別に足した。宛先ごとの数は渡さない（数はプロセスごと。古いプロセスの残りの接続は古いプロセスが数える）。
- 表示：`stats.targets[]` の `max_connections`・`full`、1 つの宛先でも `max_connections` があれば `stats.targets` を出す（`Pool::shown`。`Pool.reported` は変えない）。`rproxy_target_full`（`rproxy_target_connections` と同じく `route` のラベル、ルールの宛先は空）。`http` は `ServerHealth` の `max_connections`・`in_flight`・`full`（上限のある転送先だけ）。
- CrowdSec の `rproxy-conn-limited` は `reason: target_full` を数えない（転送先の混み具合で、クライアントを ban しない）。
- ベンチマーク：`benches/parse.rs` の `balance`（4 つの宛先の `order` と `Lease::take`。上限なしと、届かない上限つき）。
- 試験：単体（`balance`：spillover・round_robin・least_conn・down と full・作り直しで数を渡す・8 スレッドで上限を超えない、`backend`：転送先の飛ばし方と `admit`、`handoff`：前の版の状態を読む）、`tests/target_caps.rs`（TCP の spillover と断り・接続の失敗で数が戻る・PATCH で数を渡す・UDP のアイドルで戻る・HTTP の spillover と 503・検証と `features`）。
- レビューで直したもの：up の宛先がすべていっぱいなら down の宛先を試さずに断る（`http` と同じ。`Pool::order` はそのとき down の宛先を入れず、`Pool::all_full` が真。up の宛先がないときに down の宛先を試すのは今までどおり）。宛先が 1 つのルールは `max_connections` があっても `Pool.reported` にしない（`Pool::shown` で `stats.targets` と `rproxy_target_connections`・`rproxy_target_full` だけを出し、`target.down`・`all_targets_down`・`rproxy_target_up` は前の版と同じく出さない）。`tls.routes` の宛先は `stats.tls_routes`（`RouteTargetsStatus`）と `route` のラベル。PATCH で外した宛先の数は、接続が残っている間 `Pool.retired`（アドレスと `Weak`）に持ち、後の PATCH で戻せば数える。TCP の前の確かめは `limits` の `admit` より前（`limits` のトークンを使わない）。宛先を試してから分かった断り（確かめの後にいっぱいになった・`tls.routes`）は `stats.total_connections` に残す（カウンタは減らさない。`rproxy_connections_total` が戻らないように）。`Stats.limited` は 4 つのまま、`target_full` は別の項目（前からの数の並びを変えない）。`l7_http2/request` が CI で 12〜20% 遅く出た原因は `Server` が 280 から 288 バイトに大きくなったこと（項目を足しただけの試しのブランチで同じ差が出た。musl の割り当ての大きさの区分が変わる）で、`weight` と `max` を u32 で並べて大きさを前と同じにした。いっぱいの候補は接続の待ち時間（`FAILOVER_CONNECT_TIMEOUT`）を決める「ほかに試せる宛先」に数えない。`retry` で次を待つ間は転送先の数を放す。`sticky` の転送先が一時いっぱいならクッキーを付け替えない。
- 試験（レビューで足したもの）：`tests/target_caps.rs`（`a_udp_session_stays_on_its_target_through_a_patch`：PATCH の後も UDP のセッションが渡った宛先に残る、1 つの宛先は up / down を報告しない）、`tests/tls.rs`（`a_tls_route_target_takes_its_max_connections_and_a_patch_keeps_the_count`）、`tests/dtls.rs`（`dtls_sessions_count_against_the_target_cap`）、`scripts/test-dpdk.sh`（DPDK の道の `target_full`）、単体（`order` と `order_slow` を宛先 64 まで・いろいろな上限で比べる、2 回の PATCH で数を渡す）。

## 19. L4 の TCP の中継の時間切れ（v0.4.20、#353・#359）

| 項目 | 形 | `features` | 既定 |
|---|---|---|---|
| 何も運ばない接続の時間切れ | L4 の `tcp` のルールの `idle_timeout`（`0s` で上限なし、ほかは `1s` 以上） | `tcp_idle_timeout` | `1h`（**既定が変わる**。v0.4.19 までは上限なし） |
| 半分閉じた後の時間切れ | `half_close_timeout`（`0s` で `idle_timeout` だけ、ほかは `1s` 以上） | 同上 | 1 分（`idle_timeout` が短ければそれ。**変わる**） |
| keepalive | なし（両側のソケットに `SO_KEEPALIVE`、間隔はカーネルの設定。`http` のルールの受け付けた接続と転送先への接続にも） | 同上 | 有効（**変わる**） |
| 宛先への接続の既定の時間 | `connect_timeout` を省いたとき | 同上 | 宛先が 1 つなら 30 秒（**変わる**。前は OS の再送、Linux で約 127 秒）。ほかに宛先があれば今までどおり 5 秒 |

既定の値はオーナーの決定（2026-11-05 の点検）。

- しくみ：`l4/idle.rs`。中継は読み書きでバイトを運ぶたびに `Progress` に印を付ける（load と store だけ。タイマーには触らない）。`expired`（手で書いた Future の `Expiry`）が上限の 1/8（10 ms〜1 分）ごとに起きて比べ、運ばない時間が上限を超えたら終わる。半分閉じは poll のたびに見る（`within` が中継の直後に poll するので、FIN を読んだのと同じ起床で短い上限に切り替わり、タイマーは増えない）。効いている上限がないあいだ（`idle_timeout: 0s` で半分閉じの前）はタイマーを持たない。`tcp.rs` の `finish`（TLS の終端・STARTTLS・`bandwidth`、splice のないとき）は両側を `Tracked` で包み、`finish_plain` の splice の道（`splice::relay`）はユーザー空間のコピーを `Tracked` で、splice は 1 回ごとに印を付ける。EOF（FIN）を読んだら半分閉じの印で、そこから `half_close_timeout`。数えるのは接続のバイトだけ（keepalive のプローブはカーネルの中で答えるので見えない。アプリケーションの ping のない DB のプールなどは 1 時間で切れる）。
- 書けないまま（相手が読まない）は、読み込みも止まる（バッファ・パイプ・ソケットのバッファがいっぱい）ので「運ばない」になり、同じ時間切れで閉じる（別の時間は持たない）。
- 時間切れは両側をリセット（SO_LINGER 0）して閉じる（データの完全性 #134：途中で切ったものを完全に終わったように見せない）。ログは `conn.close` の `reason: idle_timeout` / `half_close_timeout`（よくある終わり方なので `conn.error` の警告にしない）。
- `http` のルールは `global.http.timeouts`（`idle_timeout` は `invalid`。WebSocket の upgrade の中継にも掛けない）。
- `TCP_USER_TIMEOUT` は付けない：keepalive と一緒だと（Linux は `user_timeout` を過ぎてプローブを 1 つでも送っていれば切る）最初の応答のないプローブで切れ、keepalive より長くすると消えた相手への再送をカーネルの既定（`tcp_retries2`、約 15 分）より長く待たせる。読まない相手は `idle_timeout` で閉じる。keepalive の間隔をルールで決める形は足さない（カーネルの設定を運用で変えられる）。
- `half_close_timeout` をルールごとにしたのは、送り終えてから最初の返事まで長く待つもの（`nc -N`、`shutdown(SHUT_WR)` してから待つ RPC・バックアップの道具）が `idle_timeout` を外さずに外せるように（レビュー）。`0s` で `idle_timeout` だけ。
- PATCH の `idle_timeout` / `half_close_timeout` は次の接続から（接続の始めに 1 回読む）。省けば今のまま、`0s` で上限なし（既定に戻すには `1h` / `1m`）。`http` のルールでは `invalid`（L4 のルールは PATCH で `http` にできないので、付いたまま `http` になることはない）。
- UI の DB（`forward_rules`、`config/db.rs`）から戻したルールは、`options` 列の `idle_timeout`・`half_close_timeout` を読む（UI #181。なければ既定）。
- 引き継ぎ・保存：ルールの形に足すだけ（`GET /rules` の形・`rproxy_rules.spec`。付けたときだけ出すので、付けていないルールの形は前と同じ）。
- #359 の残り：STARTTLS の転送先の返事は 1 つの返事で 128 行・64 KiB まで（`starttls::read_reply`）、STARTTLS の前のやり取りは全体で 5 分まで（`DIALOGUE_TIMEOUT`。前は 32 回 × 60 秒で 32 分）。宛先を外したときの戻すタイマーは `Ejection` ごとに 1 つ（`outlier::after`。すべての宛先が down で接続のたびに外し直しても、タスクは増えずに 1 つが期限を追う）。ClientHello のバイトは送ったら捨てる（`relay_hello`、`Prefixed` は渡し終えたら）。`terminate` の passthrough の route のための ClientHello の読み込みは `rt.kill` で止まり、accept の誤りの後の 100 ms の待ちは `stop` で止まる。
- TLS のハンドシェイクの同時の数のプロセス全体の上限は設けない（決定）：ハンドシェイクは 10 秒（`http` は `tls_handshake`）で切れ、CPU はワーカーのスレッドの数までで、送信元ごとはルールの `limits` で絞れる。全体の上限は、攻撃のあいだほかのルールの正しい接続まで待たせる。
- PATCH で `limits`・`bandwidth` を変えたとき、前からの接続は古い表を持ったまま（`Permit` が古い表を指す）。`idle_timeout` で長くても 1 時間で終わるので、ここでは変えない。
- 戻すタイマーは、待っていたタスクが期限の後にもう一度外れていないか見てから `target.up` を出す（その間の外し直しでは出さない）。`connect_timeout` を省いたときは、後に試せるアドレスが残っていれば 5 秒、最後のアドレスは 30 秒（両方のアドレスを持つ名前は 2 つと数える）。
- 試験：単体（`l4::idle`：進めば延びる・半分閉じで短くなる・どちらか一方だけ・`Tracked`、`starttls`：長い返事・全体の期限、`outlier::one_timer_per_ejection`、`net::source` の keepalive）、`tests/tcp_deadlines.rs`（平文と TLS の終端で黙った接続が閉じ、両側が RST を受け `conn.close` の `reason` が出る・進む接続は閉じない・読まない転送先で書けない接続が閉じる・splice に移った後に黙れば閉じ、splice で運び続ければ閉じない・半分閉じの後の `half_close_timeout` と `0s`・PATCH・検証・`features`）。

## 20. 制御 API の上限（v0.4.20、#358）

点検（2026-11-05）で、`rules:write` のトークンがプロセスの資源と `/metrics` を壊せるところを閉じる。形は `features.control_limits`、使い方は docs/API.md の「制御 API の上限」。

- 決めたこと：
  - 上限はトークンの頼むものだけに効かせる。設定ファイル・DB・引き継ぎから戻すルールは数えるが断らない（管理者の書いたもの・前に通ったものを起動で落とさない）。増やさない変更はいつでも通す（上限を下げた後に片付けられるように）。
  - 既定：ルール 10000・組 1000・待ち受けのソケットはファイル記述子の上限から 1024（制御 API・DB・DNS・ファイルの分）を除いた半分。トークンの `max_rules`・`max_rulesets` は既定なし（今のトークンファイルの動きを変えない）。
  - ファイル記述子の枠（#370、#364 のマージで見つかった）：前は接続とセッションの枠（`core::budget`、#354）も `RLIMIT_NOFILE − 1024` を別に数え、両方が埋まると 1.5 倍になって 1024 の取り置きを食った。接続とセッションの枠を「上限 − 1024 − `RPROXY_MAX_LISTENERS`」（256 以上）にして、2 つで 1024 を残す（自動なら半分ずつ）。待ち受けのソケットを同じ枠の `Ticket` で取る案はやめた：ソケットを開く道（ルールの作成・ポートの範囲・`http3`・引き継ぎで受け取るソケット）が多く、引き継ぎや設定ファイルのソケットを断れない。枠を起動で 1 回決める今の形なら、接続ごとの道（`Ticket::take` の CAS 1 回）は変わらない。値を決めて合わせて超える（ソケットの数が上限 − 1024 − 256 より大きい、上限が 1536 より小さい）ときは起動で `degraded`（`part: fd_budget`）の警告だけ出し、どちらの値も変えない。
  - `listen_freebind` は `admin`・`allow_freebind: true`・組の `PUT` では `allow_rulesets` のあるトークン（レビューで変えた：rproxy-gateway のトークンは admin でなく、`spec.addresses` の Gateway に付けるので、admin だけにすると更新の後に組が止まる）。組の `PUT` は新しいルール・変わるルールだけ確かめる。大きなポートの範囲を admin だけにする案はやめた（UI のトークンは admin でなく、webrtc-media のプロファイルが 50000-60000 を使う）。プロセスの `RPROXY_MAX_RANGE_PORTS` とソケットの上限に任せる。
  - 名前は例に挙がった `[A-Za-z0-9._:-]{1,253}` ではなく、「制御文字・空白・`"`・`\`・`` ` ``・`{`・`}` を含まない 1〜512 バイト」にした：rproxy-gateway の名前は `/` を含み、`grpc:<名前空間 63>/<名前 253>/r…` で 253 を超えうる。日本語の名前も今の設定で使える。名前は API に送るものだけ確かめる（レビューで変えた：DB・引き継ぎで戻す組を落とさない。設定ファイルも前のまま）。`/metrics` はどのラベルも `\`・`"`・改行をエスケープする（`core::prom::label`）ので、名前の制限は二重の守り。
  - ファイルの大きさ：証明書・鍵・秘密を 1 MiB にすると大きな CA の束に足りないことがあるので 4 MiB、`users_file` は 16 MiB。
  - 組の `PUT` の本文は 32 MiB のまま（rproxy-gateway の大きな組を断らない）。代わりに本文を読む `PUT` を同時に 2 つまで・本文は 60 秒以内。
  - `drain_secs` は断らずに 3600 秒に切り詰める（前に通った呼び出しを壊さない）。
  - DB に届かないあいだの削除の記録（`Unwritten.removed_*`）は、捨てると照合が行からルールを戻してしまう（行が正）ので、件数を超えたら捨てずに削除を `503 busy` で断る（「全部を読み直す」印より安全）。
  - 引き継ぎ：古いプロセスの drain の間は新しい引き継ぎを断る（その古いプロセスの最後の数がこのプロセスに届くので、続けて引き継ぐと数が失われる）。
- 試験：`tests/control_limits.rs`、単体は `core::quota`・`core::budget`（#370 の計算）・`core::supervise`・`core::prom`・`net::files`。

## 21. L7 で 1 つのクライアントが持てるもの（v0.4.20、#356）

点検（2026-11-05）の L7 の MEDIUM / LOW。形は `global.http.timeouts` に 3 つ（`write_stall`・`upgraded_idle`・`http2_max_streams`）と `mirror` の `max_in_flight` を足すだけで、ほかは決まった上限（`features.http_stream_limits`）。既定が変わるもの（`write_stall`・`upgraded_idle`・HTTP/2 のストリームの数と送りのバッファ・`mirror`・`compress`・bcrypt・OIDC の上限）は、リリースノートの「変更」に書く。

- Upgrade（WebSocket）：`server.rs` の `forward` が中継のタスクを `Conn.tunnels`（接続ごとの `TaskTracker`）で数え、`serve` は hyper の接続が終わった後にそれを待つ。なので `tcp.rs` の `handle_client` の `limits` の `Permit` も、`handle_http` の `conn.close` と `stats` の数も、中継が終わるまで続く（`tcp.rs` は変えない）。中継のクライアントの側を `timeouts::Counted` で包み、`timeouts::quiet` が `upgraded_idle` の 4 分の 1 ごとに動いた数を見る（読み書きごとには時刻を取らない）。
- 読まないクライアント：`serve` が接続を `timeouts::Stalling` で包み、書き込み・flush が `Pending` になったときと進んだときだけ `Stall` に印を付ける（毎回の書き込みでは原子操作をしない）。`Stall::expired` が `write_stall` を過ぎたら `serve` は接続を捨てる（`reason: write_stall`）。止めている途中（`graceful_shutdown`）でも同じ。HTTP/2 は `max_send_buf_size` 128 KiB（`H2_SEND_BUFFER`）・`max_concurrent_streams` は `http2_max_streams`（既定 128。接続の上限なので時間の上限と同じ `HttpTimeouts` に置き、同じ道で設定・反映する。`global.http` に別の項目を作ると `config::global` の項目・保存・照合が 1 つ増えるため）。ストリームごとに書けない時間は見ない（接続が動いていれば、ストリームが持つ量はこの 2 つで決まる）。
- `timeouts.request`：`handle` のミドルウェアの一巡（OIDC のコールバック・ログアウトも）を 1 つの async ブロックにして `timeout_at`、転送と同じ期限を使う。過ぎたら 504（`refused_by: request_timeout`）、`circuit_breaker` の券は記録せずに捨てる（転送先の失敗に数えない。試しの券なら開いたまま次の回へ）。応答側のミドルウェアは、それまでに入ったもの（`ran`）だけ通る。
- `mirror`：`Middleware::Mirror.slots`（`mirror::Slots`、CAS）で `max_in_flight`（既定 64）件まで、取れなければ写しを作らない（`tee` もしない）で `HttpStats::mirror_dropped`（引き継ぎの `HttpCounters.mirror_dropped`、足すだけ）。写しのやり取りは `mirror::TIMEOUT`（10 秒）、応答の本文は `frame()` で捨てる。
- `forward_auth` の 2xx の本文：`drain`（64 KiB・1 秒）。超えたら本文を drop して、その接続は使い回さない。
- `cache`：`collect` が読みながら `Budget.reading`（`used` とは別の枠、上限は同じ `limit`）に数え（`Reading` の drop で戻す）、入らなければ `Stop::NoRoom` で読んだ分から流す（`Mark::Nothing`：答えのせいではない）。`used` に数えると、上限まで持っているキャッシュが新しい答えを読めなくなるので別の枠にした（なので最大およそ上限の 2 倍）。
- `compress`：br は `lgwin` 18、zstd は `window_log` 18。プロセスの `ENCODERS`（256）の `Slot` を `Compressed` の encoder と一緒に持ち、長さのない応答は半分（128）までしか取らない（長いストリームが枠を占めないように）。取れなければ `compress` は応答を変えず、`compress::skipped`（`rproxy_http_compress_skipped_total`）に数える。
- `basic_auth`：`auth::BCRYPT`（CPU の数の Semaphore）。空いていなければ 1 秒まで待つが、待つのは CPU 1 つあたり 8 件まで（`BCRYPT_WAITERS`）。超えたら `BasicVerdict::Busy`（503）。同じ利用者名・パスワード（とユーザーのファイルの版）の照合は `BasicAuth.checking` の `OnceCell` で 1 回にまとめる（終わったら消す。4096 件を超えたら待つ者のないものを捨てる）。許可は spawn_blocking の中で bcrypt が終わるまで持つ（リクエストがいなくなっても CPU は使っているので）。
- `oidc`：`UsedStates`（state の SHA-256 と期限、65536 件。コールバックでトークンのエンドポイントへ行く前に使う）、`refresh_shared`（リフレッシュトークンの SHA-256 ごとの `OnceCell`、結果を `REFRESH_SHARED` の 10 秒持つ、1024 件まで。いっぱいなら単独で）、`token_calls`（16 の Semaphore、2 秒まで待つ。`TOKEN_BUSY`）。プロバイダの応答は `crowdsec::call_max` で 1 MiB（`call` は LAPI の大きなブロックリストのために 512 MiB）。戻り先は `local_path`（`//`・`/\`・`\`・制御文字は `/`）。
- 本文を読み切るところ（`buffering`・`forward_body`・CrowdSec と OIDC の応答）は `resilience::read`：フレームを 1 つのバッファに写す（小さなフレームごとに割り当て・大きな読み込みのバッファを持たないように。1 フレームの本文はそのまま）。AppSec に送る本文（`crowdsec.rs` の `appsec`）は #355 の担当で、ここでは変えない。
- `rate_limit`：満杯の表は、満杯に戻ったバケットを先に捨て、4 分の 3 より多く残るときだけ古い半分（`RateLimiter::shrink`）。`PRESSURE`（5 万件）からは IPv6 を /48 で（`RateLimiter::key`、`pressure` の印。2 万 5 千件を下回ったら /64 に戻す。切り替わったクライアントの数は 1 回始めからになる）。

## 22. TCP・TLS・L7 の接続もプロセスのファイルの数の枠で（v0.4.20、#373）

#353 で決めたプロセス全体の枠（`core::budget`、#354・#370）を使っていたのは UDP のセッションだけで、TCP の中継・TLS（passthrough・終端）・`http` の接続と転送先への接続は枠を通らなかった（#372 のマージで見つかった）。形は変わらない（既定の動きが変わる。docs/API.md の「プロセス全体の枠」）。

- 取るところ：`l4/tcp.rs` の `serve` が accept の直後に `Ticket::take(2)`（CAS 1 回、#369 の費用の分）。取れなければ spawn せずに閉じて `limits::refused`（`Reason::FdBudget`、`conn.limited` は `Runtime.limited_log` で間引く）。チケットは `handle` → `handle_client` が接続の終わりまで持つ（PROXY ヘッダ・ClientHello を待つ間も）。TLS の passthrough・`sni`・終端・STARTTLS はみな同じ道なので、ここで 2 つ。
- `http` の接続：受け付けたときにはまだ `http` のルールかを読んでいない（`Runtime.http` の RwLock を読むと atomic が増える）ので 2 つ取り、`handle_http` に入るところで `Ticket::keep(1)`（`fetch_sub` 1 回）で 1 つ返す。そのため `http` の接続は、受け付けるときに 2 つ空いていることが要る。転送先への接続は `server.rs` の `connect`（`Conn::connect`。転送・`forward_auth`・`mirror`・エラーページが通る）が `Ticket::take(1)` を取り、`Dialer::dial` がそれを `TcpStream` と一緒に `backend::Budgeted` に入れる（TLS はその上）。チケットはソケットと同じだけ生きる（使い回す接続・HTTP/2 の接続・Upgrade した接続も）。取れなければ `Failure::Budget`：`forward` は 503 を返して試し直さず（ほかの転送先も 1 つ要る）、`http.error` は出さない（`refused` が間引いて出す）。ヘルスチェックは取らない（`dial` に `None`）。
- splice のパイプ：`splice::Pipe::open` が新しいパイプを作るときに `Ticket::take(2)` を `PipeFds` に入れる（プールにあるあいだも持つ。プールは 8 本まで）。取れなければ EMFILE と同じく、その向きはユーザー空間のコピー。
- HTTP/3 は QUIC の接続ごとに取らない（1 つの UDP のソケット）。転送先への接続は上の `connect` で取る。
- UDP のセッションを枠で断ったときの `reason` も `fd_budget`（ルールの上限の `max_connections` と区別できるように。UDP の枠（#354・#370）はまだ出していないので、出す版から `fd_budget`）。
- 受け身のヘルスチェック・`circuit_breaker`：枠で断った 503 は転送先のせいではないので、`send` は `Failure::Budget` を `outlier_detection` に渡さず、503 の応答（`forward_auth`・gRPC の `forward_auth` の断りも）に `BudgetRefused` の印を付けて `circuit_breaker` も数えない（`errors` がエラーページに替えても印を移す。数えると、枠が埋まったときにすべての転送先が外れる。レビューの M1）。
- 中継あたりの数：splice している中継は、向きごとのパイプでさらに 2 本（4 つ）まで持つ。
- 結合テストは `main` を通らないので、`tests/common` の harness が `budget::raise_nofile_limit`（`main` と共有）でソフトの上限をハードの上限まで上げる（ソフトが 1024 だと枠が 256 になり、多くの接続を開くテストが断られる）。
- 数：`Stats.fd_budget`（`target_full` と同じく `limited` の配列の外。引き継ぎの `Counters.fd_budget` は `#[serde(default)]` で足すだけ）。`/metrics` の `rproxy_session_budget_in_use`・`_limit` の説明を TCP・`http` を含むものに直した。
- 接続ごとの費用：L4 の TCP は CAS 1 回と drop の `fetch_sub` 1 回、`http` は加えて `keep` の `fetch_sub` 1 回。`Ticket` は 8 バイトで、接続のタスクの future に入るだけ（`Runtime`・`Stats` の接続ごとに触る項目の並びは変えていない）。`Budgeted` は読み書きを `TcpStream` にそのまま渡す（`poll_write_vectored`・`is_write_vectored` も）。
- CrowdSec の `rproxy-conn-limited` は `reason: fd_budget` を数えない（プロセス全体の混み具合で、そのクライアントのせいとは限らない）。
- 試験：`tests/fd_budget.rs`（`budget::init_exact` で枠を 4 にする。枠がプロセスで 1 つなので別のテストのバイナリで 1 つのテスト）、単体は `core::budget`（`keep`、CAS の `reserve` は自分の数で試す：ほかの単体テストもプロセスの数を使うので）・`control::upgrade::handoff`（`Counters.fd_budget`）。

## 23. DTLS の cookie を状態を持たずに確かめる（#366 で調べて見送り、#383）

（v0.5.0：`tls.dtls_engine: dtls13` で状態を持たない cookie になった。28. を参照。以下は `webrtc`（v0.4 までの既定）の話。）

DTLS の終端で、最初の ClientHello に rproxy が自分の HelloVerifyRequest（送信元のアドレスに対する HMAC の cookie）で答え、cookie を持つ ClientHello が戻ってから `DTLSConn` を作れば、偽った送信元は crate の接続も鍵の複製も作れない。使っている `dtls` 0.17.2 では fork しない限りできないので、#360 の形（crate の HelloVerifyRequest の cookie を覚えて 5 秒、`SniSlots`、上限での追い出し）のままにした。

- crate のサーバは `Flight0::generate` で cookie を `rand::rng()` から 20 バイト作り（設定から決められない）、`Flight2::parse` は `message_seq` がいちばん大きい ClientHello の cookie がそれと同じかを見る。受信は `message_seq` 0 から順で、`Flight0` は 0 番の ClientHello を要る。
- Finished と extended master secret の `session_hash` は、いちばん新しい ClientHello の生のバイト（`message_seq` を含む DTLS のハンドシェイクのヘッダごと）で計算する（RFC 6347 §4.2.6）。crate の手元の ClientHello は、クライアントの 2 つ目（`message_seq` 1、rproxy の cookie）とバイトまで同じでなければならない。
- 2 つ目を `message_seq` 0 にして渡し、crate の HelloVerifyRequest を捨てて 2 つ目をそのまま渡す筋は、cookie が違って `AccessDenied`。cookie を crate のものに書き換えると Finished が合わない。crate の HelloVerifyRequest もクライアントに届けると、3 つ目の ClientHello が `message_seq` 2 になり、crate は 1 を待つ（書き換えれば Finished が合わない）。`DTLSConn::new` の `initial_state` は再開のためで、ハンドシェイクの後から始まる。
- 先にある道：`rtc-dtls`（webrtc-rs の sans-IO の後継）は `Config` に暗号の provider を渡せ、cookie もその乱数から作るので、接続ごとの provider で cookie を rproxy のものにすれば fork せずに通る見込み（crate の中で最初に引く乱数が cookie だという順に頼る。移し替えも大きい）。あるいは上流に cookie を作る・確かめる関数か HVR を飛ばす設定を足してもらう。#383 で追う。

## 24. `global.geoip` を稼働中に変える（v0.4.22、#345）

| 項目 | 形 | `features` | 既定 |
|---|---|---|---|
| `PATCH /config/global` の `geoip`・設定ファイルの読み直し | `global.geoip` と同じ形。`RPROXY_API_GEOIP_DIR`（`--api-geoip-dir`） | `global_api_geoip` | `RPROXY_API_GEOIP_DIR` がなければ API では入れられない。ファイルの読み直しは今までどおりの形（前は再起動まで効かなかった） |

- 17. の続き。`geoip` は `Item::apply` が `Live`、`unix_only`（ルールの `geoip` のリストを誰が通るかを決め、ファイルを読む。`trusted_proxies` と同じ考え）。ファイル → API の順（ファイルに書いたら `409 static`）、`rproxy_global` に保存（項目ごとに読むので `GLOBAL_SPEC_VERSION` は変えない。前の版はこの項目を `kept` として書き戻す）、引き継ぎで渡す、読み直しで現れたら `shadowed`。
- 入れ替え：`HttpGlobal::geoip` を `RwLock<Option<Arc<Geoip>>>` にした（`set_geoip`）。組み立て（`build_item`）で `Geoip::open` を `spawn_blocking` で呼んで読み込み（数十 MB）、`commit`（ルールの鍵の下）で新しいものの見張り（`spawn`）を始めてから差し替え、古いものは `Swapped::finish` で `stop`（メモリは使っている接続が終われば放す）。使われなかった組み立ては `NewGeoip` の drop で止める。データプレーンの読みは `geoip` のリストのあるルールの接続ごとに `RwLock` の読み 1 回と `Arc` の複製 1 回（前は参照だけ）、`log_country` は `AtomicBool` を 1 回読むだけ（`HttpGlobal::logs_country`）にした。ほかの接続は変わらない。
- ルールが要るもの：`RulesUse`（`Registry::under_rules_lock` が渡すもの。`crowdsec` と `geoip`）。`GeoipUse::of` はルールとミドルウェアの `geoip` のリストから、国のリスト → `country_db`、ASN のリスト → `asn_db`。API のルール・組のルール・戻したルールだけ数える（設定ファイルのルールはファイルの `geoip` で確かめ、ファイルが勝つので要らない）。PATCH は差し替えの直前に同じ鍵の下で `RulesUse::refused` を見て `409 in_use`（dry run も）。ルールの作成・変更は表に入れる直前に `Registry::geoip_gate`（`crowdsec_gate` と同じ場所）で、効いている `geoip` で確かめ直すので、データベースを外す PATCH と入れ違わない。
- 読み直し：`prepare_file` が新しい `geoip` を開き（開けない・mmdb でないは読み直しを断る）、`commit_file` が鍵の下で、要るものを外すなら前のものを丸ごと残す（`kept_geoip`、`GET` の `kept`、`config.global_in_use`、引き継ぎの `Handoff::kept_geoip`）。残している間も読み直しのたびにファイルのものを開いて試す（要るルールがなくなっていれば入れ替え、`kept_geoip` を外す。部分だけ外す変更も扱える）。`restart_needed` から `global.geoip` を外した。
- 守り：API が指すデータベースは `RPROXY_API_GEOIP_DIR`（既定なし）のすぐ下の、リンクでない通常のファイルだけ（`State::geoip_allowed`。`net::protected::protecting` も通す。戻した値も同じ）。API が rproxy に読めるファイルを何でも読ませる（中身は mmdb として解析されるだけだが、存在の確かめ・大きなファイルでメモリを使わせる）のを防ぐ。`geoip::load` は `O_NONBLOCK` で開いて fstat し、通常のファイルだけを `MAX_DB`（1 GiB）まで読む（前は `/dev/zero` のような長さのないファイルを終わりなく読めた。設定ファイルの値・見張りの読み直しにも効く）。API の値（PATCH・保存・引き継ぎ。`build_item` の `from_api`）だけは `Geoip::open_api` で `O_NOFOLLOW` も付け（確かめた後にリンクに替えられても開かない、見張りの読み直しも）、設定ファイルのパスはリンクをたどる（Kubernetes のボリュームの `..data/` はいつもリンク。オーナーの決定）。
- 決めていないこと：`geoip` を `unix_only` にした（UI が TCP から変えるには `RPROXY_API_RELOAD_UNIX_ONLY=false`）。`RPROXY_API_GEOIP_DIR` の既定を `/var/lib/GeoIP` にするかはオーナーの判断（今はなし）。データベースがなくて起動できなかったルールは誤りの理由 `error::Reason::NeedsGeoip`（`ApiError::needs_geoip`。`build_parts`・`geoip_gate` が付ける）を持ち、`geoip` が入ったとき（戻す・PATCH・読み直し、`brought` → `retry_brought`）に `Registry::retry_waiting_for`（`retry_waiting_for_crowdsec` を理由で一般にしたもの）で動かし直す。
- 試験：`tests/global_api.rs` の `geoip_through_the_api_is_swapped_for_the_next_connection`（Unix ソケットだけ・場所の外・リンク・デバイス・mmdb でない・次の接続から・`409 in_use`・戻した値の確かめ）と `a_reload_swaps_geoip_and_keeps_what_rules_need`（読み直しの誤り・`kept`・引き継ぎ・要らなくなった後の入れ替え）。

## 25. `global.acme` を稼働中に変える（v0.4.22、#345）

| 項目 | 形 | `features` | 既定 |
|---|---|---|---|
| `PATCH /config/global` の `acme`・設定ファイルの読み直し | `global.acme` と同じ形。`RPROXY_API_ACME_DIR`（`--api-acme-dir`） | `global_api_acme` | `RPROXY_API_ACME_DIR` がなければ API の `acme` はファイルを指せず、`storage` は既定だけ。ファイルの読み直しは今までどおりの形（前は再起動まで効かなかった） |

- 24. と同じ扱い（`Item::apply` が `Live`、`unix_only`、ファイルが勝つ、`rproxy_global`・引き継ぎ・`shadowed`）。`AcmeGlobal` に `Serialize` を足した（保存・表示。null と空のものは `pruned` で落とす）。
- 入れ替え：`Registry.acme` を `OnceLock` から `RwLock<Option<Arc<Acme>>>` にし、`set_acme` が入れ替えて前のものを返す（一度だけの形をやめた）。組み立て（`build_item`）は `Acme::new`（ファイルがあるか・DNS のプロバイダ・CA の `ca_file`）と、`http01_listen` のまだ開いていないアドレスの bind（`challenge::bind_http01`。API では開けなければ断る、ファイル・戻すときは `degraded`）。`commit`（ルールの鍵の下）が `Acme::inherit`（`rate_limit` の注文の時刻、同じ `storage` なら証明書ごとの失敗・次の試し・ARI の窓）→ `challenge::install_http01`（`http01_listen` はプロセスに 1 組：残るアドレスはそのまま、外したものを止め、足したものを始める）→ `set_acme`。鍵を放してから `Registry::acme_swapped`：新しいものの `spawn(after)` は前のものを `stopped_by`（止めてタスクの終わりを `RETIRE_WAIT` 60 秒まで待つ。待つ間に自分も止められたら、同じ期限まで前のものを待って `run` に入らずに終わる：A → B → C で待ちがつながらない）し、もう一度 `inherit`（待つ間に前のものが取ったもの）してから動き、`run` は自分の `storage` の記録の鍵（`journal_lock`）を持ってから記録の残りを読むので、期限を過ぎても 2 つが同じ `dns-pending.json` を扱わない。ACME の証明書を使うルールの TLS を組み立て直し（`apply_certs`）、`gc_certs` で欲しい証明書を伝える。`storage` が変わるとき（オーナーの決定：前のファイルを写す）、`Acme::carry_files` が前の `storage` の証明書と鍵を新しい場所に写す（新しい場所にないか古いときだけ、鍵を先に。新しい設定が許す名前のものだけ）。写すのはファイルの仕事なので `build_item` の `spawn_blocking`（ルールの鍵の外）と、前のものが止まった後の 2 回目（新しいもののタスクの `spawn_blocking`）で、鍵の下の `inherit` は覚えている状態だけを動かす（同じ証明書なら失敗の数・次の試し・ARI の窓、どちらも取っていなければ失敗の待ち、強制の更新は消さない）。写したものは新しい `storage` の中の自分のディレクトリ（`.carry-<pid>-<乱数>-<n>`、`acme::Staged`）に置き、`commit` が鍵の下で `inherit` の前に rename で置き場に移す（数個の rename と移した先のディレクトリの fsync。ルールが新しい `storage` のファイルを取るより前）。移せなかった鍵か証明書のある証明書は `held` を None にする（半分だけ移った組を `valid` にしない。`Carried::place`）。名前の乱数は、NFS で storage を共有するノードの間でぶつからないため。変更が後で断られたとき（`409`、読み直しの失敗、`commit_file` で残したとき）は `Carried` ごと落ちてディレクトリを消すので、使われない `storage` には何も残らない（#389）。1 時間より古い `.carry-*` は、置く前に終わったプロセスの残りとして次に写すときに消す（引き継ぎのもう一方のプロセスの途中のものは消さない）。写した鍵と証明書は `validity`（`KeyedCert::load`）で組を確かめ、合わなければ写さず、新しい `storage` にあるもの（なければ None：すぐ注文し直す）のままにする（#389。前のものが `RETIRE_WAIT` で止まらないまま鍵と証明書の書き込みの間に読むと、組の合わないものを `valid` として写し、更新の時期まで仮の証明書を返していた）。同じ CA の同じ名前のアカウントの鍵と URL も写す。状態（失敗の数・次の試し・ARI の窓）も引き継ぐので、ルールは同じ証明書を返し続け、移したことでは注文しない（Let's Encrypt の同じ証明書の回数の制限）。ルールの作成・変更が `prepare` で使った `Acme`（`Prepared::acme`）と表に入れるときの `Acme` が違えば、`acme_gate` が鍵の下で TLS を組み立て直す。
- 注文中の仕事：`issue` は注文（`order`）を止めの印と `select!` し、止まったら答え（`Answers`）を取り下げ、書いた TXT（`records`）を `dns::remove_all` で消してから返る（`reason: stopped`。前は止めると消さずに抜け、次の起動の `dns-pending.json` 任せだった）。前のものが消し終えてから新しいものが記録の残りを読むので、同じ記録を 2 つが同時に扱わない。前のものの DNS のプロバイダ（と helper）で消すので、新しい設定でプロバイダを外しても消せる。消せなかったものは前の `storage` の記録に残り、`degraded`（`part: acme.dns`、その `storage`）を出す。
- ルールが要るもの：`RulesUse::acme`（設定ファイルのものを除くルールの `tls.certificates[].acme` の resolver と名前）。新しい `acme` で `AcmeGlobal::check_names` が通らないものがあれば PATCH は `409 in_use`、読み直しは前のものを丸ごと残す（`kept_acme`、`GET` の `kept`、引き継ぎの `Handoff::kept_acme`。読み直しのたびにファイルのものを試す）。ルールの作成・変更は表に入れる直前に `Registry::acme_gate`（`check_acme`）で効いている `acme` で確かめ直す。`acme` がなくて起動できなかったルールは理由 `Reason::NeedsAcme`（`ApiError::needs_acme`）を持ち、`acme` が入ったときに `retry_waiting_for` で動かし直す。`http01_listen`：`RulesUse::tcp`（TCP のルールの待ち受け）・制御 API のアドレスと重なれば `409 in_use`、`RulesUse::sockets` と合わせて `RPROXY_MAX_LISTENERS` を超えれば `409 limit`（足すときだけ。#358 の `quota::check_process`）。どちらも bind の前に確かめ、鍵の下でもう一度。ルールの側は `reserved_clash` が効いている `http01_listen` を見る（前は起動のときの `Config.reserved` に入れていた）。`GET /interfaces` の `reserved` にも出す。
- 守り：API の `acme` は秘密を持たない（`acme_secrets_in_files`：アカウントの `key_file` は不可（鍵を書く先を選ばせない）、`http` のプロバイダの資格情報らしい・`{secret}` を使うヘッダは `{secret}` か `<方式> {secret}`（`secret_header_value`）、本文は `{secret}` を使う、URL の利用者は不可、URL（パスもクエリも）に `{secret}` は不可（`AcmeGlobal::check` と同じ）、資格情報らしい名前のクエリは不可。名前で見る確かめで完全ではない（パスに直接書いたトークンは見分けない。Cloudflare のゾーン ID のような正しい値と区別できないため）ので文書でトークンを `secret_file` に置くよう勧め、表示は URL のパスも伏せる（`masked_url_path`））。`storage` は証明書のストアとどちら向きにも重ならない。指すファイルは `RPROXY_API_ACME_DIR` のすぐ下のリンクでないもの（`State::acme_allowed`。`helper.socket` はソケット、acme-dns の `credentials_file` はまだなくてよい）、`storage` はその下のディレクトリか既定。設定しなければファイルは指せない。`protected::protecting`（rproxy のほかの秘密・証明書のストア・`/proc` など）も通す（効いている `acme` は自分のものなので比べない）。このプロセスで効いたことのあるすべての `acme`（設定ファイルのものも）の `storage` と秘密のファイルは、入れ替わった後もルールから指せない（`protected::remember_acme`、`set_acme` が呼ぶ）。この一覧は引き継ぎの `State`（`acme_protected`、足しただけの serde の項目で、古いプロセスからは空）で新しいプロセスに渡し、`State::restore_rules` の最初に `protected::adopt_acme_seen` で足す（#389）。再起動では残らない（覚えるのはプロセスのメモリだけ）：再起動の後に守るのは、効いている `acme` の `storage` と秘密・既定の `storage`・`RPROXY_API_ACME_DIR` の下。`RPROXY_API_ACME_DIR` の下と既定の `storage` は、どの `acme` が効いていても（入れ替えの後の前の `storage`・前の秘密も）`protected::current` に入り（`acme_trees`。`main` が `set_api_acme_dir`）、ルールから指せない（#319、レビュー MUST）。効いている `acme` の `storage` と秘密のファイルも今までどおり。API の `acme` が自分のファイルを指すかの確かめは `protected::others`（証明書のストア・オプションの秘密・CrowdSec のキー）で。そのため `RPROXY_API_ACME_DIR` は ACME だけのディレクトリにする（README・API.md）。`write_private` の一時ファイルは `O_EXCL | O_NOFOLLOW` で作る。表示はファイルのものは形だけ（#347 のまま）、API のものは `redact_named`。
- 決めていないこと：`RPROXY_API_ACME_DIR` の既定はなし（`/etc/rproxy/acme` などを既定にする案）。`helper.socket` もそのディレクトリのすぐ下に限った（補助プロセスの `--socket` で置ける）。前のものが消せなかった TXT は前の `storage` の記録に残り、その `storage` に戻るまで消さない。`RPROXY_MAX_LISTENERS` はルールの作成・組の PUT の側でも `http01_listen` を数える。
- 試験：`tests/acme.rs` の `acme_changes_while_running_with_pebble`（Pebble の `PEBBLE_VA_ALWAYS_VALID`。Unix ソケットだけ・場所の外・直接書いた秘密・`key_file`・入れて証明書が取れる・`409 in_use`（resolver・`acme` を消す・ルールのポート）・注文中の TXT の後片付けと新しい設定での取り直し・`http01_listen` の移動・新しい `storage`・消す）、`tests/global_api.rs` の `a_reload_swaps_acme_and_keeps_the_resolvers_rules_use`、`src/config/global.rs` の単体テスト（秘密の書き方・場所・`http01_listen` の重なりと上限）。

## 26. 固定ルールの待ち受けに API で重ねる分（v0.4.23、#397）

| 項目 | 形 | `features` | 既定 |
|---|---|---|---|
| `GET` / `PUT` / `DELETE /rules/{protocol}/{listen_addr}/{listen_port}/overlay` | 本文は `{"http": {"routes", "services", "middlewares"}, "tls": {"routes"}}`（どちらも省略可）。`PUT` は丸ごと置き換え、`DELETE` で外す。`?dry_run=true`（`PUT`・`DELETE`）、`ETag` と `If-Match`、作るときの `If-None-Match: *`（#399）。誤りの `code`：`404 not_found`・`409 not_static`・`409 overlay_conflict`・`412 precondition_failed`・`400 invalid`。テーブル `rproxy_rule_overlays` | `static_overlay` | 重ねる分がなければ今までどおり（固定ルールはファイルのまま） |

- オーナーの決定：固定ルール（`origin: static`）はファイルが持ち主のまま。API は同じキーに **足す分**（重ねる分、overlay）だけを持ち、ファイルの分と API の分は混ざらない（API は自分の分だけを変える・消す）。名前が重なればファイルが勝つ。
- 形：ルールのキーの下の 1 つのもの（`/rules/{key}/overlay`）。別のルールの種類（`overlay_of`）にしなかったのは、キーが 1 つで済み（`409 already_exists` の取り合いがない）、ルールの一覧・組・`rproxy_rules` の形を変えずに済むため。`PATCH` は作らない：UI は `GET` → 直す → `If-Match` を付けた `PUT`（同時に直す人がいれば `412`）。作るときは比べる ETag がないので `If-None-Match: *`（#399、RFC 9110 の作るときの決まり）：重ねる分があれば `412`。`If-Match` と同じく `static_turn` の中で比べる（`Registry::check_if_match`）。両方付けると `400 invalid`。`ETag` は重ねる分の形（`serde_json` の正規の並び）の SHA-256 の先頭 16 桁（`"o-…"`）。
- 重ねられるルール：`origin: static` だけ。API のルールは `PATCH` で、組（rulesets、rproxy-gateway）のルールは組の `PUT` で直すので範囲外（`409 not_static`）。ルールがないキーは `404`（先に作っておくことはしない）。
- **http の重ね方**：ファイルのルールに `http` があるときだけ。重ねる分は `routes`・`services`・`middlewares` だけ（`pre_routing`・`default`・`http3`・`raw_path`・`strict_path` はファイルのもの。`deny_unknown_fields` で断る）。名前は `l7::check_name`。
  - 照合の順：**ファイルのルートを先にすべて試し、どれにも当たらないリクエストだけが重ねる分のルートを見る**（重ねる分の中は `priority`・書いた順で、ファイルと同じ）。どちらにも当たらなければファイルの `default`。重ねる分の `priority` をどれだけ高くしても、ファイルのルートのリクエストは取れない。ファイルのルートの認証（`basic_auth`・`forward_auth`・`oidc`・`ip_allow`）を重ねる分で避けることはできない（オーナーの安全の条件）。`Router::compile` が並べ替えの鍵に「重ねる分か」を先に入れるだけで、リクエストごとの仕事は変わらない。
  - 参照：重ねる分のルート・ミドルウェアはファイルの `services`・`middlewares` を名前で使える（読むだけ。オーナーの決定）。重ねる分のルートはファイルのサービスにファイルのルートのミドルウェアを通らずに届く（ファイルのサービスを使う重ねる分のルートは、ファイルのルートの認証の外）。そのため重ねる分がたどり着くファイルのサービス・ミドルウェア（ルートの `service`・`middlewares`、`mirror`・`errors`・`forward_auth` のサービス、`servers[].middlewares`、そこからファイルの中を続けて。`OverlaySpec::file_items`）の秘密のファイル（クライアントの鍵・`oidc` の秘密・`users_file`）は重ねる分が指すものとして `rule_files::check` に `Owner::Static` のものと比べ、`admin` でないトークンは `409 file_in_use`（レビュー M2）。ファイルのルートは重ねる分の名前を使えない（ファイルだけで検証する）。ファイルの `pre_routing` は重ねる分のルートのリクエストにも掛かる（待ち受けの前のフィルタ）。
  - `oidc`：重ねる分の `oidc` のコールバック・ログアウトのパスは、ファイルのルートに当たったリクエストでは答えない（ファイルのパスを横取りしない）。身元のヘッダ：ファイルのミドルウェアのものはすべてのリクエストで、重ねる分だけのものはファイルのルートに当たらなかったリクエスト（重ねる分のルート・`default`）でだけ照合の後に消す（`Router.overlay_identity`）。送り元を言うヘッダ（`X-Forwarded-For`・`X-Real-IP`・`Forwarded`・`X-Forwarded-Proto` / `-Host` / `-Port` / `-Prefix` / `-Server`・`X-Forwarded-Client-Cert`・`X-Client-Verify`、`l7::FORWARDING_HEADERS`）は身元のヘッダとして消さない（`trusted_proxies` の前段の `X-Forwarded-For` を `client_ip` の前に消すと、ファイルの `ip_allow`・`ClientIP`・`crowdsec`・`geoip`・`rate_limit` を前段のアドレスで通れた。レビュー M1）。`basic_auth` の `user_header`・`forward_auth` の `response_headers` にそれらの名前を書くのは API のルール・組・重ねる分では `400 invalid`、設定ファイルでは警告だけ（`--check-config`。前から動いているファイルを止めない）。
  - `cache` などルートの検証（`check_cache_route`）・`services` の検証は、合わせた `http` 全体で行う。
- **`tls.routes` の重ね方**：`tls.mode: sni`（tcp・udp）か、`http` も `client_auth` もない `terminate` だけ（`http` のルールに passthrough の名前を足すとファイルの http のルートと認証を通らなくなり、`client_auth` を避けられるため。http のルールには `http.routes` で足す）。重ねる分の route は `upstream` を持てない（ファイルを読ませない。ルールの `upstream` を使う）。照合は **ファイルの `tls.routes` に当たらない名前だけ** が重ねる分を見る（`select` で 2 段に、ファイルのものの中で今までどおり完全一致 → `*.` → `**.` → 書いた順）。`unmatched: reject` のルールでは、重ねる分の名前は受け付けるようになる（足す分なので）。`misdirected` はファイルのもの。
- 名前の重なり：`PUT` で重なれば `409 overlay_conflict`（どれが重なるかを言う）。`tls.routes` はファイルのパターンがすべての名前を受ける重ねる分のパターン（ファイルの `*.example.com` の下の `a.example.com`、`**.` の下の `*.`）も、決して使われないので同じく断る。後でファイルが同じ名前を足したら（読み直し）、重ねる分のものを外し（ルート・サービス・ミドルウェア、`tls.routes` は同じ・覆われるパターン。外したサービス・ミドルウェアを使う重ねる分のルート・ミドルウェアも一緒に外す：ファイルの同じ名前のものに黙って替わらないように）、`shadowed` に出して項目ごとに `rule.overlay` の warn をログに出す。
- 効かないとき：ファイルの読み直しで固定ルールが消えた（`no_static_rule`）、形が変わって重ねられない（`http` がなくなった・`tls.mode` が変わった、`shape`）、合わせると検証が通らない（ファイルのサービスを消した、`invalid`）、組み立てに失敗した（`failed`）ときは、**重ねる分を消さずに残し**、ルールはファイルの分だけで動かして、`GET …/overlay` の `state: not_applied` と `reason`、ルールの表示の `overlay`、`/metrics` の `rproxy_rule_overlay{state="not_applied"}` に出す。ファイルが戻れば（読み直し・起動）また効く。`PUT` のときは合わせた形が通らなければ何も変えずに誤り（`400`・組み立ての誤り）。
- 持ち方：`Registry.overlays`（キーごとの `core::overlay::Overlay`：形・作った人と時刻・直した人と時刻・効いているか・`stored`）。表のルールの `spec` は **ファイルのまま**（表示・`--check-config --diff`・`POST /config/plan`・読み直しの比べ方は今までどおりファイルとだけ比べる）。動かす形は `Registry::prepare_as` が `core::overlay::merge` で作る（ファイルのルールのときだけ）。`http_stats` の `retain` も合わせた形で。重ねる分の変更は `Registry::apply_as`（`Overlaying::Put` / `Change`。`PATCH` と同じその場の変更）で、ルーターは作り直すが、設定の変わらないサービス（転送先ごとのミドルウェアがなく、`tls.upstream` が同じもの）とミドルウェア（サービスに送らないもの）は前のルーターのものをそのまま使う（`Router::compile_reusing`）：`rate_limit` のバケツ・`cache`・`in_flight`・ヘルスチェック・`outlier_detection` の状態が続くので、`PUT` を繰り返してファイルの `rate_limit` をやり直させることはできない（レビュー SHOULD 2。ファイルの読み直しと `PATCH` は今までどおり作り直す）。`PUT` は当ててから `overlays` に入れる（失敗すれば前のもののまま）。読み直し（`reload_static`）と重ねる分の変更（ポートの確かめも）は `Registry.static_turn` で順番に動く（入れ違いでファイルの古い形を当てない）。
- 保存：`rproxy_rule_overlays`（UI の migration 014。`node`・`protocol`・`listen_addr`・`listen_port` の主キー、`spec` JSON、`spec_version`、`created_by`・`created_at`・`updated_by`・`updated_at`。DDL は docs/API.md）。**トークンの `persist` に従う**（オーナーの決定、2026-11-11）：`persist: true` のトークンが作った重ねる分は書き、一度書いたもの（`Overlay.stored`、表から読んだものも）はどのトークンの変更・削除でも書く（`api` のルールと同じ）。`persist: false` のトークンのものはそのトークンのルールと同じくメモリだけ（再起動で消える。引き継ぎでは渡る）。DB がなければメモリだけ。書けなければ `persisted: false` と `degraded`（`part: db`）、照合（`reconcile`）が書き直す（`global` と同じく行を正にしない）。起動はファイルのルールの後・`rproxy_rules` の前に `load_overlays` → `Registry::restore_overlays`（戻すときは名前の重なりを断らず `shadowed`）。テーブルがなければ読み込みは空、書き込みは `degraded`。
- 引き継ぎ：状態の `overlays`（`OverlaySnapshot`：キー・形・作った人と時刻・直した人と時刻・`stored`）と `persist_pending.overlays`（書けていない行。足すだけ）。新しいプロセスはファイルのルールを読んだ後に `State::restore_rules` が戻す。v0.4.23 より前への引き継ぎでは渡らない（DB の行は残り、次の起動で戻る）。
- 権限：`rules:write`（`GET` は `rules:read`）と、トークンの `allow_listen_ports` がルールの範囲すべてを含むこと。重ねる分が指すファイル（サービスの `tls`、`basic_auth` の `users_file`、`oidc` の秘密）は `rule_files::check`（#319・#323）：持ち主は作ったトークン（`Owner::Token(created_by)`。ファイルの分は今までどおり `Owner::Static`）。直す・外すのは持ち主と `admin` だけ（v0.4.23、#401、27.。前はほかのトークンも `rules:write` とポートがあれば直せた）。`created_by` は最初に作ったトークンのまま、`updated_by` を変える。`allow_certs` のトークンはファイルを指せない。数の上限（`max_rules`）には数えない。監査は `action: overlay.put` / `overlay.delete`。
- 数と統計：重ねる分のルートは今までどおりルートの名前で `stats.http.routes`・`/metrics` のラベルに出る（名前はファイルと重ならない）。ラベルは足さない（今の系列を変えない）。足すのは `rproxy_rule_overlay{protocol,listen,state}`（1 のゲージ）だけ。`stats.tls_routes` も重ねる分の route を含む。引き継ぎの数（`HttpCounters`）はルートの名前ごとのまま。
- 決めたこと（オーナー、2026-11-11）：`PATCH` は作らない（`GET` と `If-Match` の `PUT` で足りる）。`terminate` の http のルールに passthrough の名前を足すことと、重ねる分の `tls.routes` の `upstream` は断ったまま。保存はトークンの `persist` に従う（上の「保存」）。UI の画面と migration 014 は UI の issue で。
- 残る点（レビュー、2026-11-11）：(1) `static_turn` を取らない組み立て直し（ACME の証明書の入れ替え・`PATCH /config/global`・名前解決や `crowdsec` を待つルールの `retry_start`）は、重ねる分の `PUT` と入れ違うと、その時に覚えている重ねる分で組み立てる（`PUT` は当ててから覚えるので、間に入った組み立ては前の重ねる分か、ない形になりうる。次の組み立てで揃う）。設定ファイルの読み直しで、重ねる分がたどり着くファイルのサービス・ミドルウェアに秘密のファイルが足されても、重ねる分の持ち主（`409 file_in_use`）は確かめ直さない（確かめは重ねる分の `PUT` のときだけ）。(3) 重ねる分の変更で引き継いだサービス・ミドルウェアは、ファイル（サービスの `tls` の証明書・`basic_auth` の `users_file` など）を読み直さない（秘密のファイルは今までどおり変化を見て読み直し、SIGHUP でも読む。サービスの `tls` は次のファイルの読み直しか `PATCH` で）。保存は `stored` の重ねる分だけ行を書き、それ以外は行を消す（`Store::save_overlay`、レビュー S1）。
- 試験：`tests/static_overlay.rs`（足す・照合の順（ファイルが先・高い `priority` でも取れない）・ファイルの認証を避けられない・`oidc` のパス・送り元のヘッダと重ねる分の身元のヘッダ（`trusted_proxies` とファイルの `ip_allow`）・名前の重なり（`PUT` は `409`、読み直しは `shadowed`）・読み直しで消える・形が変わる・戻る・`tls.routes`（sni、覆われる名前、`terminate`）・`dry_run`・`If-Match`・`If-None-Match`（同時に 2 つ作ると片方が `412`）・権限（ポート・範囲・スコープ）・ファイル（#319・#323、ファイルの秘密は `admin` だけ）・`rate_limit` が続く・`persist` とメモリのストア・引き継ぎ・再起動・`static_overlay` の印）、`tests/persist.rs` の `overlays_survive_a_restart_with_mariadb`（本物のバイナリと MariaDB）、`core::overlay` の単体テスト（重ね方）。

## 27. 持ち主だけが直す・消す（v0.4.23、#401）

| 項目 | 形 | `features` | 既定 |
|---|---|---|---|
| `PATCH` / `DELETE /rules/{key}`（`dry_run` も）、`PUT` / `DELETE /rules/{key}/overlay`（`dry_run` も） | `admin` でないトークンは持ち主のときだけ。違えば `403 not_owner`。組の持ち主の断りも `code` を `not_owner` に | `rule_owners` | 変わる（前は `rules:write` とポートがあれば、ほかのトークンのものも直せた）。リリースノートは「変更」 |
| トークンファイルの `allow_restored` | `true` のトークンは、作ったトークンの分からないルールも直す・消すことができる | （同じ） | `false` |

- オーナーの方針：`admin`（root にあたる）は何でもできる。サービスアカウントのトークンは作れて、自分で作ったものだけを直す・消すことができ、ほかの持ち主が作ったものは操作できない。読むこと（`GET`）は今までどおり。
- 持ち主は #323 の `protected::Owner`（`Registry::owner_of`）をそのまま使う：`api` は `created_by`（`Store::created_by`）、`dynamic` は `Registry.owners`（作ったトークン。引き継ぎで渡す）、組のルールは組の持ち主、設定ファイルのルールは設定ファイル、それ以外は `Owner::Restored`。`created_by` が空の行（前の版）も `Restored` にした（前は空の名前のトークンのものとして数えていた。空の名前のトークンは作れないので、#323 の比べ方は変わらない）。
- 確かめるところ：`api.rs` の `check_rule_owner`（`Registry::rule_owner` → `Principal::may_change`）を `PATCH`・`DELETE` の dry run と本当の変更の両方で、ポート・スコープ・ファイルの確かめより先に。組のルール（`409 owned`）・設定ファイルのルール（`409 static`）・ないキー（`404`）は今までどおりの誤りにするため通す。これは早く答えるため（と dry run）の確かめで、本当の変更は **ルールの表の鍵の中でもう一度** 確かめる（`Registry::take_as`・`update_as` に持ち主の判定 `OwnerCheck` を渡し、`take_as` は表から外す前、`apply_as` は書き換える前、検証に通らないルールを直す `create_spec_in` は表に入れる前に、そのときのルールの持ち主で呼ぶ）。`changing()` は読みの鍵なので、先の確かめだけでは、ないキーの `DELETE` が間に入ったほかのトークンの `POST` のルールを消す、`PATCH` が間に消して作り直されたほかのトークンのルールを変える、ということが起きた（レビュー MUST）。重ねる分は `Registry::put_overlay`・`delete_overlay` が `static_turn` の中で `check_overlay_owner`（今の重ねる分の `created_by` と比べる。ないときは誰でも作れる）。
- 持ち主はトークンの名前：トークンの入れ替えで `sha256` を替えても名前が同じなら持ち主は同じ。名前を変えると前の名前のものは `admin` だけが直せる（持ち主を移す API は作らない）。トークンファイルの名前は一意なので、名前を変えずに新旧を同時に通すことはできない（文書に書いた）。
- **UI から戻したルール（互換の決定）**：UI は 1 つのトークンで話し、利用者ごとの持ち主は UI が見る（`ownerClause`）。UI が作ったルールは動いている間は UI のトークンのもの（`dynamic` の `owners`）で、そのまま直せる。rproxy の再起動の後に `forward_rules` から戻したルールは作ったトークンが分からない（`forward_rules` に作ったトークンの列はなく、rproxy は書かない）。案は 3 つあった：(a) `admin` だけ（issue の文のまま）：UI のトークンが `admin` でないと、再起動の後に UI からそのルールを直す・一時停止（`DELETE`）・消すことが止まる。(b) 最初に直したトークンのものにする（claim）：再起動の直後にポートの合うサービスアカウントが先に直せば UI のルールを取れてしまい、方針（ほかの持ち主のものは操作できない）に反する。(c) トークンに印 `allow_restored: true` を付け、そのトークンと `admin` だけが直せる。**(c) を採った**：既定は安全な側（印がなければ `admin` だけ = (a)）。`forward_rules` を書くのは UI だけなので、作ったトークンの分からないルールは UI のものとみなしてよく、印を付けるのも UI のトークンだけにする。ただし UI の「API のルール」の画面（UI の管理者だけ。`[forward].ts` の `apiRuleNode`・`api-delete` / `api-modify`）と複数のノードの同期の送り直し（`ruledb.ts` の `resendOne`）は、ほかのトークンが作ったルールを UI のトークンで変えるので、`allow_restored` では足りない（レビュー MUST）。そのため **UI のトークンは `admin`** を基本にし（docs/API.md の例も `admin`）、`allow_restored` はそれらを使わず戻したルールだけを直せればよい `admin` でない構成のためのものとした。UI の README の手順（1 行に 1 トークンの書き方）のトークンは `admin` なので、何もしなくてよい。YAML で `admin` でない UI のトークンを使っている構成は、上げる前に `admin` にする（か、上の画面・同期を使わないなら `allow_restored: true` を足す。リリースノートの「変更」に書く）。`not_owner` を UI でわかりやすく出すのは UI の issue。`allow_restored` のトークンが直しても持ち主は分からないまま（`owners` に入れない：UI が 2 つのトークンを使う構成、ほかの `allow_restored` のトークンでも直せるように）。
- 保存した証明書（`PUT` / `DELETE /certs/{name}`、#240）はルールとは別の境目で、持ち主ではなくトークンの `allow_certs`（名前の先頭）と `certs:*` のスコープで守る（この変更の対象外）。
- 消したトークンの名前を別のトークンに使い回すと、前のトークンが作ったものをそのまま直せる（持ち主は名前）。使い回さないよう文書に書いた。
- 戻すとき：`allow_restored` を知らない v0.4.22 以前はトークンファイルを誤りにして読まない（`deny_unknown_fields`、すべてのトークンが通らない）ので、先に外す（上の「戻すとき」）。
- 一時停止・再開：rproxy の API には一時停止・再開の口がない（UI は `DELETE` と `POST`。`forward_rules` の `options.enabled: false` の行は起動で作らない）。`api.rs` でルールを変えるのは `POST`・`PATCH`・`DELETE /rules` と重ねる分の `PUT`・`DELETE`、組の `PUT`・`DELETE` だけで、どれも持ち主を見る（`POST` は作るだけ）。ACME の `POST /acme/...` はルールではなく `acme:write` と Unix ソケットで守る。
- rproxy-gateway：コントローラは組（`PUT` / `DELETE /rulesets`）と `GET /rules` だけを使うので変わらない（`src/rproxy/client.rs`）。組の断りの `code` が `forbidden` から `not_owner` に変わるが、コントローラは `code` を見ていない（状態 403 は同じ）。
- 試験：`tests/rule_owners.rs`（ほかのトークンの `PATCH`・`DELETE`・dry run は `not_owner`、作ったトークンと `admin` は通る、`admin` が直しても持ち主のまま、`allow_restored` はほかのトークンのルールには効かない、`forward_rules` から戻したルール・検証に通らない戻したルール・`created_by` が空の行は `admin` と `allow_restored` だけ、重ねる分は作ったトークンと `admin`・なければ誰でも、組の断りは `not_owner`・組のルールは `409 owned`、同じ名前で入れ替えたトークンは持ち主のまま・名前を変えると違う、ルールの表の鍵の中の確かめ（先の確かめの後に別のトークンのルールがキーを取ったときの `take_as`・`update_as`、検証に通らないルールの直し）、`rule_owners` の印）、`tests/handoff_freeze.rs`（引き継ぎの後も作ったトークンが `dynamic` のルールを直す・消すことができ、ほかは `not_owner`）、`control::auth` の単体テスト（`may_change`）。前の動きを確かめていた `tests/persist.rs`・`cert_api.rs`・`static_overlay.rs`・`handoff_freeze.rs` は、ほかのトークンの変更を `admin` に替えた。

## 28. DTLS の実装を選ぶ `tls.dtls_engine`（v0.5.0、#442・#383）

| 項目 | 形 | `features` | 既定 |
|---|---|---|---|
| `tls.dtls_engine` | udp の `terminate` だけ。`webrtc`（webrtc-rs の `dtls` 0.17、`vendor/dtls`。v0.5.3 で外し、非推奨の値として dtls13 で動く：28.3）か `dtls13`（[max3584/dtls13](https://github.com/max3584/dtls13)、DTLS 1.3 と 1.2）。ほかのルールは `tls_config` | `dtls_engines`（`["webrtc", "dtls13"]`。v0.5.3 から `["dtls13"]` と `dtls_engines_deprecated`（`["webrtc"]`））、`dtls_engine_default`（`"dtls13"`） | 省略は `dtls13`（28.1。v0.4 までは webrtc-rs の `dtls` だけ）。表示は書いたときだけ |

- オーナーの方針：DTLS を自前の dtls13 に切り替える。最初はオプトインにし（#450）、今の webrtc-rs の `dtls` を既定のまま残す。CI で確かめてから既定にする（v0.5.0 で既定にする。28.1）。`vendor/dtls` と `[patch.crates-io]` は、転送先への DTLS（dtls13 にクライアントができるまで）と `webrtc` を選ぶ人のために残す。設定は主なもの（実装の切り替え）だけ出し、細かいもの（版・暗号スイート・鍵交換・タイマー・断片の記憶の上限）は dtls13 の既定に従う。dtls13 は crates.io にまだないので git の固定の rev で使う（`deny.toml` の `sources.allow-git` はこのリポジトリだけ）。MIT。
- 形の選び方：ルールの `tls` の 1 項目（サービスごと）。`global` の切り替えにしなかったのは、ルールごとに試して戻せるようにするため（オプトインの間）。`PATCH` は接続を切らずに替わる（`config::plan::in_place`）：新しいセッションから効き、動いているセッションは終わるまで前の実装のまま。`dtls13` から `webrtc` に戻すと、`dtls13` のセッションが残るアドレスからの新しい ClientHello は受け付け役が設定なし（`DropReason::NoConfig`）で捨て、そのセッションが `udp_idle` で終わるまでつながらない（挙動はこのまま。ポートを変えない CoAP・LwM2M のクライアントで `udp_idle` が長いと待ちが長い）。セッションの設定（`TlsRuntime`）は受け入れのときに 1 回読んだものを渡す（`open`・`dtls13::Front::accept` → `run_session`・`session`）：その間の `PATCH` で実装が替わっても、webrtc のセッションが dtls13 の設定（`dtls_server` なし）で動くことはない。
- 組み込み（`src/l4/udp/dtls13.rs`・`src/tls/dtls13.rs`）：dtls13 の sans-I/O の API（`Acceptor` と `ServerConnection`）を rproxy の tokio の UDP のソケットで動かす。受信のループ（shard ごとの `serve`）が状態を持たない `Acceptor` を 1 つ持ち（最初の ClientHello で作る。範囲のルールの何千もの shard が DTLS を見なければ何も持たない）、データグラムの行き先は dtls13 の「Routing datagrams safely」（`Acceptor::route`）のとおり：セッションのないアドレスは `accept`、セッションのあるアドレスの ClientHello でないもの・そのセッションの ClientHello（再送）はセッションへ、別の ClientHello（新しいハンドシェイク、RFC 9147 §5.11）は `accept_requiring_cookie` で、cookie で証明した接続だけが前のセッションと入れ替わる。そのため shard の表はセッションの接続（`Link`：`Arc<Mutex<Box<ServerConnection>>>`）も持つ（鍵は接続を 1 回呼ぶ間だけで、`.await` をまたがない）。
- cookie はいつも求める（`CookiePolicy::Always`、RFC 9147 §5.1）。鍵はプロセスに 1 つの種から（`CookieKeys::with_schedule`、自分で回る）で、すべての shard・ポートが同じ鍵を持つ（`udp_shards` でカーネルの振り分けが変わっても cookie は通る）。cookie はクライアントのアドレスとポート（`proxy_protocol` ではヘッダのクライアント）に結びつく。種は再起動・引き継ぎで渡さない。またぐと前の cookie は無効で、DTLS 1.2 は HelloVerifyRequest をもう一度送るが、DTLS 1.3 は無効な cookie に致命的な `illegal_parameter` の alert で答える（RFC 9147 §5.1、MUST）。そのハンドシェイクは失敗し、クライアントが新しいハンドシェイクを始める（またいだハンドシェイクはどちらにしても失われる）。
- #383 の解決：cookie のない ClientHello への答え（HelloRetryRequest / HelloVerifyRequest）は何も残さず、正しい cookie の ClientHello で `Accept::Validated` になって初めて、ほかのセッションと同じ受け入れ（`udp::admit`：既定の上限・`limits`・ファイルの数の枠、確立していないセッションとして上限で終える対象）を通してセッションを作る。webrtc のセッションの 5 秒の cookie 待ちと「名前を読む」枠（`SniSlots`）は、偽った送信元がセッションを作れないので使わない。webrtc の道（`udp::open` の残り）は変えていない。
- 受け入れの後に組み立てる（dtls13 #19、rev 4cbcf56）：受信のループは `Acceptor::validate` / `validate_requiring_cookie` で cookie を確かめて組み合わせを決めるだけ（`Accept::Validated(ValidatedHello)`）。`udp::admit` を通ったものだけセッションのタスクが `ValidatedHello::build` で鍵交換・署名・最初の flight を作る。断られた（上限・`limits`・ファイルの数・宛先がいっぱい）クライアントは公開鍵の処理を使わない（`tests/dtls13_admission.rs`：枠 1 のルールに同じ cookie つきの ClientHello を 300 回送って `stats.limited` は 300 増え、組み立ては 0 回。数えるのは試験のための `tls::dtls13::connections_built`）。組み立てを待つ間は表の `Link` が `Slot::Pending`（その ClientHello の random）で、同じ ClientHello（`is_retransmission`）は捨て（組み立てた接続が次の送り直しに flight で答える）、別の ClientHello は `validate_requiring_cookie` で、`may_replace_existing` のときだけ入れ替える（dtls13 の文書どおり）。待つ値は 1 セッションに 1 つで、セッションの上限の中にある（組み立てはタスクの最初にすぐ行う）。`build` の答えは `accept` と同じ：`Reply` の alert（鍵の共有が不正など）は送ってセッションを終え、`Drop` は `stats.dropped`。webrtc の道・ほかのルール・統計とログの形は変えていない。DTLS 1.3 の `build` は証明書の選択（`ByServerName`）をもう 1 回呼ぶ（同じ hello に同じ答え）。
- セッション（`dtls13::session`）：ハンドシェイク（dtls13 の `with_handshake_timeout` で 10 秒、webrtc の `HANDSHAKE_TIMEOUT` と同じ）→ `Event::HandshakeComplete` で確立（`Mark::replied`）→ クライアント証明書を webrtc と同じ `TlsRuntime::verify_dtls_client_chain` で確かめる → 転送先は webrtc と共有の `udp::dtls_backend`（平文か、`upstream.tls` なら webrtc-rs の DTLS のクライアント。dtls13 にはまだクライアントがない。v0.5.2 から `upstream.dtls_engine: dtls13` で dtls13 のクライアントも選べる、28.2）→ 中継。時間切れは `udp_idle`（データが両方向とも流れない時間、webrtc と同じ。dtls13 の `idle_timeout` は使わない）で、終わるときは close_notify を送る。`poll_timeout` で再送のタイマー。
- クライアント証明書：dtls13 の `ClientCertVerifier` を rproxy で実装し（`ClientCerts`）、チェーンはルールの rustls の検証器（`ca_file`・`chain_file`、`optional_no_verify` は誰でも）、CertificateVerify は dtls13 の `verify_signature`。`required` は空の Certificate をハンドシェイクで断る。ハンドシェイクの後にも webrtc と同じ検証をもう 1 回通す（`optional` で通らないチェーンを残さない）。
- 証明書の選び方：SNI に一致する名前の証明書（TCP の `SniCertResolver` と同じ `name_matches`）、なければすべてから、dtls13 の `choose_key`（クライアントの署名の方式に合うもの、同じなら先のもの）。鍵は webrtc と同じ確かめ（`KeyedCert::dtls`：PKCS#8 の P-256・P-384・Ed25519）を通ったものだけ。
- アプリケーションのデータの大きさ（dtls13 #18、rev ca24500 から）：dtls13 の `send` の上限は MTU ではなくプロトコル（相手の `record_size_limit`、なければ 2^14。DTLS 1.3 で相手が送らないときは 2^14 − 1：OpenSSL の不具合 openssl#34268 への対策）。webrtc と同じく転送先のデータグラムを 1 つのレコードで送る（経路が運べなければ IP が分ける）。ハンドシェイクの断片は MTU 1200 のまま。送るバッファはセッションごとに `MAX_RECORD_LEN`（2^14 + 256）で、前の回避（ハンドシェイクの後の `set_mtu(2^14 + 256)`。接続の作業用のバッファもその大きさに伸びた）と 64 KiB の `RecvBuf` をやめたので、1 セッションの記憶は約 16 KiB 減った。
- 断片に分かれた ClientHello の記憶（`PoolConfig::max_bytes`）は受け付け役ごとに `max(DEFAULT_POOL_BYTES ÷ ポートの数, 128 KiB)`（`tls::dtls13::acceptor`）。受け付け役は shard とポートごとに 1 つなので、ルールの最悪の量は `shard × ポート × max(2 MiB ÷ ポート, 128 KiB)`：1 ポートで `udp_shards` 64 なら 128 MiB、1000 ポートの範囲で約 125 MiB、20,000 ポートで約 2.5 GiB（shard の数を掛ける）、ルールが増えれば足し算。cookie の前なので偽った送信元でも埋められる。オーナーの判断（レビューの後）：挙動は変えず、この量を文書に書く（API.md の「DTLS の実装」）。設定には出さない。
- 断片の ClientHello の記憶を返す（v0.5.1）：dtls13 は時間を過ぎた ClientHello（新しい断片がないまま `PoolConfig::lifetime` の 5 秒、最初の断片から 20 秒）を `accept` / `validate` のたびに捨てるが、rproxy は `Acceptor::expire_pending` を呼んでいなかったので、大量の断片の後に ClientHello が来なければ上限までの記憶が残った。受信のループ（`serve`）が、受け付け役が待つ ClientHello を持つ間だけ 1 秒ごとのタイマー（`dtls13::EXPIRE_EVERY`、`Front::expire`）で捨てる。タイマーは持っていないときは止まっていて、データグラムごとの処理は増やさない（バッチごとに受け付け役の数を 1 回見るだけ）。試験は `dtls13_gives_back_pending_client_hellos_without_another_hello`（待つ数は試験のための `tls::dtls13::pending_hellos`。プロセス全体の数なので、データグラムごとには触らず（大量のデータグラムで shard が取り合わないように）、`Front::expire` のタイマーと受け付け役の drop でだけ合わせる：最大 1 秒遅れる）。
- 引き継ぎ（#174、v0.5.1）：古いプロセスが引き継いだら（`Registry::drain_all` がルールの `Runtime::handed_over` を立ててから `stop`）、shard の受信のループは終わり、クライアントのデータグラムは新しいプロセスに届く（新しいプロセスにはセッションがないので、ClientHello でないものは捨てる）。v0.5.0 までは古いプロセスの DTLS のセッションが転送先からの向きだけで `udp_idle`（既定 30 秒）まで残り、クライアントからは止まったセッションに見えた。`serve` は `handed_over` のときに shard の `Shard::handed_over` を取り消し、終端している DTLS のセッション（両方の実装）はそれで close_notify を送って終える（`reason: handed over`。ハンドシェイクの途中のものは何も送らずに終える）。受信のループが終わってから取り消すので、close_notify を受けたクライアントの新しい ClientHello は必ず新しいプロセスに届く。転送先へつないでいる間（`upstream.tls` なら最大 10 秒）に止める・引き継ぐと、両方の実装とも待たずに close_notify を送って終える（webrtc は v0.5.1 の #457 の後で直した。それまでは転送先のハンドシェイクを待ち、`conn.open` を出してからすぐ `handed over` で閉じていた）。平文の UDP のセッションは今までどおり（`udp_idle` か drain の終わりまで）。cookie の鍵はプロセスごとなので、引き継ぎをまたいだハンドシェイクの DTLS 1.3 の ClientHello2 は `illegal_parameter` で 1 回失敗する（上の cookie の項。close_notify の後のつなぎ直しは新しいプロセスで始まるので当たらない）。試験は `tests/handoff.rs` の `dtls_sessions_end_with_close_notify_on_a_handoff`（本物のバイナリで、両方の実装のクライアントが close_notify を受け、同じソケットからつなぎ直す。古いプロセスは drain の 60 秒を待たずに終わる）。
- 転送先へつなぐ間（`upstream.tls` なら最大 10 秒）もクライアントの側を回す（`session` の中で `dtls_backend` の future と `handle_datagram`・タイマーを `select!`）：DTLS 1.2 の flight 6 が失われてクライアントが flight 5 を送り直しても答える。その間のアプリケーションのデータは `early` に置き、つながったら送る（`dtls13_answers_the_client_while_the_backend_connects`）。置くのはセッションのキューと同じ `SESSION_QUEUE_BYTES`（2 MiB）までで、超えた分は捨てて `stats.dropped` に数える（v0.5.1。v0.5.0 は上限がなく、DTLS の転送先が答えない 10 秒の間に送り続けるクライアントがメモリを際限なく増やせた：4 クライアントで約 1 GB。`dtls13_bounds_what_waits_for_the_backend`）。
- クライアント証明書の CA の名前（certificate_authorities / CertificateRequest）は `ca_file` のルートの subject を送る（TCP の rustls と同じ）。
- ログ：`conn.open` に `dtls_engine`・`dtls_version`・`dtls_group`、`conn.close`・`tls.error` に `dtls_engine`。統計は webrtc と同じ（`tls_failures`・`dropped`・`total_connections`）。受け付け役が捨てたもの（`DropReason`）は `dropped` と `debug` の `udp.drop`。cookie を求める答えは数えない。
- 依存：aws-lc-rs 1.18.1 → 1.19.0（dtls13 が 1.19 を要る。rustls も同じものを使う）。試験に dimpl 0.9（DTLS 1.3 のクライアント、MIT OR Apache-2.0）。同じ PR で ecdsa 0.17.0 → 0.17.1（0.17.0 が yank され cargo-deny が落ちていた。変更は P-521 の prehash の修正で、dtls の P-256・P-384 には効かない）。
- 試験：`tests/dtls.rs` の DTLS の終端の試験を両方の実装で（`ENGINES`）、`dtls13` の切り替え・版（dimpl で 1.3・両方・1.2、webrtc-rs で 1.2）・状態を持たない cookie・新しいハンドシェイクの入れ替え・時間切れと多くのクライアント。`tests/chain.rs`・`integrity.rs`・`proxy_protocol_udp.rs`・`udp_source.rs`・`tls.rs`・`hostile.rs` の DTLS の終端も両方。相互接続は `scripts/interop/dtls.sh`（OpenSSL 4.1 の `s_client` で DTLS 1.3・X25519MLKEM768・cookie・鍵の種類・mTLS・同時接続、1.2）と `media.sh`（coturn）。

### 28.1 既定を dtls13 にする（v0.5.0、#442）

- 決めたこと（オーナー、2026-12-10）：`tls.dtls_engine` を省略した udp の `terminate` のルールは `dtls13` で動く。`webrtc` は書いたときだけ。既定の動きが変わる（今の設定の動きを変える）ので、docs/RELEASING.md の決まりどおり次のマイナー v0.5.0 で出す（オーナーの決定）。`tls.dtls_engine` も v0.4 のパッチでは出しておらず（#450 は master に入っただけ）、v0.5.0 で足す。リリースした版から見ると「webrtc-rs の DTLS 1.2 だけ」から「既定は dtls13、`webrtc` を書けば前のまま」への変更になる（リリースノートの「変更」）。
- 理由：DTLS 1.3 と耐量子の鍵交換（X25519MLKEM768。TCP の TLS は v0.4.25 から）、状態を持たない cookie（#383：偽った送信元がセッション・上限の枠・ファイルの数を使えない。webrtc の 5 秒の待ちが要らない）、受け入れの後に公開鍵の処理（dtls13 #19）、断片の ClientHello を受ける（webrtc は捨てる。#287）、`vendor/dtls` の手当て（#287 の panic など）に頼る部分を減らす。両方の実装で同じ結合試験・Interop（OpenSSL 4.1.1 の `s_client`、coturn）・Hostile を通している。
- 形：`TlsSpec.dtls_engine` は `Option` のまま（省略は表示しない）。`DtlsEngine::DEFAULT`（`Default`）を `Dtls13` にし、`TlsRuntime::build` は `unwrap_or_default()` で実装を選ぶ。保存したもの（DB の `rproxy_rules`・設定ファイル・引き継ぎ）は書いた値だけを持つので、移行は要らない：書いていないルールは更新の後に `dtls13`、`webrtc` と書いたルールは `webrtc` のまま。`GET /capabilities` の `features.dtls_engine_default`（`"dtls13"`）で、UI などが省略したときの実装を知れる（`dtls_engines` はそのまま）。
- やめ方（オプトアウト）：ルールの `tls` に `dtls_engine: webrtc`。設定ファイルは v0.4 が項目を知らない（`deny_unknown_fields`）ので、v0.5.0 に上げるのと同じときに書く（.deb は `postinst` の restart の後に書いて読み直す）。API のルールは更新の後に `PATCH`（動いている `dtls13` のセッションは続き、同じアドレス・ポートからの新しいハンドシェイクだけが `udp_idle` まで捨てられる。28. の上）。v0.4.x に戻すときは書いた `dtls_engine` を外す（DB の行は `restore.skip` で読み飛ばし、設定ファイルは誤り）。マイナーの更新なので引き継ぎはできず再起動（.deb の `postinst` は restart）、コンテナの自動更新は同じ X.Y だけを追うので v0.4.x から勝手に上がらず、自動の戻しも v0.5 の中だけ。手順は API.md の「DTLS の実装（`dtls_engine`）」。
- 使う人に見えること（API.md に同じ）：DTLS 1.3（1.2 も）と X25519MLKEM768（ClientHello の鍵の共有 1216 バイト・ServerHello 1120 バイト。ClientHello は断片になることがある）、cookie をいつも求める（DTLS 1.3 は HelloRetryRequest、1.2 は HelloVerifyRequest。1 往復）、クライアント証明書の CA の名前を CertificateRequest に入れる（webrtc は空）、レコードの大きさ（相手の `record_size_limit`、なければ 2^14、DTLS 1.3 で送らないときは 2^14 − 1。超える転送先のデータグラムは `stats.dropped`）、ログの `dtls_engine`・`dtls_version`・`dtls_group`、再起動・引き継ぎをまたぐ DTLS 1.3 の cookie は `illegal_parameter`。
- OpenSSL のクライアントで知られていること：openssl/openssl#34268（相手が `record_size_limit` を送らない DTLS 1.3 で 2^14 バイトのレコードを `record_overflow` で断る。復号の後、内容の型と詰め物を外す前に長さを比べるため）には、そのときの上限を 2^14 − 1 にして答える（dtls13 #18）。openssl/openssl#34329（HelloRetryRequest の後の ServerHello のデータグラムが失われ、同じ flight の後ろが先に届くと、ブロックするソケットで `SSL_MODE_AUTO_RETRY` を使わない OpenSSL 4.1.1 のクライアントは、ACK で `SSL_read()` の中でハンドシェイクを終えてからアプリケーションデータを待ち続ける。ACK の後に NewSessionTicket が届けば OpenSSL は呼び出し元に戻る。原因は 2026-12-11 に OpenSSL の保守者が確かめた）には、dtls13 の既定の空の NewSessionTicket（`with_empty_session_ticket`：有効期間 0、再開なし）をそのまま使う（`scripts/interop/dtls.sh` の失われた ServerHello の場合、#451）。どちらも OpenSSL が直れば見直す。
- 断片の ClientHello の記憶の最悪の量は 28. のとおり（`shard × ポート × max(2 MiB ÷ ポート, 128 KiB)`、cookie の前なので偽った送信元でも埋まる）。既定になったので、DTLS の終端のルールはすべてこの量を見込む（webrtc は断片を捨てるので持たなかった）。挙動と設定は変えない（オーナーの判断のまま）。
- 残すもの：`vendor/dtls`・`[patch.crates-io]`・`webrtc` の実装（転送先への DTLS は webrtc-rs のクライアントのまま。`webrtc` を選ぶ人のため）。外すのは dtls13 にクライアントができ、`webrtc` を選ぶ理由がなくなってから（クライアントは v0.5.2 でオプトインで入った、28.2。外すのは v0.6.0 以降の予定だったが、v0.5.3 で外した：28.3）。
- 試験：既定の道を通すため、`tests/dtls.rs` の `ENGINES` の試験は `dtls13` を省略、`webrtc` を書いて回す（`tests/hostile.rs` の udp も同じ）。webrtc だけの挙動（5 秒の cookie 待ち、`dtls_sessions_start_with_a_client_hello_and_need_a_second`）は `webrtc` を書く。`dtls_engine_is_a_switch_of_udp_terminate_rules` は省略で DTLS 1.3 になること・`features.dtls_engine_default`・`webrtc` への切り替えと戻し。`scripts/interop/dtls.sh` は P-256 のルールで省略し、OpenSSL 4.1.1 の `s_client -dtls1_3` で DTLS 1.3 と X25519MLKEM768（ServerHello の key_share と、そのルールの `conn.open`）、`webrtc` のルールは書く。`media.sh`（coturn）は 25349・25350 を `webrtc` と書き、25351・25352 を省略（dtls13）。

### 28.2 転送先への DTLS も dtls13 で（`tls.upstream.dtls_engine`、v0.5.2）

| 項目 | 形 | `features` | 既定 |
|---|---|---|---|
| `tls.upstream.dtls_engine` | udp の `terminate` で `upstream.tls: true` のときだけ。`webrtc` か `dtls13`。tcp のルール・`tls.routes[].upstream`・`upstream.tls` のないルールは `tls_config` | `dtls_upstream_engines`（`["webrtc", "dtls13"]`）、`dtls_upstream_engine_default`（`"webrtc"`）。v0.5.3 から `["dtls13"]`・`"dtls13"`（28.3） | 省略は `webrtc`（v0.5.1 までと同じ）。v0.5.3 から省略も `dtls13`（28.3）。表示は書いたときだけ |

- 決めたこと（オーナー、2026-12-12）：dtls13 にクライアント（DTLS 1.3 と 1.2、dtls13 の M13、rev 32abec7）ができたので、転送先への DTLS（rproxy がクライアント、`udp::dtls_backend` の再暗号化）でも dtls13 を選べるようにする。v0.5.x のパッチなので**オプトイン**で、既定は `webrtc` のまま（今のルールの動きを変えない）。既定の切り替えと webrtc を外す（`vendor/dtls` と `[patch.crates-io]` をやめる）のは後のマイナー（v0.6.0）で、急がない（dtls13 が運用で使われてから）。
- 形の選び方：転送先の設定（`Upstream`）の 1 項目。`key_exchange` と同じ置き場所で、終端の `tls.dtls_engine` とは別に選べる（終端だけ・転送先だけ・両方を試せる）。既定は終端の `DtlsEngine::DEFAULT`（`dtls13`）とは違うので、`DtlsEngine::UPSTREAM_DEFAULT`（`Webrtc`）と `Upstream::dtls_engine()` を通し、`unwrap_or_default()` を使わない。細かい設定（版・暗号スイート・タイマー・MTU）は出さない。
- 組み込み（`src/tls/dtls13.rs` の `client_config`、`src/l4/udp/dtls13_upstream.rs`）：`TlsRuntime::build` がルールの `ClientConfig` を 1 つ組み（ファイルはルールの作成・変更のときに読む。webrtc と同じ）、セッションは `udp::dtls_backend` の中で、セッションごとのつないだ UDP のソケット（`net::source::udp_upstream`、`source_ip: transparent` も同じ）の上で sans-I/O の `ClientConnection` を動かす（`Backend::connect`：`poll_transmit`・`poll_timeout`・`handle_datagram` を `HandshakeComplete` まで。`HANDSHAKE_TIMEOUT` の 10 秒で包む）。後は `Upstream::Dtls13` の `send`（1 レコードを 1 データグラムで、`MAX_RECORD_LEN` のバッファ）と `recv`（タイマー・ACK・KeyUpdate も回す）。`recv` はセッションの `select!` に毎回捨てられるので、読んだデータグラムはその poll の中で処理し、渡しきれないデータ（1 つのデータグラムに複数のレコード）は `ready` に置く（取り消しに安全）。鍵（std の Mutex）は `.await` をまたがない。転送先の ICMP の port unreachable はハンドシェイクを待たずに失敗、確立した後はセッションを終える（webrtc の「閉じたら終える」と同じ）。
- 確かめ方：webrtc と同じ項目。チェーンと名前は TCP の再暗号化と同じ rustls の `WebPkiServerVerifier`（`ca_file`、なければ Mozilla のルート。`ServerCerts` が dtls13 の `ServerCertVerifier` を実装し、署名は dtls13 の `verify_signature`）。名前は `server_name`、なければ転送先のホスト（IP アドレスなら IP アドレスの名前と比べ、SNI には送らない）。`insecure_skip_verify` は dtls13 の `danger::AcceptAnyServerCert`（チェーン・名前・期限を見ないが、転送先の署名は確かめる）。
- クライアント証明書：`cert_file`・`key_file`（・`chain_file`）を dtls13 の `CertifiedKey` にして、転送先が求めたときに出す。鍵は webrtc と同じ確かめ（`KeyedCert::dtls`：PKCS#8 の P-256・P-384・Ed25519）を両方の実装で通す。
- 鍵交換：`key_exchange`（なければ `global.tls_client.key_exchange`）を dtls13 の群に写す（`CLIENT_GROUPS`：X25519MLKEM768 → X25519 → P-256 → P-384、`classic` は `CLASSIC_CLIENT_GROUPS`。`tls::KX_GROUPS` と同じ順。#438 のとおりライブラリの既定に頼らず名前で書く）。版も `CLIENT_VERSIONS`（1.3 と 1.2）と書く。最初の ClientHello は X25519MLKEM768 と X25519 の鍵を持つ（dtls13 の既定の決め方）ので、ML-KEM のない転送先も HelloRetryRequest が要らない。その ClientHello は約 1.4 KB で 2 つの断片（MTU 1200）。ClientHello を 1 つのデータグラムでしか受けない転送先（OpenSSL の `DTLSv1_listen`、wolfSSL 5.9 のサーバ）には `classic`。webrtc には効かない（耐量子の鍵交換がない）。
- 時間：ハンドシェイクは dtls13 の `with_handshake_timeout` と外の `timeout` で 10 秒。終端の側は 2 つの実装とも、つなぐ間も止め・引き継ぎを `select!` で見る（#458）。dtls13 の `idle_timeout` は使わず（`None`）、セッションの `udp_idle` で終える。終わるときは close_notify。
- 大きさ：クライアントからのデータグラムは 1 つのレコード（転送先の `record_size_limit`、なければ DTLS 1.3 で 2^14 − 1、DTLS 1.2 で 2^14。dtls13 の `send` の上限）。超えるものは `send` の誤り（`PayloadTooLarge`）で、セッションの道が `udp.send_error` と `stats.dropped` にしてそのデータグラムだけ捨てる（セッションは続く）。UDP の `proxy_v2` と `upstream.tls` は組み合わせられない（`unsupported`）ので、`with_header` が足すものはない。転送先からはハンドシェイクの間も 64 KiB の `RecvBuf` に読む（レコードをまとめた大きなデータグラムを切らない。webrtc の `DTLSConn` は 8 KiB までしか読めない）。送り残し（ソケットがいっぱいで `Outbox` に残したハンドシェイクのデータグラム）があれば、アプリケーションのデータはその後に送る（Finished より先に届くと転送先が捨てる）。
- ログ：`conn.open` に `upstream_dtls_engine`・`upstream_dtls_version`・`upstream_dtls_group`（平文の転送先は空、webrtc は `1.2` と空の群）。両方の終端の実装の `conn.open` に足した（項目を足すだけ。CrowdSec のパーサーは読まない項目）。
- 依存：dtls13 を rev 4cbcf56 → 32abec7（M13：DTLS 1.3 のクライアント #20、DTLS 1.2 のクライアント #21）にし、機能 `client` を足す。サーバの側の API は変わっていない（`Stats` に項目が増え、`Error`・`Event` は `server` か `client` でルートに出る）。
- 試験：`tests/dtls.rs` の転送先への DTLS の試験を両方のクライアントの実装で（`UPSTREAM_ENGINES` × 終端の `ENGINES`：再暗号化・転送先が閉じる・つなぐ間の止め・待つ間のデータの上限・つなぐ間もクライアントに答える）。新しい試験は `upstream_dtls_engine_chooses_the_dtls_towards_the_backend`（`features`・形の誤り・表示・rproxy の dtls13 の終端に DTLS 1.3 と X25519MLKEM768、`classic` で X25519、`webrtc` で 1.2、`PATCH` の切り替え）、`dtls13_towards_the_backend_checks_its_certificate`（別の CA・名前・転送先のアドレスで通らない、`insecure_skip_verify` で通る）、`dtls13_towards_the_backend_presents_a_client_certificate`（P-256・P-384・Ed25519、ないと通らない）、`dtls13_towards_the_backend_carries_large_datagrams`（12,000 バイトまで往復）。相互接続は `scripts/interop/dtls.sh` に OpenSSL 4.1.1 の `s_server -dtls1_3`・`-dtls1_2` を転送先にする場合（X25519MLKEM768 と `classic`、P-256・P-384・Ed25519 の鍵、クライアント証明書のある・ない、名前の確かめと `insecure_skip_verify`）。`dtls13_gives_back_pending_client_hellos_without_another_hello` はプロセス全体の数（`pending_hellos`）を見るので、別の試験のバイナリ `tests/dtls13_pending.rs` に移した（rproxy の dtls13 の終端に向かう dtls13 のクライアントの ClientHello は断片になり、同時に動くほかの試験がその数を動かす）。

### 28.3 webrtc-rs の DTLS を外す（v0.5.3、#442）

| 項目 | 形 | `features` | 既定 |
|---|---|---|---|
| `tls.dtls_engine`・`tls.upstream.dtls_engine` の `webrtc` | 非推奨の値。読めて（設定ファイル・DB・引き継ぎ・API）、表示は書いたとおり、dtls13 で動く（`DtlsEngine::effective`）。`rule.deprecated` の警告、`--check-config`・`--check` の警告 | `dtls_engines`・`dtls_upstream_engines` は `["dtls13"]`、足す `dtls_engines_deprecated`（`["webrtc"]`） | `dtls_engine_default`・`dtls_upstream_engine_default` は `"dtls13"`（転送先は `"webrtc"` から変わる） |

- 決めたこと（オーナー、2026-12-13）：webrtc-rs の `dtls`（`vendor/dtls`・`[patch.crates-io]`、#432）を外し、DTLS は終端も転送先も dtls13 だけにする。v0.6.0 ではなく v0.5.x のパッチ（v0.5.3）で出す：dtls13 への切り替えの作業を v0.5.x にまとめ、リリースノートを一続きにするため。転送先への DTLS の既定が `webrtc` から `dtls13` に変わる（既定の切り替えを次のマイナーにする決まり（docs/RELEASING.md）の、このパッチだけの例外。実装を外すと既定は dtls13 しかない）。#442 はこれで閉じる。
- 理由：DTLS の実装を 1 つにして試験と保守を絞る。取り込んだクレートの手当て（上流の PR webrtc-rs/webrtc#988 を待っていた）と、その依存に付いてきた勧告の例外（RUSTSEC-2026-0441：nix 0.26 / webrtc-util の pin-utils、RUSTSEC-2026-0620：x25519-dalek 2 の curve25519-dalek 4.1.3）をなくす。dtls13 は v0.5.0 から終端の既定、v0.5.2 からクライアントもある。
- 互換（パッチのまま）：`DtlsEngine::Webrtc` は列挙に残し（serde で読める・書いたとおり表示する）、`DtlsEngine::DEPRECATED`・`is_deprecated`・`effective`（どちらも `Dtls13`）。`TlsRuntime::build` は値を見ずに dtls13 の設定を組む。`features.dtls_engines` からは `webrtc` を外すので、`Features::check` は `dtls_engines_deprecated` にある値も通す（`unsupported` にしない）。表示を書き換えない（`webrtc` を `dtls13` にしない）のは、書いたものと比べる UI・rproxy-gateway・`plan` の差分に出さないため。警告は `Registry::start`（そのルールが動き始めるたび）と、`tls` を変えるその場の `PATCH` で `warn_deprecated_dtls`（`event = "rule.deprecated"`。ほかに非推奨のログはなく、`rule.*` の名前に合わせた）、`check_rules` の `warnings`（`--check-config`・`--check` の設定ファイル）。引き継ぎの状態の形は変えず、v0.5.2 とのあいだで双方向に引き継げる（v0.5.2 は `webrtc` を webrtc-rs で動かす）。
- UI と rproxy-gateway：UI（TCP-UDP-rproxy-ui）は `features.dtls_engines` を選択肢にし（`components/dtlsengine.ts`）、そこにない今の値（`webrtc`）も選択肢に残すので、`webrtc` を外しても今のルールの保存は壊れない。UI 側の手当て（選択肢の説明の「webrtc は webrtc-rs の DTLS 1.2」、`components/lib.ts`・`tls.ts` の `DTLS_ENGINES`、`dtls_engines_deprecated` で「非推奨」と出す、`tls.upstream.dtls_engine` の既定の表示）は UI の別の PR。rproxy-gateway は DTLS の `features` を読まず `rule` を渡すだけで、直すのは GUIDE の文（`dtls_engine: webrtc` で前の動きを続けられる、転送先の省略は `webrtc`）だけ。
- 外したもの：`src/tls/dtls.rs`（`SessionConn`・`opens_handshake`・`hellos_are_safe`・cookie の読み取り。udp の `sni` は `tls::udp_sni` の自前の読み取りで、共有していない）、`l4/udp.rs` の `dtls_session`（5 秒の cookie の待ち・`SniSlots` の枠）と `Upstream::Dtls`、`TlsRuntime` の `dtls_server`・`dtls_upstream_roots`・`dtls_upstream_cert`・`dtls_server_config`・`dtls_client_config`・`verify_dtls_client`、`tls::install_default_provider`（`cargo tree -e features -i rustls` で rustls の `ring` を入れていたのは `dtls` だけと確かめた。rustls は aws-lc-rs だけで組まれ、プロセスの既定を使うライブラリも panic しない：`rustls_has_one_provider_built_in`）、`dtls_private_key`（ring での DTLS の鍵の読み込み）、依存の `dtls`・`webrtc-util`・`async-trait`、`deny.toml` の 2 つの勧告の例外。
- 鍵：`KeyedCert::dtls` は dtls13 の `CertifiedKey`（`CertifiedKey::from_der`、プロバイダは `tls::dtls13::provider`）。終端の `server_config`・転送先の `client_config` はそれを共有する（前は dtls13 がもう 1 度組み立てていた）。誤りの文は前と同じ（PKCS#8 でない、RSA（#433）、ほかの種類、`does not belong to`）。dtls13 の読み込みは keyUsage（`digitalSignature`、`NoDigitalSignature`）とチェーンの長さ（`ChainTooLong`）も確かめるので、v0.5.2 までの webrtc の道で通っていたものが新しく誤りになる：`webrtc` と書いた終端のルールの `certificates`、`upstream.dtls_engine` を省略した（v0.5.2 では webrtc）・`webrtc` と書いたルールの `upstream.cert_file`。どれも `TlsRuntime::build` の `tls_config` で、API は 400、設定ファイルのルールは起動・読み直しで `failed`（`rule.failed`）、`--check-config` は誤り（`ExecReload` の reload が失敗する）、DB・引き継ぎから戻したルールは `failed`。転送先が出すサーバ証明書の keyUsage も dtls13 のクライアントが確かめる（dtls13-cert の `InvalidPurpose`、セッションごとの `conn.error`）。
- 使えなくなる相手（変更、オーナーの方針：DTLS で RSA は使わない）：webrtc-rs は RSA の署名（PKCS#1）・ECDHE_RSA・ECDHE_ECDSA の CBC の暗号スイートも受けていた（`vendor/dtls` の `cipher_suite/mod.rs`、`signature_hash_algorithm` の既定）。dtls13 は ECDSA P-256・P-384・Ed25519 の証明書と AEAD のスイートだけなので、RSA の証明書・CBC だけの転送先（転送先への DTLS の省略・`webrtc`）と、`webrtc` と書いた終端のルールに RSA のクライアント証明書・CBC だけで来るクライアントは、上げた後にハンドシェイクが毎回失敗する（設定の誤りにはならない）。RSA を受けるように戻すことはしない。対処（相手の証明書を ECDSA P-256・P-384・Ed25519 に、AEAD のスイートを有効に）を API.md とリリースノートに書き、失敗の行（転送先は `conn.error`、終端は `tls.error`）に `hint`（`tls::dtls13::hint`：相手の handshake_failure / insufficient_security / unsupported_certificate の alert、相手の証明書の鍵の種類・keyUsage、共通のパラメータがない）を出す。.deb・自動更新は同じマイナーの中で引き継いで入るので、リリースノートを読む前に入りうる（`RPROXY_UPDATE_PIN`・`apt-mark hold` で留める）。
- 試験：`tests/common/dtls.rs` に dtls13 のクライアント（`Client`：チェーンを CA と名前で確かめる、版・署名の方式・前に付けるバイト列を選べる、`into_channels`）と DTLS の転送先（`echo_server`・`echo_server_answering`）を足し、webrtc-rs を使っていた試験（`tests/dtls.rs`・`chain.rs`・`handoff.rs`・`hostile.rs`・`integrity.rs`・`proxy_protocol_udp.rs`・`udp_sni.rs`・`udp_source.rs`）を移した。`ENGINES` は省略と `webrtc`（非推奨の値でも同じに動くこと）、`UPSTREAM_ENGINES` は省略・`dtls13`・`webrtc`。webrtc の実装だけの試験（`dtls_sessions_start_with_a_client_hello_and_need_a_second`、`tls::dtls` の単体テスト）は外した。webrtc-rs を相互接続の相手として dev-dependency に残すことはしない（DTLS 1.2 のほかの実装は dimpl・OpenSSL（Interop）・coturn・Chromium で確かめている）。
