English: [API.md](en/API.md)

# rproxy-api 制御 API

UI（TCP-UDP-rproxy-ui）と rproxy-api の間の取り決め。どちらかを変えるときは、このファイルも合わせて更新する。

## 基本

- HTTP/1.1、JSON（UTF-8）。`GET /metrics` だけは Prometheus のテキスト形式。
- 待ち受けアドレスは `--api-addr` で指定する（複数回指定できる）。ポートは `--api-port` で指定する（既定 8080。`0` で TCP を使わない）。
- Unix ソケットでも受けられる（`--api-socket`、`--api-socket-mode`、`--api-socket-group`）。中身は TCP と同じ HTTP/1.1 で、トークンも同じく要る。
- 認証：`--token-file` を指定した場合、`/healthz` 以外のエンドポイントは `Authorization: Bearer <token>` が必須になる。
  - トークンファイルは 2 つの書き方がある。
    - 1 行に 1 つトークンを書く（すべての権限。ログでの名前は `token-1`、`token-2`…）。空行と `#` で始まる行は無視する。
    - YAML で `tokens:` に名前・SHA-256・スコープを書く（トークンそのものはファイルに置かない）。

      ```yaml
      tokens:
        - name: ui
          sha256: 9f86d081...        # printf %s "$TOKEN" | sha256sum
          scopes: [admin]            # UI のトークンは admin（v0.4.23、#401。下の注）
        - name: ci-deploy
          sha256: 2c26b46b...
          scopes: [rules:write]
          allow_listen_ports: 20000-29999   # 作成・変更・削除できる待ち受けポート（範囲ルールは全体が収まること）
          allow_rulesets: [ci/]             # v0.4：PUT / DELETE できるルールの組の名前の先頭（省略ですべて）
          allow_certs: [ci-]                # v0.4.2（#240）：PUT / DELETE / 読む・ルールで使える保存した証明書の名前の先頭（省略ですべて）
          max_rules: 200                    # v0.4.20（#358）：持てるルールの数（自分の組のルールも数える。省略でプロセスの上限だけ）
          max_rulesets: 10                  # v0.4.20（#358）：持てるルールの組の数
          allow_freebind: true              # v0.4.20（#358）：admin でなくても listen_freebind のルールを作れる（既定 false）
          expires: 2027-03-31               # この日（UTC）まで有効
          persist: true                     # v0.4（#144）：作ったルールを rproxy_rules に保存する（既定 false）
          group: deploy                     # v0.5.5：同じグループのトークンが作ったものも直す・消す（下の「トークンのグループ」）
      ```

    - スコープ: `rules:read`（`GET /rules`・`/interfaces`）、`rules:write`（`POST` / `PATCH` / `DELETE /rules`）、`metrics:read`（`GET /metrics`）、`acme:write`（ACME の証明書を使うルールの作成・変更と `POST /acme/...`。docs/ACME.md）、`certs:read`（`GET /certs`。v0.4.2）、`certs:write`（`PUT` / `DELETE /certs/{name}`。v0.4.2）、`admin`（すべて）。`GET /capabilities` はどのトークンでも読める。足りないときは `403 forbidden`。
    - v0.4.23（#401）から、`admin` でないトークンが直す・消すことができるのは自分で作ったルール・重ねる分・組だけ（ほかは `403 not_owner`。「持ち主だけが直す・消す」）。
    - **UI のトークンは `admin` にする**（v0.4.23 から）：UI の「API のルール」の画面（UI の管理者だけ）はほかのトークンが作ったルールを直す・消し、複数のノードの同期（送り直し）もほかのトークンのルールを変えることがあるので、`admin` でないと `403 not_owner` になる。それらを使わず、UI が戻したルール（`forward_rules`）だけを直せればよい構成では、`admin` の代わりに `rules:read`・`rules:write` と **`allow_restored: true`**（作ったトークンの分からないルールも直す・消す。既定 `false`）でもよい。1 行に 1 トークンの書き方のトークンはもともと `admin`。
    - `allow_restored` は v0.4.23 の項目。v0.4.22 以前に戻すときは先にトークンファイルから外す（古い版は知らない項目を誤りにし、ファイル全体を読まない。すべてのトークンが通らなくなる）。`group` は v0.5.5 の項目で、v0.5.4 以前に戻すときも同じく先に外す。
    - ルールの作成・変更・削除は `event: "audit"` のログに残る（`token`、`client`、`action`、`rule`、`outcome`（`ok` / `error` / `forbidden`）、失敗時の `code`。v0.5.5 から、トークンに `group` があれば `group`、ほかのトークンが作ったルール・組・重ねる分を変えたときはその持ち主の `created_by`）。`client` は送信元の IP（Unix ソケットからは `unix`）。
    - 断ったリクエストも `event: "audit"` に残る（`client`・`method`・`path` つき。トークンそのものは出さない）：トークンがない・知らない・期限切れ（401）は `outcome: "unauthorized"` と `reason`（`missing` / `invalid` / `expired`、トークンに結びついたクライアント証明書がないときは `client_cert`）、一時停止中（429）は `outcome: "locked_out"`、スコープが足りない（403）は `outcome: "forbidden"` と `token`・`scope`。ログがあふれないように、断ったリクエストの行は送信元ごとに続けて 20 行まで（IPv6 の /64 は合わせてその 5 倍まで）、その後は 1 秒に 1 行にする（全体でも続けて 200 行、その後は 1 秒に 50 行。データの経路の行とは別の枠。v0.4.20、「ログの間引きと長さ」）。出した行の `suppressed` は、その送信元でその前に省いた行の数（省いた行の合計は `/metrics` の `rproxy_log_suppressed_total`）。
  - 複数のトークンを同時に有効にできる。入れ替えのときは新旧を両方書いておき、あとで古い方を消す。
  - SIGHUP を受けるとトークンファイルを読み直す。
  - SIGHUP がなくても、`--tokens-check-secs` / `RPROXY_TOKENS_CHECK_SECS`（既定 10 秒、`0` なら SIGHUP のときだけ）ごとにファイルの大きさ・更新時刻・inode・権限を確かめ、変わっていれば読み直す（v0.4.2、#253、`features.tokens_reload`）。パスはシンボリックリンクをたどって確かめるので、Kubernetes の Secret のボリューム（`..data` のリンクの差し替え）の更新も見つける。消したトークンは次の確認から通らない。処理中のリクエストと一時停止（lockout）の状態はそのまま。
  - 読めない・誤りのある版では今のトークンを使い続け、その版について `reload.tokens` の警告を 1 回だけ出す（ファイルがまた変われば読み直す）。読み直したときの `reload.tokens` はトークンの数（`tokens`）だけで、トークンやハッシュは出さない。起動時に読めなかった（権限）ファイルも、読めるようになれば次の確認で使い始める。
- `--api-addr` に loopback 以外のアドレスを含める場合は、`--token-file`、`--tls-cert`、`--tls-key` の指定が必須。どれかが欠けていると起動を拒否する。

### 制御 API の守り（v0.4、#167）

TCP の制御 API の守りを足す：クライアント証明書（mTLS）、トークンの期限の知らせ、認証の失敗が続く送信元の一時停止。**Unix ソケットはどれの対象でもない**（TLS がなく、ソケットのファイルの権限で守る。止められることもない）。

| 引数 / 環境変数 | 既定 | 意味 |
|---|---|---|
| `--tls-client-ca` / `RPROXY_TLS_CLIENT_CA` | なし | クライアント証明書を確かめる CA（PEM。複数可）。`--tls-cert` が要る。SIGHUP と証明書のファイルの確認（`RPROXY_CERT_CHECK_SECS`）で読み直す |
| `--tls-client-auth` / `RPROXY_TLS_CLIENT_AUTH` | `none` | `none`・`optional`（出されれば確かめる。ない接続はトークンで）・`required`（証明書がない・確かめられない接続は TLS のハンドシェイクで断る）。`optional` / `required` は `--tls-client-ca` が要る |
| `--token-warn-days` / `RPROXY_TOKEN_WARN_DAYS` | `14` | トークンの `expires` がこの日数より近いと `token.expiring` を出す（1〜3650） |
| `--api-lockout-failures` / `RPROXY_API_LOCKOUT_FAILURES` | `20` | `window` の間に認証に失敗（401）した回数がこれに達した送信元を止める。`0` で止めない |
| `--api-lockout-window` / `RPROXY_API_LOCKOUT_WINDOW` | `1m` | 数える時間（1s〜24h） |
| `--api-lockout-duration` / `RPROXY_API_LOCKOUT_DURATION` | `5m` | 止める時間（1s〜24h） |
| `--api-lockout-exempt` / `RPROXY_API_LOCKOUT_EXEMPT` | なし | 数えず止めない送信元（カンマ区切りの CIDR。NAT の後ろのコントローラなど）。検証済みのクライアント証明書（mTLS）で来た接続も止めない（同じアドレスから推測を続ける攻撃者に、正しい証明書を持つ管理者やコントローラを締め出させないため。セキュリティレビュー M4）。トークンだけの接続は、止まっているあいだトークンを確かめる前に `429` |

**クライアント証明書（mTLS）**：トークンファイル（YAML）のエントリに `client_cert` を書く。値は証明書の名前で、DNS か URI の subjectAltName（なければ subject の CN）と完全一致で比べる。

```yaml
tokens:
  - name: ui
    client_cert: ui.rproxy.internal      # 証明書だけで通す（Authorization は要らない）
    scopes: [admin]                      # UI のトークン（v0.4.23 から admin、#401）
  - name: gateway-controller
    sha256: 9f86d0...
    client_cert: spiffe://cluster.local/ns/rproxy/sa/controller   # トークンと証明書の両方が要る
    scopes: [rules:read, rules:write]
```

- `sha256` と `client_cert` のどちらかは要る。**両方あれば両方が要る**：トークンが合っても、接続の証明書にその名前がなければ `401`（監査ログの `reason: "client_cert"`）。`client_cert` だけのエントリは証明書だけで通す（`sha256` のない 2 つのエントリに同じ `client_cert` は書けない）。
- `Authorization: Bearer` を付けたリクエストは、そのトークンで確かめる（知らないトークンなら、証明書だけで通るエントリがあっても `401`）。付けなければ、証明書の名前で `client_cert` だけのエントリを探す。
- 証明書は `--tls-client-ca` の CA が発行したもの（期限内・クライアント認証の用途）だけが通る。ほかの CA のものはハンドシェイクで断る。
- `client_cert` のあるトークンファイルで `--tls-client-auth` が `none` なら、起動を止める設定のエラー（SIGHUP の読み直しなら今のトークンを使い続ける）。使えないエントリを黙って無視しない。平文の HTTP や Unix ソケットでは証明書がないので、`client_cert` だけのエントリは使えない。
- 監査ログ（`event = "audit"`）に `auth`（`token`・`cert`・`token+cert`）が付く。

**トークンの期限**：

- 起動・SIGHUP・1 日 1 回、`expires` が `--token-warn-days` より近いトークンを `token.expiring`（`token`・`expires`・`days_left`）、切れたトークンを `token.expired`（`token`・`expires`）で知らせる（`warn`）。トークンごとに状態が変わったときに 1 回だけ。`expires` の日（UTC）の終わりまで有効。
- `/metrics` に `rproxy_token_expiry_timestamp_seconds{token}`（有効でなくなる時刻、Unix 秒）。

**失敗が続く送信元の一時停止**（既定で有効：1 分に 20 回で 5 分）：

- TCP の制御 API で、`401` になった送信元の IP（IPv6 は /64 でまとめる）ごとに数え、`window` の間に `failures` に達したら `duration` の間、その送信元のリクエストをトークンを見ずに `429 locked_out` で断る（`Retry-After` に残りの秒）。`/healthz`・`/readyz` は止めない。`403`（スコープ不足）は数えない。
- 止めたときに `api.lockout`（`client`・`failures`・`until`（Unix 秒）・`duration_secs`、`warn`）、解いたときに `api.unlock`（`client`）。止めている間の拒否は `event = "audit"`・`outcome: "locked_out"`（ほかの拒否と同じく送信元ごとに間引く）。
- `/metrics` に `rproxy_api_lockouts_total`（止めた回数）・`rproxy_api_locked_sources`（今止めている送信元の数）。
- 覚える送信元は 4096 まで（あふれたら、止めていない送信元のうち古いものから忘れる）。プロセスの中だけで覚え、再起動で消える。
- 同じ IP の後ろにいる正しいクライアントも一緒に止まる。UI を同じホストに置くなら Unix ソケットでつなぐと影響を受けない。

**トークン・証明書の入れ替え**（止めずに入れ替える）：

1. 新しいトークン（`sha256`）をトークンファイルに足して SIGHUP（`systemctl reload rproxy-api`）。v0.4.2 からは SIGHUP を送らなくても `RPROXY_TOKENS_CHECK_SECS` のうちに読み直す。この間は新旧どちらでも通る。
2. クライアント（UI・CI など）を新しいトークンに切り替える。
3. 古いトークンをトークンファイルから消して SIGHUP。

- `expires` を付けておくと、切れる前に `token.expiring` で知らせる（`--token-warn-days`）。
- 消したトークンの名前を、別の人・用途の新しいトークンに使い回さない：持ち主は名前なので、前のトークンが作ったルール・重ねる分・組をそのまま直せてしまう（#401）。
- ルール・重ねる分・組の持ち主はトークンの **名前**（v0.4.23、#401）。同じ名前のまま `sha256` を新しいものに置き換えれば、作ったものはそのトークンのまま。名前を変える（新しい名前のエントリを足して古いものを消す）と、前の名前で作ったものはほかのトークンのものになり、`admin` だけが直す・消すことができる（持ち主を移す API はない。新しい名前で作り直す）。名前は 1 つのファイルに 1 回しか書けないので、名前を変えずに入れ替えるときは古いトークンが同時には通らない（止められないクライアントは、そのあいだ送り直す）。
- クライアント証明書は、同じ名前で新しい証明書を発行してクライアントに配る（トークンファイルは変えなくてよい）。名前を変えるときは、新しい名前のエントリを足す → クライアントを切り替える → 古いエントリを消す（どれも SIGHUP）。
- CA を入れ替えるときは、`--tls-client-ca` のファイルに新旧の CA を並べて SIGHUP → クライアントの証明書を新しい CA のものに替える → 古い CA を消して SIGHUP。

**UI（TCP-UDP-rproxy-ui）の側**（UI が実装するときの取り決め）：

| UI の環境変数 / `nodes.yaml` のノードの項目 | 意味 |
|---|---|
| `RPROXY_API_CA_FILE` / `ca_file` | rproxy の制御 API のサーバ証明書を確かめる CA（PEM）。`https://` で、公的な CA でないときに使う |
| `RPROXY_API_CERT_FILE` / `cert_file` | UI が出すクライアント証明書（PEM。中間 CA があれば続けて書く） |
| `RPROXY_API_KEY_FILE` / `key_file` | その秘密鍵（PEM）。UI を動かすユーザーだけが読めるようにする |

- `RPROXY_API_URL`（ノードの `url`）は `https://` にする。`unix:` では証明書を使わない（トークンで通す）。
- `cert_file` / `key_file` を指定し、rproxy の `client_cert` だけのエントリ（例：`client_cert: ui.rproxy.internal`）に当たるなら、`RPROXY_API_TOKEN`（`token_file`）は省ける。`sha256` と `client_cert` の両方があるエントリなら両方を指定する。
- 片方だけ（`cert_file` だけ・`key_file` だけ）は UI の設定のエラー。ファイルが変わったら（証明書の更新）新しい接続から読み直す（または UI を再起動する）。
- rproxy が `429 locked_out` を返したら、`Retry-After` の間は送り直さず、画面に「認証の失敗が続いたため一時的に止められている」と出す。`401` を自動で繰り返さない（一時停止の回数に入る）。
- `GET /capabilities` の `features.client_cert_auth` で、rproxy がクライアント証明書に対応しているかを確かめられる。

## ルール

ルールは `(protocol, listen_addr, listen_port)` の組で一意に識別する。

```json
{
  "protocol": "tcp",
  "listen_addr": "0.0.0.0",
  "listen_port": 8888,
  "remote_addr": "example.com",
  "remote_port": 80,
  "source_ip": "proxy",
  "udp_idle_secs": 30
}
```

| フィールド | 型 | 必須 | 説明 |
|---|---|---|---|
| `protocol` | `"tcp"` \| `"udp"` | ○ | 大文字・小文字は区別しない。応答では常に小文字で返す |
| `listen_addr` | string | ○ | IP アドレス（ホスト名は不可） |
| `extra_listen_addrs` | string[] | | 同じポート（範囲）で追加で待ち受ける IP アドレス（最大 16 件。例 `listen_addr` が代表の IPv4 で、ここに GUA の IPv6）。ルールのキーは `listen_addr` のまま。統計・ログは 1 つのルールとしてまとめ、`conn.open` の `listen` に受けたアドレスが出る。追加のアドレスがあるルールの IPv6 の待ち受けは `IPV6_V6ONLY` で開くので、`0.0.0.0` と `::` を並べられる（`::` だけのルールは OS の既定のまま：Linux の既定では IPv4 も受ける）。ほかのルール・制御 API との重なりは、追加のアドレスも含めて確かめる（`409 already_exists` / `reserved`）。`transparent` では、追加のアドレスのファミリーの宛先（IP で書いたもの）が 1 つもなければ `invalid`、IPv6 のアドレスは `transparent_ipv6` が要る。`http3` の QUIC も全部のアドレスで受ける。一覧では空なら省く。UDP の返信の送信元は、`0.0.0.0` / `::` で待ち受けていてもクライアントが送った宛先のアドレスになるので、アドレスを複数持つホストで返信元を固定するためにアドレスを並べる必要はない（v0.3.10 から） |
| `listen_freebind` | bool | | `true` で、待ち受けるアドレス（`listen_addr`・`extra_listen_addrs`）がまだホストになくても待ち受ける（`IP_FREEBIND` / `IPV6_FREEBIND`。v0.4.3、`features.listen_freebind`）。下の「まだホストにないアドレスで待ち受ける」。既定 `false`。PATCH では変えられない（違う値は `unsupported`）。一覧では `true` のときだけ出す |
| `listen_port` | 1–65535 | ○ | |
| `remote_addr` | string | ○ | IP アドレスまたはホスト名。ホスト名は 30 秒ごとに再解決する。`http` のルールでは書かない（転送先は `http.services`。一覧では `""` / `0`）。`targets` を使うときも書かない（一覧では `targets` の先頭が入る） |
| `remote_port` | 1–65535 | ○ | `http` のルール・`targets` を使うルールでは書かない |
| `targets` | object の配列 | | 宛先を複数にする（v0.3.3、`remote_addr` / `remote_port` の代わり。どちらか一方）。`{"addr", "port", "weight"?, "backup"?}`：`addr` は IP かホスト名（それぞれ再解決する）、`weight` は 1 以上（既定 1）、`backup: true` はほかの宛先がすべて down のときだけ使う（全部を backup にはできない）。最大 64 件。ポート範囲では各宛先の `port` も範囲の分ずれる。下の「複数の宛先」 |
| `balance` | `"round_robin"` \| `"least_conn"` \| `"failover"` | | `targets` の振り分け方。既定 `round_robin`。一覧では `targets` があるときだけ出す |
| `health_check` | object | | 宛先の生死を TCP の接続で確かめる（v0.3.3）。`{"interval"?, "timeout"?, "port"?}`：`interval` 既定 `10s`、`timeout` 既定 `3s`、`port` は各宛先のポートの代わりに接続するポート（UDP のルールでは必須）。`remote_addr` だけのルールでも使える。`http` のルールでは使えない（`http.services.<名前>.health_check`） |
| `connect_timeout` | string | | 宛先への TCP の接続にかけてよい時間（`100ms`〜`10m`。v0.4.3、`features.connect_timeout`）。過ぎたら失敗として数え（`outlier_detection` の `connect`）、次の宛先で接続し直す。宛先が 1 つならクライアントの接続を閉じる。省くとほかに宛先があれば 5 秒、なければ 30 秒（v0.4.20 から。前は OS の既定で、Linux は約 2 分）。`tcp` のルールだけ（`udp` と `http` のルールは `invalid`。`http` は `http.services.<名前>.timeouts.connect`）。`tls.routes` の宛先にも効く。PATCH で付けると置き換え（`0s` で外す、省けば今のまま）、次の接続から効く |
| `idle_timeout` | string | | 中継している接続が、どちらの向きにも何も運ばないままでいてよい時間（v0.4.20、#353、`features.tcp_idle_timeout`）。過ぎたら両側をリセットして閉じる（`conn.close` の `reason: idle_timeout`）。相手が読まずに書けないままの接続も同じ。数えるのは接続のバイトだけで、TCP の keepalive のプローブは数えない。省くと `1h`、`0s` で上限なし、ほかは `1s` 以上。`tcp` のルールだけ（`udp` は `udp_idle_secs`、`http` のルールは `invalid` で `global.http.timeouts`）。PATCH で付けると置き換え（`0s` で上限なし、省けば今のまま）、次の接続から効く。表示は付けたときだけ |
| `half_close_timeout` | string | | 片側が送り終えた（半分閉じた）後、残りの向きが何も運ばないままでいてよい時間（v0.4.20、#353、`features.tcp_idle_timeout`）。過ぎたら両側をリセットして閉じる（`reason: half_close_timeout`）。`idle_timeout` が短ければそちら。省くと `1m`、`0s` でなし（`idle_timeout` だけ）、ほかは `1s` 以上。形・PATCH・表示は `idle_timeout` と同じ |
| `source_ip` | `"proxy"` \| `"proxy_v1"` \| `"proxy_v2"` \| `"transparent"` | | 既定は `"proxy"`（送信元 IP を引き渡さない）。`proxy_v1` は TCP でのみ使える。`proxy_v2` は UDP でも使え、転送先へのデータグラムごとに PROXY v2（DGRAM）のヘッダを付ける（応答にはヘッダがない。宛先アドレスはクライアントが送った宛先のアドレス。`0.0.0.0` / `::` で待ち受けていても、受けたアドレスになる）。UDP の `proxy_v2` と `tls.upstream.tls`（転送先への DTLS）は組み合わせられない（`unsupported`）。`transparent` は `GET /capabilities` の `transparent`（IPv4）/ `transparent_ipv6`（IPv6 の待ち受け）が true のときだけ指定できる。クライアントと転送先は同じアドレスファミリーであること（docs/TRANSPARENT.md） 。説明と転送先の設定の例は docs/SOURCE-IP.md。TLS を終端しない `tls.routes[]` には route ごとの `source_ip` も書ける（下の「`tls.routes[]` の `source_ip`」） |
| `udp_idle_secs` | 1–86400 | | UDP セッションを無通信で破棄するまでの秒数。既定は 30。確立していない（転送先の返事とクライアントの 2 つ目のデータグラムのない）セッションは 5 秒（下の「UDP の送信元の偽装への備え」）。TCP では無視する |
| `listen_port_end` | 1–65535 | | ポート範囲の終わり（`listen_port` 以上）。`listen_port..listen_port_end` の各ポートを、`remote_port` から順に同じ数だけずらした転送先へ送る。上限は `GET /capabilities` の `max_range_ports`（既定 20000） |
| `tls` | object | | TLS（tcp）/ DTLS（udp）の扱い。省略すると `{"mode": "passthrough"}`。下の「TLS」を参照 |
| `starttls` | `"smtp"` \| `"imap"` \| `"pop3"` | | STARTTLS の手前の平文のやり取りに rproxy が答え、TLS を終端する。`tls.mode` が `terminate` の tcp ルールでのみ使える |
| `starttls_required` | bool | | 既定 `true`。`false` にすると、SMTP で STARTTLS をしないクライアントも平文のまま通す（IMAP / POP3 では常に必須として扱う）。`starttls` なしで `false` を指定すると `invalid` |
| `allow_from` | string の配列 | | 接続を受け付ける送信元。CIDR（`172.16.0.0/16`、`fd00::/8`）または単一の IP。省略または空ならすべて受け付ける。最大 64 件。範囲外からの TCP 接続は、TLS より前に切断する（`proxy_protocol` のルールでは、`from` の前段からの接続はヘッダを読んでから、ヘッダのクライアントで判定する）。UDP は範囲外の送信元のデータグラムを捨てる（セッションを作らない）。断った数は `stats.denied`（UDP はデータグラムごと）、ログは `conn.denied`（`reason: allow_from`。送信元ごとに続けて 20 行まで、その後は 1 秒に 1 行（UDP は v0.3.20 から。それより前の UDP は `debug` でだけ出ていた。TCP は v0.4.20 から）。多くの送信元からの大量の接続・データグラムに備えて、全体でも上限がある。`suppressed` はその前に省いた行の数。「ログの間引きと長さ」） |
| `proxy_protocol` | object | | 前段（ロードバランサ・別の rproxy・Kubernetes の Gateway など）が付ける PROXY protocol v1 / v2 のヘッダを読み、そのクライアントのアドレスを使う（v0.4.13、#296、`features.proxy_protocol_in`）。`{"from": [<CIDR>, ...], "required"?: bool}`：`from`（必須、空にできない。最大 64 件、`/0` は `invalid`）はヘッダを信じる TCP の接続元、`required`（既定 `true`）は `from` からの接続がヘッダを付けてこなければ断る。`from` の外からヘッダで始まる接続は断る。`udp` のルールでは v2 の DGRAM のヘッダをデータグラムごとに読んで外す（v0.4.16、#312、`features.proxy_protocol_in_udp`）。一覧では `required` も出す。PATCH で付けると置き換え（`{}` で外す、省けば今のまま）、次の接続（`udp` は次のデータグラム）から効く。下の「PROXY protocol を受け取る」 |
| `crowdsec` | bool | | 既定 `false`（v0.3.2）。`true` にすると、CrowdSec の判定（`global.crowdsec`、scope `Ip` / `Range`）に入っている送信元を、`allow_from` と同じく受け付けた直後（TLS より前。`proxy_protocol` ではヘッダのクライアントで判定）に切断する。UDP はそのデータグラムを捨てる（開いているセッションのものも）。LAPI から一度も判定を取れていない間は通す。`global.crowdsec` がないと `invalid`。`http` のルールでも使えるが、見るのは接続元の IP（前段のプロキシの後ろでは `crowdsec` ミドルウェアを使う）。一覧では `false` のとき省く。断った数は `stats.denied`、ログは `conn.denied`（`reason: crowdsec`。UDP は `allow_from` と同じく間引く） |

範囲ルールのキーは `listen_port`（範囲の先頭）。同じプロトコルで待ち受けアドレスとポートが重なるルールは作れない（`already_exists`）。

UDP のルールを `0.0.0.0` / `::` で待ち受けると、rproxy は受けたデータグラムの宛先アドレスを覚え（`IP_PKTINFO` / `IPV6_RECVPKTINFO`）、返信はそのアドレスから送る（v0.3.10 から。Linux）。アドレスを複数持つホストでも、クライアントは送った宛先から返信を受け取れる（IKE・WebRTC・QUIC・DTLS など、宛先と違うアドレスからの返信を捨てるクライアントのため）。同じクライアント（アドレスとポート）が別のアドレスに送ったものは別のセッションになり、それぞれのアドレスから返す。L4 の中継・DTLS の終端・UDP のサーバ名での振り分け・HTTP/3 のどれも同じ。`conn.open` の `listen` と PROXY v2 のヘッダの宛先も受けたアドレスになる。

### 複数の宛先（`targets`、v0.3.3）

```json
{
  "protocol": "tcp", "listen_addr": "0.0.0.0", "listen_port": 5432,
  "targets": [
    {"addr": "10.0.0.11", "port": 5432, "weight": 2},
    {"addr": "10.0.0.12", "port": 5432},
    {"addr": "db-backup.internal", "port": 5432, "backup": true}
  ],
  "balance": "least_conn",
  "health_check": {"interval": "10s", "timeout": "3s"}
}
```

- 新しい接続（TCP）・新しいセッション（UDP）ごとに宛先を選ぶ。
  - `round_robin`：`weight` の比率で順に回す。
  - `least_conn`：いま開いている接続（UDP はセッション）の数 ÷ `weight` が一番小さい宛先。同じなら順に回す。
  - `failover`：`targets` の上から順に、up の最初の宛先だけを使う。上位が戻れば、新しい接続から戻る。
- up / down：`health_check` があれば、その結果（最初の確認までは up）。なくても、TCP の接続を断られた（または 5 秒以内に応答がない）宛先は、10 秒のあいだ down として飛ばし（外す）、同じ接続を次の宛先で接続し直す。UDP は、転送先から ICMP の到達不能が返った宛先を同じく外す。外す回数・時間・割合は v0.4 の `outlier_detection`（下の「v0.4 の設定」）で変えられる。
- 宛先ごとの上限 `max_connections`（v0.4.19）：いっぱいの宛先は down と同じく飛ばし、すべていっぱいなら断る（下の「宛先ごとの上限」）。
- `backup` の宛先は、ほかの宛先がすべて down のときだけ使う。すべて down なら、down の宛先も順に試す（接続を断らない）。
- UDP の既存のセッションは、自分の宛先が down になったら次の宛先へ移る（`conn.retarget`、`reason: target down`）。`failover` で上位が戻っても、既存のセッションはそのまま。
- 名前解決できない宛先があっても、ほかの宛先が解決できればルールは動く（解決できない宛先は後から再解決する）。すべて解決できなければ、これまでどおり `resolve_failed`。
- `tls.routes`（サーバ名ごとの転送先）は今までどおり route ごとに 1 つ。`targets` は一致しない名前（とサーバ名なし）の転送先。
- 状態が変わると `event: "target.down"`（`reason: health_check` / `outlier`、`error`。`outlier` は `cause`（`connect`・`refused`・`short_lived`）と `ejection_secs`・`ejections` も）/ `"target.up"`（`reason: health_check` / `outlier`）のログ。v0.3 までは接続の失敗が `reason: connect` で、外した時間が過ぎたときの `target.up` はなかった。ルールの `stats.targets` に宛先ごとの `[{"addr","port","backup"?,"up","connections","total_connections","resolved","ejected_until","ejections"}]`（`targets` が 2 つ以上か `health_check` があるときだけ。`ejected_until` は外している間だけ Unix 秒、ほかは null）、`/metrics` に `rproxy_target_up{protocol,listen,target}`（1 / 0）と `rproxy_target_connections{protocol,listen,target}`。
- 宛先がすべて down のときは、ルールの `all_targets_down` が `true`、`/metrics` の `rproxy_rule_all_targets_down{protocol,listen}` が 1（v0.3.20。`stats.targets` を出すルールだけ。ほかのルールでは `all_targets_down` はいつも `false`）。backup の宛先も含めて、どれも down のとき。
- 宛先・`balance`・`health_check` を変えると、宛先ごとの接続数と up / down は最初からになる（開いている接続はそのまま）。

### TLS

```json
{
  "mode": "terminate",
  "routes": [
    {"server_name": "imap.example.com", "remote_addr": "10.0.0.5", "remote_port": 143},
    {"server_name": "*.example.com", "remote_addr": "10.0.0.6", "remote_port": 8443}
  ],
  "certificates": [
    {"cert_file": "/etc/rproxy/certs/example.pem",
     "chain_file": "/etc/rproxy/certs/intermediates.pem",
     "key_file": "/etc/rproxy/certs/example.key"}
  ],
  "client_auth": {"mode": "required", "ca_file": "/etc/rproxy/clients-root.pem",
                  "chain_file": "/etc/rproxy/clients-intermediates.pem"},
  "alpn": ["h2", "http/1.1"],
  "upstream": {"tls": true, "server_name": "backend.internal", "ca_file": "/etc/rproxy/internal-ca.pem"}
}
```

| フィールド | 説明 |
|---|---|
| `mode` | `passthrough`（既定。暗号化されたまま流す）、`sni`（ClientHello のサーバ名で転送先を選び、復号しない。tcp は TLS、udp は DTLS と QUIC（HTTP/3 など）。下の「UDP のサーバ名での振り分け」）、`terminate`（rproxy で復号する。tcp は TLS、udp は DTLS） |
| `routes` | サーバ名ごとの転送先（`sni` と `terminate`）：`{"server_name" または "server_names", "remote_addr", "remote_port", "passthrough"?, "source_ip"?}`。範囲ルールでは、`remote_port` に範囲の長さを足して 65535 を超えないこと。一致しない名前はルールの `remote_addr` / `remote_port`（`targets`）へ。ポート範囲では、ここの `remote_port` も同じだけずれる。<br>名前の書き方：`mail.example.com`（完全一致）、`*.example.com`（1 階層だけ）、`**.example.com`（1 階層以上、何階層でも。`example.com` 自体には一致しない）。`server_names` で 1 つの route に名前を複数書ける（`server_name` とどちらか一方）。複数の route に一致するときは、完全一致 → `*.` → `**.`（接尾辞が長い方）→ 書いた順。<br>`passthrough: true`（`terminate` だけ）：その名前の接続は終端せず、ClientHello ごと転送先へそのまま流す（`sni` と同じ。証明書は転送先が持つ）。`allow_from`・ルールの `crowdsec`・`source_ip`・統計は効く（`source_ip` は route ごとにも書ける。v0.4.13、下の「`tls.routes[]` の `source_ip`」）。`starttls` とは組み合わせられない。HTTP/3（QUIC）では扱わない（その名前の QUIC の接続は閉じる） |
| `unmatched` | `default`（既定。どの `routes` にも一致しない名前・SNI なしは、ルールの `remote_addr` / `remote_port` へ）または `reject`（切断する。`terminate` ではハンドシェイクを完了せずに切る）。`sni`（tcp・udp）と tcp の `terminate` で、`routes` があるときだけ指定できる |
| `certificates` | `terminate` で必須。`cert_file` はサーバ証明書、`chain_file` は中間 CA の証明書（ルートは入れなくてよい）、`key_file` は秘密鍵。`cert_file` にチェーンを連結しても使える。証明書の順番は問わない（v0.4.24 から。下の「証明書のチェーンの順」）。読み込むときに、鍵と対になる証明書があることを確かめる。複数あれば SNI で選び、どれにも一致しなければ先頭を使う。DTLS の鍵は PKCS#8（`-----BEGIN PRIVATE KEY-----`）の ECDSA P-256・ECDSA P-384（v0.4.24、#432）・Ed25519 に限る。RSA の鍵は DTLS では使えず、ルールを作るときに `tls_config` で断る（v0.4.24、#433。前は作れたがハンドシェイクが必ず失敗した）。TCP の TLS では RSA の鍵も使える |
| `client_auth` | クライアント証明書の検証（mTLS）。`mode` は `none`（既定）/ `optional`（送られてきたら検証する）/ `required` / `optional_no_verify`（#238。下の「証明書を確かめない `optional_no_verify`」）。`optional` と `required` では `ca_file` が必須。`ca_file` はルート CA（信頼の起点）。`chain_file` はクライアント証明書の中間 CA で、中間 CA を送ってこないクライアントのために、検証の途中経路を補う（信頼の起点にはしない）。TLS と DTLS で同じ規則で検証する |
| `alpn` | `terminate` でクライアントに提示する ALPN（tcp のみ） |
| `upstream` | `terminate` の転送先側。`tls: true` で再暗号化する（tcp は TLS、udp は DTLS）。`server_name`（既定は転送先のホスト名）、`ca_file`（既定は Mozilla のルート証明書）、`insecure_skip_verify`（検証しない。テスト用）、`cert_file` / `chain_file` / `key_file`（転送先へのクライアント証明書と、その中間 CA）、`key_exchange`（v0.4.25、#439。転送先へ出す鍵交換：`post_quantum`（X25519MLKEM768 を先に）か `classic`（X25519・P-256・P-384 だけ。大きな ClientHello を扱えない古い転送先・ロードバランサ・TLS を検査する機器のため）。省略は `global.tls_client.key_exchange`。DTLS（dtls13）にも効く（v0.5.2 は `dtls_engine: dtls13` のときだけ）。下の「鍵交換」）、`dtls_engine`（v0.5.2。udp の転送先への DTLS の実装：`dtls13`。v0.5.3 から省略も `dtls13`（v0.5.2 は `webrtc` が既定）、`webrtc` は非推奨で dtls13 で動く。下の「転送先への DTLS の実装」） |
| `dtls_engine` | udp の `terminate`（DTLS の終端）の実装（v0.5.0、#442、`features.dtls_engines`）：`dtls13`（既定。DTLS 1.3 と 1.2、X25519MLKEM768、状態を持たない cookie）。省略すると `dtls13`（`features.dtls_engine_default`）。`webrtc`（webrtc-rs の `dtls` クレート、DTLS 1.2。v0.4 までの動き）は v0.5.3 で実装を外し、非推奨の値として読めるが dtls13 で動く（`features.dtls_engines_deprecated`、警告 `rule.deprecated`。下の「webrtc の実装を外した（v0.5.3）」）。表示は書いたときだけ（`webrtc` も書いたとおり）で、書いていないルールは既定に従う。tcp のルール・`sni`・`passthrough` には書けない（`tls_config`）。下の「DTLS の実装（`dtls_engine`）」 |

### 証明書のチェーンの順（v0.4.24）

送る証明書のチェーン（`tls.certificates[]` の `cert_file`・`chain_file`、`tls.upstream` とサービスの `tls` の `cert_file`・`chain_file`、`PUT /certs/{name}` の `cert`・`chain`、制御 API の `--tls-cert`）は、PEM の中の順番を問わない。rproxy が読み込むときに並べ直す。

- サーバ（クライアント）証明書は、秘密鍵と公開鍵が一致する、CA でない証明書。同じ鍵の証明書が複数あれば（更新した証明書を古いものと並べて置いたとき）、今有効なもののうち期限（notAfter）がいちばん遅いもの、有効なものがなければ期限がいちばん遅いもの。ほかの同じ鍵の証明書は送らず、警告で知らせる。
- **すでに正しい順なら、そのまま送る**（バイト列も同じ、何も外さない）。正しい順とは、サーバ証明書が先頭で、どの証明書も issuer が次の証明書の subject と同じこと（v0.4.23 までが求めた順）。署名を確かめられない鍵（2048 ビット未満・8192 ビットを超える RSA）の中間 CA、クロス署名や 2 つの経路を書いたチェーンも、この順に書いてあれば書いたとおりに送る。
- 正しい順でなければ、サーバ証明書から発行者を順にたどる：発行者の subject が証明書の issuer と同じ、authority key identifier と subject key identifier が両方あれば同じ。そのうち署名が発行者の鍵で確かめられるもの、次に署名を確かめられない（アルゴリズムの）もの、どれも署名が合わなければ名前の合う最初のもの（並べ方を決めるだけで、信頼するかはクライアントが決める）。同じ順位ならファイルの前にあるもの。自己署名のルートで終わる（入れてあれば最後に送る。入れなければ送らない）。自己発行（subject と issuer が同じ）でも自分の鍵で署名していない証明書はルートとみなさず、その発行者をたどる。
- 経路につながる証明書（経路の証明書と同じ subject の別の版、たとえばクロス署名されたルート。経路やそれにつながる証明書を発行した・それに発行された証明書）は、経路の後に、ファイルの順で送る。外すのは関係のない証明書だけ。同じ証明書が 2 回あれば 1 つにする。
- 外したものはログの `cert.chain`（警告）、`PUT /certs` は応答の `warnings` で知らせる（名前は最初の 8 つと残りの数。名前の中の制御文字はエスケープする）。`PUT /certs` が保存するのは並べ直したチェーン。
- **誤りにするもの**（ルールは `400 tls_config`、`PUT /certs` は `400 invalid`。制御 API の `--tls-cert` は 2 つ目だけ）：
  - サーバ証明書の発行者がファイルにも、自己署名でもなく、ほかの証明書がどれも関係ない（チェーンのファイルに別の CA を付けた）：`the chain does not hold the issuer of the certificate (...)`。サーバ証明書だけのファイルは今までどおりよい。制御 API の証明書は誤りにせず、ファイルのまま使って警告する。
  - 重複を除いて 64 を超える証明書：`... a chain may hold at most 64`。
  - 鍵と対になる証明書がない：今までどおり `... does not belong to ...`。
  - 制御 API の証明書のファイルに読めない証明書があれば、今までどおりファイルのまま使って警告する。
- ACME の証明書（CA が並べたもの）も同じで、正しい順なので書いたとおりに送る。
- 期限（`cert_status`・`cert.expiring`・`rproxy_cert_expiry_seconds`）・名前（SNI の選択）・`PUT /certs` の `fingerprint_sha256` はサーバ証明書（並べ直した後の先頭）で見る。期限は今までどおり送るチェーンの中でいちばん早いもの（外した証明書は数えない）。
- 信頼の起点のファイル（`client_auth.ca_file`・`tls.upstream.ca_file`・サービスの `ca_file`・`--tls-client-ca`）は前から順番を問わない：中の証明書をすべて信頼の起点にする。中間 CA を入れると、その中間 CA も起点になる（ルートまでたどらずに、その中間 CA が発行した証明書を信頼する）。今までと同じ扱いで、変えていない。中間 CA を起点にしたくなければ、`client_auth.chain_file`（検証の途中経路を補うだけで、起点にしない。順番は問わない）に入れる。

### 証明書を確かめない `optional_no_verify`（#238）

`tls.client_auth.mode: optional_no_verify` は、クライアント証明書を求めるが、送られなくても、検証に通らなくても接続を受ける（Gateway API の `AllowInsecureFallback`）。`tcp` の `terminate`（`http` のルールと HTTP/3 を含む）と `udp` の DTLS の終端で使える。`GET /capabilities` の `features.client_auth_modes` に `optional_no_verify` があれば使える。

`udp` の DTLS の終端は v0.5.3 から dtls13 だけで動く（次の「DTLS の実装（`dtls_engine`）」）。v0.5.2 までの `webrtc` の実装（webrtc-rs の `dtls` 0.17）は、断片に分かれた ClientHello と拡張の欄が途中で切れた ClientHello を捨て（ライブラリが panic するため、#287）、新しい送信元の ClientHello ごとにセッションを作って 5 秒のうちに cookie を持つ ClientHello が戻らなければ終えていた（#354）。dtls13 は断片の ClientHello を受け、cookie が戻るまで何も覚えない。

### DTLS の実装（`dtls_engine`）

v0.5.0 から、udp の DTLS の終端は既定で [dtls13](https://github.com/max3584/dtls13)（DTLS 1.3（RFC 9147）と 1.2（RFC 6347）の sans-I/O の実装。MIT）で動く（`tls.dtls_engine` を省略、または `dtls13`）。v0.5.0〜v0.5.2 は v0.4 までの webrtc-rs の `dtls` クレート（DTLS 1.2）を `tls.dtls_engine: webrtc` と書いたときに使えたが、v0.5.3 でその実装を外した（`webrtc` は非推奨の値として読み、dtls13 で動く。下の「webrtc の実装を外した（v0.5.3）」）。`tls.dtls_engine` も v0.5.0 で足した項目（v0.4 の版は知らない）。`GET /capabilities` の `features.dtls_engines` が選べる値（v0.5.3 から `["dtls13"]`）、`features.dtls_engine_default` が省略したときの値（`dtls13`）、`features.dtls_engines_deprecated` が読めるが非推奨の値（v0.5.3 から `["webrtc"]`）。

**v0.4 から v0.5.0 に上げるとき**：マイナーの更新なので、動いたままの引き継ぎ（`handoff`）はできず、再起動になる（つながっている接続・セッションは切れる）。.deb の更新は major.minor が違うので `postinst` が restart する。コンテナの自動更新（`rproxy-api launch`）は同じ X.Y の中だけを追うので、v0.4.x から v0.5.0 へは勝手に上がらない（イメージを v0.5 にする）。v0.5 に上げた後の自動の戻し（`RPROXY_UPDATE_HEALTHY`）も v0.5 の中だけ。

`dtls_engine` を書いていない udp の `terminate` のルール（API で作って DB に保存したもの、設定ファイルの固定ルール）は、更新の後 `dtls13` で動く。ルールの表示（`GET /rules`）は変わらない（書いていない項目は出さない）。v0.5.0〜v0.5.2 では `dtls_engine: webrtc` と書けば今までの動き（DTLS 1.2 だけ）を続けられたが、v0.5.3 からは `webrtc` も dtls13 で動く（DTLS 1.2 のクライアントはそのまま通る）。

v0.4.x に戻すときは、`dtls_engine` を書いたルールが読めない（v0.4 は知らない項目を誤りにする：DB の行は読み飛ばされて（ログ `restore.skip`）ルールが出てこず、設定ファイルは起動・読み直しの誤り）ので、戻す前に外す。戻すのも再起動（引き継ぎはマイナーをまたげない）

v0.4 まで（と v0.5.2 までの `webrtc`）の webrtc-rs の実装と比べて `dtls13` で変わること（更新した後に見えること）：

- **DTLS 1.3 と 1.2**：クライアントが両方を出せば 1.3。鍵交換はハイブリッドの X25519MLKEM768（耐量子）を先に、X25519・P-256・P-384 も（クライアントが X25519MLKEM768 を出さなければ古典的な鍵交換）。暗号スイートは AES-128-GCM・AES-256-GCM・ChaCha20-Poly1305。これらの細かい設定は出さず、dtls13 の既定に従う
- **状態を持たない cookie（#383）**：cookie のない ClientHello には、クライアントのアドレスとポートに結びつけた cookie の HelloRetryRequest（DTLS 1.3）か HelloVerifyRequest（DTLS 1.2）で答え、何も覚えない（セッション・ルールの上限の枠・ファイルの数を使わない。答えは ClientHello の 3 倍まで）。正しい cookie を持つ ClientHello が戻って初めて、ほかのセッションと同じ上限・`limits`・ファイルの数の枠（確立していないセッションとして上限で終える対象）を通し、通ったものだけセッションを作る。鍵交換・署名（公開鍵の処理）は通った後にセッションの中で行うので、断られたクライアントが cookie つきの ClientHello を何度送り直しても、その処理は走らない（数えるのは今までどおり `stats.limited`）。cookie はいつも求める。偽った送信元はセッションを作れないので、webrtc-rs の実装の 5 秒の待ちと「名前を読む」枠は使わない。cookie の鍵の種はプロセスごとで、再起動・引き継ぎ（`handoff`）をまたぐと前の cookie は通らない：DTLS 1.2 のクライアントにはもう一度 HelloVerifyRequest を送るが、DTLS 1.3 のクライアントの無効な cookie には致命的な `illegal_parameter` の alert で答え（RFC 9147 §5.1）、そのハンドシェイクは失敗する（クライアントが新しいハンドシェイクを始める）
- **同じアドレスからの新しいハンドシェイク**：セッションのあるアドレス（とポート）からの別の ClientHello（クライアントの再起動など）は cookie を求め、アドレスを証明してから前のセッションと入れ替える（RFC 9147 §5.11。cookie のない ClientHello では前のセッションを消さない）
- **断片に分かれた ClientHello** も受ける（X25519MLKEM768 の鍵を持つ ClientHello は 1 つのデータグラムに収まらないことがある）。断片を待つ間の記憶の上限は受け付け役ごとに `max(2 MiB ÷ ルールのポートの数, 128 KiB)` で、受け付け役は shard（`udp_shards`）とポートごとに 1 つ（最初の ClientHello で作る）。ルールの最悪の量は `shard の数 × ポートの数 × max(2 MiB ÷ ポートの数, 128 KiB)`：1 ポートで `udp_shards: 1` なら 2 MiB、`udp_shards: 64` なら 128 MiB、1000 ポートの範囲で約 125 MiB、20,000 ポートの範囲で約 2.5 GiB（どれも shard の数を掛ける）。ルールが増えれば足し算になる。cookie を確かめる前の記憶なので、送信元を偽ったデータグラムでも埋められる（メモリの見積もりと `udp_shards`・範囲の大きさの決め方に入れる）。設定には出さない。待つのは新しい断片がないまま 5 秒（最初の断片から 20 秒）までで、過ぎたものは受信のループが 1 秒ごとに捨てて記憶を返す（v0.5.1 から。v0.5.0 は次の ClientHello が来たときにしか捨てず、大量の断片の後に ClientHello が来なければ上限までの記憶が残った）
- **鍵**：今までと同じ（PKCS#8 の ECDSA P-256・P-384・Ed25519。RSA・P-521 は `tls_config`）。SNI で証明書を選び（`tcp` と同じ。一致しなければすべてから、クライアントに合うもの）、`client_auth` は TLS と同じ検証（`ca_file`・`chain_file`）をハンドシェイクの中と後で行う
- **時間**：ハンドシェイクは 10 秒まで。ハンドシェイクの後は `udp_idle_secs`（データが両方向とも流れない時間）で終え、クライアントに close_notify を送る（webrtc-rs の実装と同じ）。転送先からのデータグラムは DTLS の 1 レコードに入る大きさ（クライアントの `record_size_limit`、なければ 16 KiB。DTLS 1.3 でクライアントが `record_size_limit` を送らないときは 16 KiB − 1）まで 1 つのデータグラムでクライアントへ送り（ハンドシェイクの MTU では切らない。経路が運べなければ IP が分ける）、それより大きいものは捨てる（`stats.dropped`）。送るための記憶はセッションごとに約 16 KiB。ハンドシェイクの後、転送先につながるまで（`upstream.tls` なら最大 10 秒）にクライアントが送ったデータはセッションに置き、つながったら送る。置くのは 2 MiB まで（セッションのキューと同じ）で、超えた分は捨てる（`stats.dropped`。v0.5.1 から。v0.5.0 は上限がなかった）
- **ログ**：`conn.open` に `dtls_engine: "dtls13"`・`dtls_version`（`1.3` / `1.2`）・`dtls_group`（鍵交換。`X25519MLKEM768` など）、`conn.close`・`tls.error` に `dtls_engine`。cookie を求める答えはログに出さない（`debug` の `udp.drop` は捨てたものだけ）
- **ハンドシェイクの大きさと往復**：X25519MLKEM768 の鍵の共有はクライアントが約 1.2 KB（1216 バイト）、rproxy の ServerHello が 1120 バイトで、ClientHello は 1 つのデータグラムに収まらず断片になることがある。cookie はいつも求めるので、DTLS 1.3 でも HelloRetryRequest の往復が毎回 1 つ入る（DTLS 1.2 の HelloVerifyRequest と同じ数）。大きな UDP や IP の断片を落とす経路・ファイアウォールでは、X25519MLKEM768 を出すクライアントのハンドシェイクが通らないことがある（そのクライアントで古典的な鍵交換にすれば通る）
- **クライアント証明書の CA の名前**：`client_auth` のあるルールは CertificateRequest に `ca_file` のルートの subject を入れる（`tcp` の TLS と同じ。webrtc-rs の実装は空だった）。クライアントが送る証明書を選ぶ手がかりになる。`ca_file` の CA が多いと CertificateRequest が大きくなる
- **OpenSSL のクライアント（4.1 の `s_client -dtls1_3` など）で知られていること**：(1) 相手が `record_size_limit` を送らない DTLS 1.3 で 16 KiB ちょうどのレコードを OpenSSL が断る（openssl/openssl#34268、修正の PR は 2026-12 時点で未マージ）。rproxy は上のとおりそのときの上限を 16 KiB − 1 にしているので、転送先からの 16 KiB ちょうどのデータグラムは捨てる（`stats.dropped`）。(2) HelloRetryRequest の後の ServerHello のデータグラムが失われ、同じ flight の後ろが先に届くと、ブロックするソケットで `SSL_MODE_AUTO_RETRY` を使わない OpenSSL 4.1.1 のクライアント（`s_client` など）は、サーバの ACK が届いたところで `SSL_read()` の中でハンドシェイクを終え、そのままアプリケーションデータを待って呼び出し元に戻らない（openssl/openssl#34329。OpenSSL の保守者の調べ、2026-12-11。サーバの再送や flight の詰め方の問題ではなく、`-nbio` では起きない）。ACK の後に NewSessionTicket が届くと OpenSSL は呼び出し元に戻るので止まらない。dtls13 は既定で空の NewSessionTicket（有効期間 0、再開には使えない）を送り、rproxy はそのままにしているので通る（クライアントにはチケットが届くが、セッションの再開はしない）
- 転送先への DTLS（`upstream.tls`）は v0.5.2 で dtls13 のクライアントを選べるようになり（`upstream.dtls_engine: dtls13`）、v0.5.3 から既定も dtls13（下の「転送先への DTLS の実装」）

#### webrtc の実装を外した（v0.5.3）

v0.5.3 で webrtc-rs の `dtls` クレート（取り込んで手を入れた `vendor/dtls`）を外し、DTLS は終端も転送先への再暗号化も dtls13 だけになった（オーナーの決定、2026-12-13：DTLS の実装を 1 つにして試験と保守を絞り、取り込んだクレートの手当てとそれに付いてきた依存の勧告の例外をなくす。dtls13 にクライアントができたので（v0.5.2）、`webrtc` を残す理由がなくなった。dtls13 への切り替えは v0.5.x のパッチでまとめて出す）。

- **今の設定はそのまま読める**：`tls.dtls_engine: webrtc`・`tls.upstream.dtls_engine: webrtc` は、設定ファイル・DB の行（`rproxy_rules`・ルールの組）・引き継ぎの状態・API（`POST` / `PATCH` / 組の `PUT`）のどれでも誤りにならず、表示（`GET /rules`）も書いたとおり `webrtc` のまま（UI・rproxy-gateway が書いたものと比べても差分にならない）。動くのは dtls13（`conn.open` の `dtls_engine`・`upstream_dtls_engine` は `dtls13`）
- **警告**：そのルールが動き始めるたび（起動・作成・作り直し、`tls` を変える `PATCH`）に `warn` のログ `rule.deprecated`（`rule`、`field`：`tls.dtls_engine` / `tls.upstream.dtls_engine`、`value`：`webrtc`、`runs`：`dtls13`）を 1 行。`--check-config` と `--check` は項目ごとに警告（誤りではないので終了コードは 0）
- **`GET /capabilities`**：`features.dtls_engines`・`dtls_upstream_engines` は `["dtls13"]`（選べる値。`webrtc` は出さない）、`features.dtls_engines_deprecated` は `["webrtc"]`（読めるが非推奨で、既定の実装で動く値。v0.5.3 で足した）、`dtls_engine_default`・`dtls_upstream_engine_default` は `"dtls13"`。UI は選択肢に `webrtc` を出さず、すでに `webrtc` と書いたルールはその値のまま保てる
- **DTLS の終端**：`webrtc` と書いたルールも dtls13 で動く。DTLS 1.2 のクライアントはそのまま通り（cookie は HelloVerifyRequest）、DTLS 1.3 のクライアントも通るようになる。違いは上の「`dtls13` で変わること」。外すには `dtls_engine` を消す（または `dtls13` と書く）
- **転送先への DTLS（変更）**：`tls.upstream.dtls_engine` を省略したルールと `webrtc` と書いたルールは、v0.5.2 までの webrtc-rs のクライアント（DTLS 1.2、X25519・P-256・P-384）から dtls13 のクライアント（DTLS 1.3 と 1.2 を両方出し、鍵交換は `key_exchange` に従って既定で X25519MLKEM768 を先に）に変わる。DTLS 1.2 だけの転送先には 1.2 でつながる。X25519MLKEM768 の鍵を持つ ClientHello は 2 つのデータグラムに分かれるので、ClientHello を 1 つのデータグラムでしか受けない転送先（OpenSSL の `DTLSv1_listen`、`s_server -listen`、wolfSSL 5.9 のサーバなど）・大きな UDP を落とす経路では、`tls.upstream.key_exchange: classic`（または `global.tls_client.key_exchange: classic`）にする（ClientHello が 1 つのデータグラムに収まる）。転送先からは 1 つのデータグラムを 64 KiB まで読む（webrtc-rs は 8 KiB まで）
- **鍵と証明書の確かめ（変更）**：rproxy が出す証明書の鍵は今までと同じ（PKCS#8 の ECDSA P-256・P-384・Ed25519。RSA・P-521・PKCS#8 でない鍵は `tls_config`）。確かめるのが dtls13 の読み込み（鍵と証明書の組・鍵の種類・keyUsage・チェーンの長さ）になったので、v0.5.2 までは確かめていなかった次のものが新しく誤りになる：keyUsage に `digitalSignature` のない証明書、長すぎるチェーン。効くのは、`webrtc` と書いた終端のルールの `certificates`、`upstream.dtls_engine` を省略した（v0.5.2 では webrtc だった）・`webrtc` と書いたルールの `upstream.cert_file`（転送先へのクライアント証明書）。どれもルールの組み立ての誤り（`tls_config`）で、API の作成・`PATCH` は 400、設定ファイルのルールは起動・読み直しで `failed`（ログ `rule.failed`）、`--check-config` は誤り（`ExecReload` が先に `--check-config` を動かすので、`systemctl reload` が失敗する）、DB・引き継ぎから戻したルールは `failed`。転送先が出すサーバ証明書の keyUsage（`digitalSignature`）も、セッションごとのハンドシェイクで確かめる（合わなければそのセッションが `conn.error`）。上げる前に `--check-config` で確かめる
- **使えなくなる相手（変更）**：dtls13 は今の DTLS に要るものだけを持ち、古いものは持たない。webrtc-rs が受けていた次のものは、v0.5.3 に上げるとハンドシェイクが毎回失敗する（設定の誤りにはならず、ルールは動いたまま）：RSA の証明書（RSA の署名・ECDHE_RSA の暗号スイート）、CBC の暗号スイート（ECDHE_ECDSA の AES-CBC）だけの相手。当たるのは、転送先への DTLS（省略・`webrtc`）の転送先と、`webrtc` と書いた終端のルールに RSA のクライアント証明書・CBC だけで来るクライアント。対処は相手の証明書を ECDSA P-256・P-384・Ed25519 にし、AEAD（AES-GCM・ChaCha20-Poly1305）の暗号スイートを有効にすること（オーナーの方針として DTLS で RSA は使わない）。失敗したときのログ（転送先は `conn.error`、クライアントは `tls.error`）に、分かるかぎりの理由を `hint` で出す（相手が共通のものを見つけられなかった、相手の証明書が RSA、keyUsage が合わない、など。v0.5.3）。.deb の更新・コンテナの自動更新（`rproxy-api launch`）は同じマイナーの中で引き継いで入るので、リリースノートを読む前に v0.5.3 になることがある：転送先が RSA・CBC の DTLS なら、自動更新（`RPROXY_UPDATE=auto`）は先に `RPROXY_UPDATE_PIN=0.5.2` で留める（.deb は `apt-mark hold rproxy-api`）か、転送先の証明書を替えておく
- **戻すとき**：v0.5.2 に戻すと、`webrtc` と書いたルールは webrtc-rs の実装、省略した転送先への DTLS は webrtc に戻る（設定はそのまま読める）。引き継ぎ（`handoff`）は同じマイナーなので v0.5.2 とのあいだで双方向にできる（終端している DTLS のセッションは今までどおり close_notify で終わり、クライアントがつなぎ直す）

```json
"client_auth": {"mode": "optional_no_verify", "ca_file": "/etc/rproxy/clients-root.pem"}
```

- `ca_file` は省ける。あれば、送られた証明書をそれで確かめた結果（`SUCCESS` / `FAILED`）を下の形で知らせる。なければ送られた証明書はいつも `FAILED`。`chain_file` は `ca_file` があるときだけ。
- 証明書を送ったクライアントは、その鍵を持っていることだけは TLS のハンドシェイクで確かめる（署名）。チェーン・期限・CA は確かめない（rproxy は断らない）。
- 知らせ方：
  - `http` のルール（`client_auth` があるとき。どのモードでも）：転送先へ `X-Client-Verify: SUCCESS | FAILED | NONE`（nginx の `$ssl_client_verify` と同じ値）と、証明書があれば `X-Forwarded-Client-Cert: Hash=<SHA-256 の 16 進>;Subject="<RFC 4514 の subject>"`（Envoy の形。`Subject` は確かめられた証明書のときだけ）。`forward_auth` の問い合わせと `mirror` の写しにも同じ値を付ける。アクセスログに `client_cn`・`client_verify`。
  - **クライアントが送ってきた `X-Client-Verify`・`X-Forwarded-Client-Cert` は、どのルールでも（`client_auth` のない平文・HTTPS のルール、HTTP/1.1・HTTP/2・HTTP/3、Upgrade、`forward_auth`・`mirror` を含む）、ミドルウェアより前に必ず消す**（Envoy の SANITIZE と同じ。同じ HTTPRoute を mTLS の 443 と平文の 80 に付けても、80 から偽れない）。`mirror` の写しの `X-Forwarded-For`・`X-Real-IP`・`X-Forwarded-*` も、転送先へのリクエストと同じものにする。
  - L4 の終端：`conn.open` のログに `client_cn`・`client_verify`。`source_ip: proxy_v2` なら、PROXY v2 の SSL の TLV の `verify` が 0（確かめた、または証明書なし）か 1（確かめられなかった証明書）。確かめられなかった証明書の CN は TLV（`SSL_CN`）に入れない。
- **安全上の注意**：このモードは認証にならない。誰でも（証明書なし・偽の証明書で）接続できるので、許すかどうかは転送先が `X-Client-Verify`（または PROXY v2 の `verify`）を見て決めなければならない。転送先へは rproxy を通る経路だけにする（直接つながると、転送先はヘッダが rproxy のものか分からない）。Gateway API も試験や一時的な移行のためのものとしている。認証に使うなら `required`、使えるなら確かめる `optional`。

### 転送先への DTLS の実装（`upstream.dtls_engine`、v0.5.2）

udp の `terminate` で `upstream.tls: true`（転送先へ DTLS で再暗号化する）のとき、rproxy が DTLS のクライアントになる実装を `tls.upstream.dtls_engine` で書ける（v0.5.2、`features.dtls_upstream_engines`）。[dtls13](https://github.com/max3584/dtls13) のクライアントで、DTLS 1.3 と 1.2 を両方出す（転送先が 1.3 を話せば 1.3、1.2 だけなら 1.2）。**v0.5.3 から省略も `dtls13`**（`features.dtls_upstream_engine_default`。v0.5.2 は省略すると `webrtc`：webrtc-rs の `dtls`、DTLS 1.2）で、`webrtc` は非推奨の値として読み、dtls13 で動く（上の「webrtc の実装を外した（v0.5.3）」）。表示は書いたときだけ。終端の実装（`tls.dtls_engine`）とは別の項目。tcp のルール・`tls.routes[].upstream`・`upstream.tls` のないルールには書けない（`tls_config`）。v0.5.1 以前の版はこの項目を知らないので、戻す前に外す。

```yaml
tls:
  mode: terminate
  certificates: [{cert_file: /etc/rproxy/media.pem, key_file: /etc/rproxy/media.key}]
  upstream:
    tls: true
    dtls_engine: dtls13          # 省略も dtls13（v0.5.3 から。v0.5.2 は webrtc）
    server_name: media-back.internal
    ca_file: /etc/rproxy/back-ca.pem
```

dtls13 のクライアントは：

- **確かめ方**：項目は v0.5.2 までの `webrtc` と同じ。`server_name`（既定は転送先のホスト。DNS 名なら SNI にも送り、IP アドレスなら証明書の IP アドレスの名前と比べる）を `ca_file`（既定は Mozilla のルート）で、TCP の再暗号化と同じ検証（rustls）で確かめる。`insecure_skip_verify` はチェーン・名前・期限を確かめないが、転送先がその証明書の鍵を持つこと（署名）は確かめる
- **クライアント証明書**：`cert_file`・`key_file`（・`chain_file`）を、転送先が求めたときに出す。鍵は終端と同じく PKCS#8 の ECDSA P-256・P-384・Ed25519（RSA は `tls_config`）。転送先の証明書の鍵も同じ種類だけ
- **鍵交換**：`key_exchange`（省略は `global.tls_client.key_exchange`）に従う。`post_quantum` は X25519MLKEM768 を先に出し、X25519 の鍵も一緒に送る（ML-KEM のない転送先も往復が増えない）。`classic` は X25519・P-256・P-384 だけ。X25519MLKEM768 の鍵を持つ ClientHello は約 1.4 KB で、2 つのデータグラムに分かれる（ハンドシェイクの MTU は 1200 バイト）。ClientHello を 1 つのデータグラムでしか受けない転送先（OpenSSL の `DTLSv1_listen`、`s_server -listen`、wolfSSL 5.9 のサーバなど）・大きな UDP を落とす経路には `classic` を使う（v0.5.2 までの `webrtc` には `key_exchange` は効かず、いつも古典的な鍵交換だった）
- **時間**：ハンドシェイクは 10 秒まで（v0.5.2 までの `webrtc` と同じ）。その間もクライアントの側は動き、ルールの停止・引き継ぎではすぐ close_notify で終える。その後は `udp_idle_secs`。転送先が閉じたら（close_notify・失敗）セッションを終える
- **大きさ**：クライアントのデータグラムは 1 つのレコードで転送先へ送る（ハンドシェイクの MTU では切らない）。1 つのデータグラムで送れるのは、転送先が `record_size_limit` を送ればその値まで、送らなければ DTLS 1.3 で 16 KiB − 1（16,383 バイト）、DTLS 1.2 で 16 KiB（16,384 バイト）まで。超えたデータグラムはそのデータグラムだけ捨てて数え（`stats.dropped`、`debug` の `udp.send_error`）、セッションは続く。UDP の `source_ip: proxy_v2` は `upstream.tls` と組み合わせられない（`unsupported`）ので、PROXY のヘッダの分で減ることはない。ハンドシェイクの間もその後も、転送先からは 1 つのデータグラムを 64 KiB まで読む（v0.5.2 までの `webrtc` は 8 KiB まで）
- **ソケット**：セッションごとに 1 つ（v0.5.2 までの `webrtc` と同じ。`source_ip: transparent` も同じ）
- **ログ**：`conn.open` に `upstream_dtls_engine`（`dtls13`、平文の転送先なら空。v0.5.2 は `webrtc` もあった）・`upstream_dtls_version`（`1.3` / `1.2`）・`upstream_dtls_group`（鍵交換。`X25519MLKEM768` など）。終端の側の `dtls_engine`・`dtls_version`・`dtls_group` とは別

### UDP のサーバ名での振り分け（`tls.mode: sni`、v0.3.8）

udp のルールでも `tls.mode: sni` と `tls.routes` で、最初のデータグラムのサーバ名（SNI）から転送先を選べる。終端しないので rproxy に証明書は要らず、証明書は転送先が持つ。

- 読めるもの：
  - DTLS 1.2 / 1.3 の ClientHello（平文。断片に分かれていても、データグラムをまたいでもつなぎ合わせる）
  - QUIC v1（RFC 9000 / 9001）/ v2（RFC 9369）の Initial パケット（HTTP/3 など）。Initial の鍵はクライアントが選んだ接続 ID から誰でも計算できる（RFC 9001 §5.2）ので、ヘッダの保護と暗号を外して CRYPTO フレームから ClientHello を読む。ClientHello が複数の Initial にまたがっても（大きな鍵共有など）つなぎ合わせる
- 新しいクライアント（アドレスとポート）の最初のデータグラムを、名前が分かるまで持つ（最大 3 秒・16 データグラム・64 KiB）。名前が分かったら、持っていたデータグラムを順番どおり転送先へ送り、あとは今までの UDP と同じくそのクライアントのセッションとして中継する。名前が 1 つのデータグラムで分からず続きを待つセッションは 1 ポートあたり 4096 まで、そのうち 1 つの送信元のプレフィックス（IPv4 は /24、IPv6 は /48）が持てるのは 64 まで（#332。送信元は偽れるので、1 つの網からの洪水がほかの網のクライアントの枠を取らないように）。超えたらその網のいちばん古いものを、4096 がすべて埋まったら全体のいちばん古いものをあきらめて（そのセッションは終わり、持っていたデータグラムは捨てる。クライアントが再送する）新しいものに渡す。新しいセッションは断らないので、洪水を受けている網のクライアントも、次のデータグラムが届くまでにその網から 64 の新しいセッションが来なければ通る。どれも `stats.dropped` に数える。1 つのデータグラムで名前が分かる ClientHello（ふつうの場合）は枠を使わない
- つなぎ合わせる断片にも上限がある（#332）：1 つのセッションで ClientHello の断片（DTLS の断片・QUIC の CRYPTO フレーム。空のもの・同じものの再送も数える）は 512 まで、すき間の後の飛び飛びの部分は 1 つのメッセージで 128 まで、DTLS の 1 セッションで確保したメモリが 64 KiB を超えたら（ClientHello は 32 KiB まで。断片を受け取るごとに確かめるので、あきらめる前に一時的にもう 1 メッセージ分ほど増えることはある。持っているデータグラムの 64 KiB は別）あきらめる。これらを超えたら名前のないもの（下の `unmatched`）として扱う。持つのは受け取ったバイトだけで、断片が書く位置の分のメモリは取らない。断片が重なって中身が違うときは、先に届いたバイトを使う
- DTLS でも QUIC でもないデータグラム、SNI がないもの、どの route にも一致しない名前：`unmatched: default`（既定）ならルールの宛先（`remote_addr` / `targets`）、`reject` なら捨てる（`stats.denied`、`conn.denied` の `reason: unmatched`）
- 同じクライアントのソケットから、別の名前への新しい QUIC の接続（違う接続 ID の Initial）が来たら、名前を読み直し、違う名前ならセッションを作り直す（quinn などは 1 つのソケットから次の接続を始める）。同じ名前（Retry の後など）なら今の転送先のまま
- `allow_from`・ルールの `crowdsec` は名前を読む前に効く。`conn.open` のログに `sni`
- `routes` の `passthrough` は使えない（`sni` はすべて passthrough）。DTLS を終端する `terminate` の udp のルールは名前で振り分けない
- できないこと：
  - QUIC の接続の移動（クライアントのアドレスやポートが変わる）は追いかけない（移った先は新しいクライアントとして名前を読み直す。Initial でないので、ルールの宛先へ）
  - ECH（Encrypted Client Hello）を使う接続では、本当の名前は読めない（外側の public name で振り分ける）

`terminate` と `source_ip: "proxy_v2"` を組み合わせると、PROXY v2 ヘッダに TLS の情報を TLV で付ける。
- `PP2_TYPE_AUTHORITY`：SNI
- `PP2_TYPE_ALPN`：ALPN
- `PP2_TYPE_SSL`：TLS であること、クライアント証明書の有無、`PP2_SUBTYPE_SSL_VERSION`、クライアント証明書の CN（`PP2_SUBTYPE_SSL_CN`）

証明書ファイルは、ルールの作成・変更のときに読み込む。読み込んだ証明書は証明書の単位で共有する（同じファイルを使う複数のルールは同じものを使う）。そのあとは：
- `RPROXY_CERT_CHECK_SECS`（既定 60 秒、`0` で止める）ごとに、証明書ごとにファイル（証明書・鍵・中間 CA・CA）の大きさ・更新時刻・inode を確かめ、変わった証明書だけ読み直して、それを使うルールに反映する。certbot などでの上書きも、Kubernetes の Secret のようにシンボリックリンクを差し替える方式も検知する。制御 API の証明書（`RPROXY_TLS_CERT` / `RPROXY_TLS_KEY`）も同じ。
- 読み直せなかったとき（書き込み途中で鍵と証明書が合わないなど）は今の証明書のまま使い、次の確認でもう一度試す（`reload.tls` の警告はファイルの版ごとに 1 回）。
- SIGHUP を送ると、変わったかどうかにかかわらず全部の証明書をすぐに読み直す。

### 証明書の期限（#115）

証明書を読み込むとき（作成・変更・ファイルの変化・SIGHUP）と、`RPROXY_CERT_EXPIRY_CHECK_SECS`（既定 86400 秒 = 1 日、`0` で止める）ごとに、期限（notAfter）を確かめる。
- **サーバ証明書**（`tls.certificates`。中間 CA を含めて、どれか 1 枚でも切れていれば切れた扱い）：
  - 切れた証明書だけを外し、ほかの証明書で動き続ける。外した証明書の名前には、残りの先頭の証明書を返す（クライアントからは名前の不一致に見える。切れた証明書を返すことはない）。
  - すべて切れたら、ルールを `failed`（`error` は `certificate expired: ...`）にして待ち受けを閉じる。更新されたファイルを読み込めた時点（ファイルの変化・SIGHUP・PATCH）で、自動で `running` に戻る。
  - API で作成・変更するときに、すべて切れていれば `400 tls_config`（`certificate expired: ...`）で断る（作らない）。起動時（DB・設定ファイル）と読み直しのときは `failed` として登録する。
- **クライアント認証の CA・中間 CA、転送先向けの CA・証明書、制御 API の証明書**：ルールは止めない。表示・ログ・メトリクスで知らせるだけ。
- `passthrough` の route は対象外（証明書は転送先のもの）。
- 期限の `RPROXY_CERT_WARN_DAYS`（既定 14 日）前から `expiring`。状態が変わったときに 1 回だけ、ログ `cert.expiring`（警告）・`cert.expired`（エラー）・`cert.ok`（更新された）を出す。
- `/metrics` の `rproxy_cert_expiry_seconds{protocol,listen,role,file}`（制御 API の証明書は `{role="api",file}`）：期限までの秒数（切れたら負）。

証明書は ACME で rproxy に取らせることもできる（v0.3.21 から。`tls.certificates[]` に `{"acme": "<resolver>", "domains": [...]}`、設定ファイルの `global.acme`。取った証明書も同じ証明書のストアで読み込み、更新は上と同じく自動で反映される）。鍵は ECDSA P-256 で、`global.acme.key_type: p384` で P-384 にできる（v0.4.24、#432、`features.acme_key_type`。次の注文・更新から）。詳しくは docs/ACME.md。certbot・acme.sh・cert-manager などで取ったファイルを `cert_file` / `key_file` に指定するやり方もそのまま使える（certbot の http-01 は、80 番の `http` のルールで `/.well-known/acme-challenge/` を certbot の webroot / standalone のポートへ振り分ければよい。rproxy 自身が答えているトークンでなければルートに渡る）。

応答で返すルールには、次の稼働情報が加わる（`allow_from` は正規化した CIDR の形で返す。例：`10.0.0.5` → `10.0.0.5/32`）。

| フィールド | 説明 |
|---|---|
| `state` | `"running"` または `"failed"` |
| `error` | `failed` の理由。`running` なら `null` |
| `resolved` | 最後に名前解決できた転送先（`"ip:port"` の配列）。まだ解決できていなければ空 |
| `connections` | 現在の接続数（UDP はセッション数） |
| `stats` | ルールが開始してからの累計：`total_connections`、`rx_bytes`（クライアント → 転送先）、`tx_bytes`（転送先 → クライアント）、`tls_failures`（TLS / DTLS のハンドシェイクや STARTTLS の失敗） |
| `started_at` | 待ち受けを始めた時刻（Unix 秒）。`failed` のときは `null` |
| `all_targets_down` | 宛先がすべて down（v0.3.20。下の「複数の宛先」） |
| `down_services` | `http` のルールで、`health_check` のあるサービスのうち、up の転送先が 1 つもないものの名前（v0.3.20）。なければ省く |
| `cert_status` | `terminate` のルールが使う証明書の期限（下の「証明書の期限」）。証明書がなければ省く。各要素は `role`（`certificate` / `client_ca` / `client_chain` / `upstream_ca` / `upstream_certificate`）、`file`（証明書のファイル）、`not_after`（RFC 3339、UTC）、`days_left`（残りの日数。切れたら負）、`state`（`ok` / `expiring` / `expired`） |
| `acme` | ACME の証明書（`tls.certificates[].acme`）の状態。なければ省く。各要素は `resolver`、`domains`、`state`（`pending`：まだ取れていない（自己署名の仮の証明書を返す）／`valid`／`renewing`：更新の時期／`error`：最後の試みが失敗（取れていた証明書はそのまま使う））、`not_after`・`renew_at`（RFC 3339）、`next_attempt`（失敗や `rate_limit` で待っている次の時刻）、`error`、`ari`（CA の更新の窓 `start`・`end`。ARI、RFC 9773） |
| `origin` | `dynamic`（API で作ったルール、または DB から復元したルール）か `static`（固定ルール。下を参照） |

`stats` には `denied`（`allow_from` の範囲外、`crowdsec` の判定、または `unmatched: reject` で切断した接続の数）と、`dropped`（UDP で rproxy が転送できずに捨てたデータグラムの数：セッションの待ち行列があふれた、送信に失敗した、名前を読んでいるセッションが多すぎる。v0.3.9 から。カーネルのソケットの受信バッファがあふれて捨てたものは rproxy からは見えないので数えない）も含む。`GET /metrics` では `rproxy_udp_dropped_total{protocol,listen}`（UDP のルールだけ）。

#### データの完全性（L4）

- TCP：片方が閉じた（FIN）ときは、もう片方にも半分閉じた（FIN）として伝え、反対の向きはそのまま続ける。片方がリセット（RST）した、または書き込めなくなったときは、もう片方もリセットで切る（正常に終わったように見せない。`SO_LINGER` 0）。TLS を終端するルールでは、転送先がリセットしたらクライアントの TLS は close_notify なしで切れる。
- UDP：データグラムは 1 つずつそのまま、届いた順に転送する（まとめない・分けない・並べ替えない・重ねない）。rproxy が捨てたものは上の `dropped` に数える。
- tests/integrity.rs で、何十 MiB の擬似乱数のデータを流して SHA-256 を比べて確かめている（TCP の passthrough・terminate・`upstream.tls`・`proxy_v2`、UDP・DTLS、HTTP/1.1・HTTP/2・HTTP/3・WebSocket、`compress`・`buffering`・`retry`、転送先への接続の再利用）。`RPROXY_TEST_INTEGRITY_MB` で大きさを変えられ、CI（`.github/workflows/integrity.yml`）で毎週 512 MiB で動かす。
宛先が 2 つ以上か `health_check` のあるルールでは、`stats.targets` に宛先ごとの状態が入る（上の「複数の宛先」）。
`http` のルールでは、`stats.http` にリクエストの数も入る（ほかのルールでは省く）。

```json
"http": {"requests": 5, "by_status": {"2xx": 3, "4xx": 2},
         "routes": {"site": {"requests": 3, "by_status": {"2xx": 3}}, "(none)": {"requests": 1, "by_status": {"4xx": 1}}}}
```

`health_check` のあるサービスがあれば、`services` に転送先ごとの状態が入る（`{"app": [{"url": "http://10.0.0.20:80", "up": true}, ...]}`。`max_connections` の転送先（v0.4.19）は `max_connections`・`in_flight`・`full` も）。`rate_limit` / `in_flight` で断ったリクエストがあれば、`limited`（合計）とルートごとの `limited`（ミドルウェアの名前ごと）も入る。`crowdsec` で断ったリクエストは同じ形で `blocked` に入る（どちらも `by_status` の `4xx` にも数える）。`cache`（v0.4.19）のあるルールは `cache`（`hit`・`miss`・`stale`・`bypass`）も入る（「応答のキャッシュ」）。

- `by_status` は状態コードの百の位ごと（`1xx`〜`5xx`。0 件の区分は省く）。`routes` はルートの名前ごとで、どのルートにも一致しなかったリクエストは `(none)`。
- 応答の本文を送り終えた（またはクライアントが切断した）ときに数える。

## 設定ファイル（固定ルール）

`RPROXY_CONFIG`（`--config`）に設定ファイル（またはそのディレクトリ）を指定すると、起動時にそのルールを開始し、ファイルが変わると再起動なしで反映する。0.2 の `RPROXY_STATIC_RULES`（`--static-rules`）も同じ意味で使える（両方は指定できない）。

- 形式は拡張子で決まる: `.yaml` / `.yml` は YAML（コメント、アンカー `&name` / `*name` が使える）、それ以外は JSON。YAML と JSON は同じ形で、同じ意味になる。
- 中身は次のどちらか。
  - `{"version": 1, "global": {...}, "rules": [...]}`（v0.3）
  - ルールの配列（0.2 の形）
- `rules` の各要素は `POST /rules` の本文と同じ形。
- `global` はプロセス全体の設定（`trusted_proxies`、`access_log`、`acme`、`crowdsec`。docs/DESIGN-v0.3.md の 2.）。
  - `acme`: ACME のアカウント・DNS のプロバイダ・resolver・許可する名前（docs/ACME.md）。秘密はファイルで指し、API からは触れない。
  - `files`（v0.4）：`{"owner_check": "strict" | "off", "trusted_dirs": ["/var/run/rproxy-gateway/certs"]}`（既定 `strict`、`trusted_dirs` なし）。`trusted_dirs`（なければ環境変数 `RPROXY_FILES_TRUSTED_DIRS`、`:` か `,` 区切り。両方あれば設定ファイル）の下にある（シンボリックリンクをたどった本当のパスで判断）ファイルは root のものでもよい（Kubernetes の Secret のボリューム）。絶対パスでなければ設定の誤り。ルールと `global` が指す証明書・鍵・秘密のファイルは、rproxy のユーザー（`rproxy-api`）のもので、グループ・ほかの人が書けず、鍵・秘密はほかの人が読めないものだけ使う（docs/PERMISSIONS.md の「ルールが指すファイルの所有者」）。`off` は root のファイルをそのまま使うときだけ（危険を承知で。起動時に `degraded`）。
  - `trusted_proxies`: CIDR の配列。`http` のルールで、接続元がこの範囲なら `X-Forwarded-For` を信用する（API で作ったルールにも効く）。
  - `crowdsec`: CrowdSec の bouncer（`crowdsec` ミドルウェアと、ルールの `crowdsec: true` が使う。書かずにそれらを使うと `invalid`、設定ファイルなら起動しない）。
    - `lapi_url`（例 `http://127.0.0.1:8080`）の `GET /v1/decisions/stream` を `update_interval`（既定 `10s`）ごとに呼び、判定を覚えておく（最初と、失敗した後は `startup=true` で全部を取り直す）。`X-Api-Key` は `api_key_file` の中身（`cscli bouncers add rproxy` で作ったキー。SIGHUP で読み直す）。
    - 使う判定は scope が `Ip` と `Range`、type が `ban` と `captcha`（captcha は出せないので ban として扱う）。ほかの scope（Country など）と type は使わない。
    - LAPI に届かないときは、それまでの判定を使い続け、間隔を倍々に延ばして（最大 5 分）取り直す（`crowdsec.error`。取得できたら `crowdsec.sync`）。一度も取得できていない間は、ミドルウェアの `on_error` に従う。
    - `appsec_url`（例 `http://127.0.0.1:7422`）: AppSec に問い合わせる（ミドルウェアの `appsec: true`。書かずに `appsec: true` を使うと `invalid`）。
    - `api_key_file` がないか空なら起動しない。読めない（権限）なら、読めるようになって SIGHUP するまで判定なしで動く（`part: global.crowdsec`）。
  - `access_log`: `http` のルールのアクセスログのファイル（JSON Lines。`RPROXY_LOG_FILE` と同じく日ごとに `<名前>.<日付>.<拡張子>` へローテーションし、`RPROXY_LOG_KEEP` 個残す）。省略するとアクセスログはメインのログ（`event: "http.access"`）に出す。ディレクトリがなければ起動しない。書き込めなければメインのログに出す（`part: global.access_log`）。
- ディレクトリを指定すると、その中の `*.yaml` / `*.yml` / `*.json` を名前の順に読み、1 つの設定としてまとめる（`.` で始まるものは読まない。Kubernetes の ConfigMap をそのままマウントできる）。
  - 各ファイルは上のどちらかの形。`rules` はつなげる。`global` を書けるのは 1 つのファイルだけ（2 つにあるとエラー）。
  - 同じキー（プロトコル・アドレス・ポート）のルールが 2 つあると、両方のファイル名と位置（`web.yaml rule #2` など）を示してエラーにする。
- DB からの復元より前に開始する。DB に接続できなくても動く。
- API からは変更・削除できない（`409 static`）。変えるときはファイルを書き換える。同じ待ち受けに http のルートや `tls.routes` の名前を API で足すときは、重ねる分（`/rules/{key}/overlay`、v0.4.23、下の「固定ルールの待ち受けに重ねる分」）を使う。
- **再起動なしの反映**：`RPROXY_CONFIG_CHECK_SECS`（既定 10 秒。`0` なら SIGHUP のときだけ）ごとに、ファイルの大きさ・更新時刻・inode（ディレクトリならファイルの増減も）を確かめ、変わっていれば読み直す。SIGHUP を送ると、変わっていなくても読み直す。結果をその場で知りたいときは `POST /config/reload`（下のエンドポイントの表）。シンボリックリンクの差し替え（ConfigMap の更新）も検知する。
  - 読み直した設定は、まず全体を検証する。誤りがあれば何も変えず、それまでのルールを使い続ける（`event: "config.error"`。同じ内容では 1 回だけ）。読めない（権限）ときも同じで、読めるようになるまで確認のたびに試す。
  - 正しければ差分だけを反映する（`event: "config.reload"`。`added`・`removed`・`changed`・`unchanged`・`failed` の件数）。
    - 増えたルールは開始し、なくなったルールは停止する（既存の接続は切る）。
    - 変わったルールは、PATCH で変えられる項目（転送先、`udp_idle_secs`、`tls`、`starttls`、`allow_from`、`http`）だけの違いなら、そのまま変える（既存の接続は切らない。TCP は新しい接続から）。ポート範囲・`source_ip` などが変わったときは、停止してから作り直す。
    - 変わっていないルールには触らない（接続も切らない）。
    - 同じキーのルールが API（DB）から作られていれば、そちらを残してファイルのルールを `rule.failed` としてログに出す。
  - **v0.4.19 から（#342）**：`global` のうちその場で変えられる項目（`trusted_proxies`・`access_log`・`crowdsec`・`http.timeouts`）は、読み直したときに入れ替える（新しいリクエスト・接続から。`config.global`。前は再起動まで効かなかった）。API で同じ項目に値を入れていても、ファイルに書いた値が勝つ（下の「global の設定の API」）。入れ替えるのはルールを確かめた後で、ルールの誤りでも live の項目の誤り（ない `access_log` のディレクトリ、読めない CrowdSec のキー）でも、何も変えずに読み直しを断る（**前は通っていた誤りで読み直しが止まるようになった**）。書けないアクセスログは主のログに出して試し直し、答えない LAPI の `crowdsec` は今のものを残し、ルールが使っている `crowdsec` をファイルから消したときは使うルールがなくなるまで残す（`config.global_in_use`）。
  - **v0.4.22 から（#345）**：`acme` も読み直しで入れ替える（注文中の仕事はあきらめて TXT を消す。ルールの ACME の証明書が使う resolver をファイルから消したときは使うルールがなくなるまで残す）。`geoip` も読み直しでデータベースを開き直して入れ替える（新しい接続・リクエストから。開けない・mmdb でないデータベースは読み直しを断る）。API のルールの `geoip` のリストが要るデータベースをファイルから外したときは、使うルールがなくなるまで残す（`config.global_in_use`）。
  - 起動のときだけ読む項目（`performance`・`files`・`tls_client`）の変更は再起動するまで効かない（起動時の値と違うと `config.reload` の警告と `GET /config` の `restart_needed` で知らせる）。
  - 状態は `GET /config` で見える：`{"configured":true,"path":"/etc/rproxy/conf.d","files":[...],"loaded_at":1790000000,"rules":5,"last_reload":{"added":1,"removed":0,"changed":1,"unchanged":3,"failed":0},"error":null,"restart_needed":[]}`（設定ファイルを使っていなければ `{"configured":false}`）。`error` は最新の版を反映できなかった理由（それまでの版が動いている）。
- 反映する前に確かめる：`rproxy-api --check-config [PATH]` が、起動時・再読み込みと同じ検証（書式、ルールの値、待ち受けの重なり・制御 API との重なり、証明書・鍵・CA のファイルと期限、`global`、ミドルウェアの秘密のファイル）をして、問題がなければ 0、誤りがあれば 1 で終わる（待ち受けも DB も開かない。`--check-config-format json` で `{"ok","path","files","rules","errors":[{"rule","message"}],"warnings":[...]}`）。名前解決はしない。パッケージのユニットの `ExecReload` は、先にこの確認をする（誤りがあれば reload は失敗し、SIGHUP を送らない）。
- 起動の設定をまとめて確かめる（v0.5.1）：`rproxy-api --check[=db,kernel]` は、`--check-config` の確認に加えて、すべての `RPROXY_*` と引数（値の形・組み合わせ・知らない名前）、トークンファイル（すべての誤りをトークンの名前と行で）、制御 API のソケットと TLS のファイル、ディレクトリ、ファイルの数を確かめる。待ち受けも DB も開かず（`=db` で DB につなぐ、`=kernel` で求めたカーネルの速い道を試す）、誤りがなければ 0、あれば 1。`--check-config-format json` で `{"ok","checked","errors":[{"option","entry","message"}],"warnings":[...],"notes":[...],"tokens":{"file","format","tokens","invalid"}|null,"config":<--check-config の JSON>|null,"kernel":<--check-kernel の JSON>|null}`（キーはいつもある。`entry` は場所がなければ null。引数の誤りで止まったら `checked: false`）。ユニットの `ExecReload` は今までどおり `--check-config`（README の「起動の設定をまとめて確かめる」）。
- 同じキーや重なるポートのルールを API や DB から作ろうとすると、`already_exists` になる。
- ファイルが存在しない、書式や形が不正（知らないキー、`version` が 1 以外、存在しない ACME の resolver の参照、`global.acme` の許可の外の名前、ない秘密のファイルなど）の場合は、rproxy は起動しない。読めない（権限）ときは、固定ルールなしで起動する。
- この版で動かせない機能（`GET /capabilities` の `features` が false）を使うルールは、`failed`（理由つき）として登録し、設定の内容は `GET /rules` で見える。名前解決や bind の失敗はほかのルールと同じ扱いになる。

例：ダッシュボード（Web UI）を `dashboard.proxy.home` だけで、社内から公開する。

```yaml
# /etc/rproxy/rproxy.yaml
version: 1
rules:
  - protocol: tcp
    listen_addr: 0.0.0.0
    listen_port: 443
    remote_addr: 127.0.0.1
    remote_port: 3001
    allow_from: [172.16.0.0/16]
    tls:
      mode: terminate
      certificates:
        - cert_file: /etc/rproxy/certs/dashboard.pem
          chain_file: /etc/rproxy/certs/intermediates.pem
          key_file: /etc/rproxy/certs/dashboard.key
      routes:
        - {server_name: dashboard.proxy.home, remote_addr: 127.0.0.1, remote_port: 3001}
      unmatched: reject
```

## v0.3 の設定（L7・ACME・TLS のオプション）

v0.3.0 で形を決め、中身は v0.3.x のパッチで順に使えるようにする（docs/RELEASING.md）。この版で動かせるかは `GET /capabilities` の `features` で分かる。動かせない設定を使うルールは、形を検証したうえで `400 unsupported` で断る（形が不正なら `400 invalid` / `tls_config`）。設計の全体と例は docs/DESIGN-v0.3.md。

| 項目 | 場所 | 形 | features |
|---|---|---|---|
| L7 のルーティング | ルールの `http` | `routes`（`name`、`match`、`priority`、`service` か `to`、`middlewares`）、`default`、`services`、`middlewares`、`http3` | `http`（v0.3.1 から）、`http3`（v0.3.2 から）、`middlewares` |
| サービス | `http.services.<名前>` | `servers`（`url`、`weight`）、`pass_host_header`、`timeouts`（`connect`、`response`）、`health_check`、`sticky`、`balance` | `http`。`health_check` / `sticky` / `balance` は `services` に含まれるもの |
| `match` | `http.routes[].match` | Traefik と同じ式。`Host`・`HostRegexp`・`Path`・`PathPrefix`・`PathRegexp`・`Method`・`Header`・`HeaderRegexp`・`Query`・`QueryRegexp`・`ClientIP` を `&&`・`\|\|`・`!`・括弧で組み合わせる | `http` |
| ミドルウェア | `http.middlewares.<名前>` | `{種類: {設定}}`。種類は `redirect_scheme`・`redirect_regex`・`rate_limit`・`in_flight`・`crowdsec`・`ip_allow`・`headers`・`forward_auth`・`oidc`・`basic_auth`・`strip_prefix`・`add_prefix`・`replace_path`・`replace_path_regex`・`compress`・`buffering`・`retry`・`circuit_breaker`・`errors`・`respond` | `middlewares` に種類が含まれるもの |
| ACME の証明書 | `tls.certificates[]` | `{"acme": "<resolver>", "domains": [...]}`（`cert_file` / `key_file` の代わり）。resolver は設定ファイルの `global.acme.resolvers`。`acme:write` のスコープが要り、名前は resolver のアカウント（と DNS のプロバイダ）の `allowed_names` の内だけ（外なら `400 invalid`）。tcp の `terminate` だけ（udp は `tls_config`）。docs/ACME.md | `acme`（v0.3.21 から true） |
| TLS のオプション | `tls.options` | `min_version`（`"1.2"` / `"1.3"`）、`cipher_suites`（下） | `tls_options`（v0.3.2 から true） |

- `tls.options`（v0.3.2）は tcp の `terminate`（`http` のルールを含む）の、クライアントとの TLS に効く。転送先への TLS（`upstream`）には効かない。UDP（DTLS）では使えない（`unsupported`）。
  - `min_version`: `"1.3"` で TLS 1.2 のクライアントを断る。省略・`"1.2"` なら 1.2 と 1.3。
  - `cipher_suites`: 使う暗号スイートの名前（rustls の名前。TLS 1.3 は `TLS13_AES_128_GCM_SHA256`・`TLS13_AES_256_GCM_SHA384`・`TLS13_CHACHA20_POLY1305_SHA256`、TLS 1.2 は `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`・`TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` など）。知らない名前は `tls_config`（エラーに使える名前の一覧が出る）。書いたスイートがない版は提示しない（TLS 1.3 のスイートだけを書けば TLS 1.3 だけになる）。`min_version: "1.3"` で TLS 1.3 のスイートが 1 つもないと `tls_config`。
  - 鍵交換の曲線と、一致しない SNI を断る設定（Traefik の sniStrict。rproxy では `tls.unmatched: reject`）は `options` にはない。
  - 鍵交換（v0.4.25、#439）：rproxy が使う鍵交換は、良い順に `X25519MLKEM768`（X25519 と ML-KEM-768 を組み合わせた耐量子のハイブリッド。TLS 1.3 だけ）、`X25519`、`P-256`（secp256r1）、`P-384`（secp384r1）。クライアントとの TLS（TCP・HTTP/2・HTTP/3 の QUIC）では、クライアントが並べた順で両方にある最初のものを選ぶ（ML-KEM を送らないクライアントは今までどおり X25519 などで、往復も増えない。ML-KEM を先に並べたクライアントだけが X25519MLKEM768 になる。TLS 1.2 は X25519 など）。rproxy がクライアントになる TLS（転送先・ACME・OIDC などの HTTP の呼び出し）は X25519MLKEM768 の鍵と X25519 の鍵を一緒に送るので、ML-KEM のない相手も追加の往復なしに X25519 を選べる。X25519MLKEM768 の鍵は約 1.2 KB で、ClientHello と ServerHello がその分大きくなる（ClientHello は 1 つの TCP のセグメント・QUIC の Initial に収まらないことがある）。v0.4.24 は P-384・X25519・P-256 の順で、ML-KEM はなかった（rustls 0.23.48 の ring の既定。rproxy がクライアントの TLS だけが遅く、OpenSSL 3.5 以降のサーバとは HelloRetryRequest で往復が 1 回増えていた）。クライアントとの TLS で並びを変える設定はない（クライアントの順で決まるため）。暗号のライブラリは aws-lc-rs（v0.4.24 までは ring）で、`cipher_suites` の名前は変わらない。
  - rproxy がクライアントの TLS で ML-KEM を外す（v0.4.25、#439、`features.tls_key_exchange`）：`key_exchange: classic` で X25519MLKEM768 を ClientHello（`supported_groups`・`key_share`）から外し、X25519・P-256・P-384 だけにする（ClientHello は v0.4.24 と同じ大きさ）。大きな、TCP のセグメントに分かれた ClientHello を扱えない古い転送先・ロードバランサ・TLS を検査する機器のため。`post_quantum`（既定）は X25519MLKEM768 を先に出す。置く場所は、転送先ごとに `tls.upstream`・`tls.routes[].upstream`（TCP・STARTTLS の再暗号化、`http` のルールの `https://` の転送先）とサービスの `tls`（BackendTLSPolicy）、それらが書かない TLS（ACME と DNS のプロバイダの API・OIDC・CrowdSec・自己更新、`key_exchange` を書かない転送先）にはプロセス全体の `global.tls_client.key_exchange`（なければ環境変数 `RPROXY_TLS_CLIENT_KEY_EXCHANGE`、どちらもなければ `post_quantum`）。転送先の `key_exchange` がプロセス全体の値に勝つ。`global.tls_client` は起動のときだけ読む（`restart`。`PATCH /config/global` は `409 restart_only`、ファイルの変更は `restart_needed`）。ACME の補助プロセス（`rproxy-api acme-helper`）も同じ設定ファイル・環境変数を読む。
  - 署名と鍵（v0.4.25、aws-lc-rs）：確かめられる署名が増えた。TLS の署名の方式に `ecdsa_secp521r1_sha512` と ML-DSA-44 / 65 / 87 が加わり、rproxy の ClientHello と mTLS の CertificateRequest の `signature_algorithms` にも載る。証明書の署名では ECDSA P-521 と SHA-512 の ECDSA P-256 / P-384 も確かめる。P-521・ML-DSA の転送先の証明書・クライアント証明書・CA も確かめられる（v0.4.24 では確かめられずに失敗した）。ECDSA P-521 の `key_file` も TCP の TLS と制御 API で使える（v0.4.24 は `tls_config` で断った。今のブラウザの多くは P-521 の証明書を受け付けないので、ブラウザ向けには P-256 / P-384 を使う）。DTLS は今までどおり P-256・P-384・Ed25519 の鍵だけ（P-521 は `tls_config`）。
  - 決まった版と暗号スイートは `conn.open` の `tls_version` / `tls_cipher` に出る。
- `http` は `protocol: tcp` で、`tls.mode` が `terminate`（HTTPS）か、TLS なし（平文の HTTP）のときだけ。`sni`・`starttls`・ポート範囲とは組み合わせられない。`remote_addr` / `remote_port` は書かない（書くと `400 invalid`）。
- `http` のルールでも、`tls.routes` の `passthrough: true` の route は使える（同じポートで、その名前だけを終端せずに流す。例：cdn・gitlab は L7、registry と `**.tenant.example.com` は Kubernetes へそのまま）。passthrough でない `tls.routes` と `unmatched: reject` は `tls_config`（振り分けは `http.routes`、一致しないときは `http.default`）。
- `http.http3: true`（v0.3.2）で、同じアドレス・ポートの UDP でも QUIC + HTTP/3 を受ける。
  - `tls.mode: terminate` のときだけ（TLS なしなら `400 tls_config`）。`source_ip: transparent` とは組み合わせられない（`unsupported`）。
  - 証明書・クライアント認証（`client_auth`）は TCP と同じもの。QUIC は TLS 1.3 だけなので、`tls.options.cipher_suites` に TLS 1.3 の暗号スイートが要る（`TLS13_AES_128_GCM_SHA256` がないと QUIC の初期化に使えない）。証明書の読み直し（SIGHUP、`RPROXY_CERT_CHECK_SECS`）は新しい QUIC 接続から効く。
  - リクエストは HTTP/1.1・HTTP/2 と同じルート・ミドルウェア・転送先に渡る（転送先へはサービスの `protocol` のとおり。既定は HTTP/1.1）。本文は流しながら送る。アクセスログの `protocol` は `HTTP/3.0`。
  - `allow_from` とルールの `crowdsec` は QUIC の接続を受ける前に確かめる（`conn.denied`、`transport: quic`）。
  - 守り（v0.4.20、#355）：
    - まだ確かめていないアドレスからの接続には、いつも先に Retry を返す（送信元を偽ったパケットでは先へ進めない。`limits`・処理中のハンドシェイクの枠を使えず、rproxy から大きな応答も返さない。`allow_from`・`geoip`・`crowdsec` の判定と `conn.denied` も Retry の後なので、確かめたアドレスだけが出る）。新しい接続は 1 往復ぶん遅くなる。Retry のトークンの鍵はプロセスの中だけにあり、再起動なしの更新（SIGUSR2）・`http3` の付け外し・ルールの作り直しをまたがない：ちょうど Retry の途中だったクライアントは 1 回失敗し、つなぎ直す（ブラウザは TCP に戻ることもある）。
    - ルールの `limits` は QUIC の接続ごとに効く（Retry の後、ハンドシェイクの前。1 つの接続を接続の終わりまで 1 つと数える。断ったものは `conn.limited`、`transport: quic`）。`bandwidth` は HTTP/3 の本文に効く（リクエストの本文は読むのを待たせ、QUIC のフロー制御でクライアントを待たせる。応答の本文は送るのを待たせる。ヘッダと QUIC の制御のパケットは数えない）。
    - ルールごとに処理中の QUIC のハンドシェイクは 512 まで。超えたら断り（`conn.limited`、`reason: quic_handshakes`、`stats.tls_failures` に数える）。
    - QUIC のフロー制御：接続ごとに受け取る窓 4 MB、ストリームごとに 1 MB（quinn の既定は接続ごとの上限なし・ストリームごと 1.25 MB × 100）。クライアントの単方向のストリームは同時に 8 まで。QUIC のアイドルの時間切れ（パケットがまったく来ない接続）は `global.http.timeouts.idle` と同じ、ただし 30 秒から 10 分まで（`idle` が無制限のときは 10 分。`idle` はリクエストのない時間を数え、QUIC のものはパケットのない時間を数えるので、短い `idle` でも遅い転送先を待つリクエストを切らない）。rproxy は静かな接続に PING を送る（QUIC のアイドルの半分、15 秒まで。クライアントのアイドルの時間切れが短くても、転送先を待つ間に切れない。相手がいなくなれば答えがなく、アイドルの時間切れで終わる）。
    - リクエストの本文が `Content-Length` より長い・短いときは誤り（RFC 9114 4.1.2。h3 のライブラリは確かめないので rproxy が確かめる）：長い分は転送先に渡さず、本文の誤りとして転送先へのリクエストを失敗させ、クライアントには `H3_MESSAGE_ERROR`。`Content-Length` が数字でない・食い違う複数の値は転送先に渡さずに 400 を返す（`http.error` のログ。先頭の 0 は数字のうち）。
    - 本文の読み手（転送の処理）が本文を最後まで読まずに手放したら（認証で断ったときなど。ふつうは応答より前）、すぐ本文を読むのをやめてクライアントに `STOP_SENDING` を送る（`H3_NO_ERROR`、読んでいる途中ならストリームを閉じるので quinn のコード 0）。最後まで読んだ本文には送らない。`Content-Length` の分が全部届いた本文は、残りがストリームの終わり（FIN）かトレーラーだけなので、手放されても止めず、終わりを 5 秒まで待つ（パケットが落ちたりクライアントが忙しかったりして FIN が遅れても、応答の揃ったリクエストが送る側で失敗しない）。5 秒たっても FIN が来なければ `STOP_SENDING` を送る。
  - TCP 側（HTTP/1.1・HTTP/2）の応答には `Alt-Svc: h3=":<ポート>"; ma=86400` を付ける（転送先が `Alt-Svc` を返したときはそのまま）。HTTP/3 を受けていないあいだは付けない。
  - UDP のポートを使えない（使用中・権限）、または TLS の設定が QUIC に使えないときは、ルールは TCP だけで動き、`stats.http.http3` に `{"listening": false, "error": "..."}` と出る（ログは `event: degraded`、`part: http3`）。受けているときは `{"listening": true}`。`http3` のないルールには `http3` の項目がない。
  - `PATCH` で `http3` を付け外しすると、UDP の待ち受けを始める・止める（止めると開いている QUIC 接続は切る）。受けられなかったルールは、`http3: true` のまま `http` を PATCH するともう一度試す。ルールを削除すると UDP のポートも閉じる。
  - ファイアウォールでは TCP と同じポートの UDP も開ける。
- `PATCH` で `http` を付けると、L7 の設定を丸ごと置き換える（次のリクエストから）。`http` のないルールに `PATCH` で `http` を付けることはできない（`unsupported`。作り直す）。

### `http` のルールの動き（v0.3.1）

- クライアントとは HTTP/1.1 と HTTP/2 で話す。`terminate` では、`tls.alpn` を指定していなければ ALPN で `h2` と `http/1.1` を提示する（`GET /rules` の `tls.alpn` は指定どおりのまま）。平文では HTTP/1.1 と、前置きで始まる HTTP/2（h2c）を受ける。
- ルートは `priority` の大きい順（省略時は `match` の文字数。Traefik と同じ）、同じなら書いた順に試し、最初に一致したものを使う。どれにも一致しなければ `default`（`service` か `status`。省略時は 404）。`http.pre_routing`（v0.4.22）のミドルウェアは照合の前に働く（下の「ルートを選ぶ前のミドルウェア」）。
- `Host` はポートを除き、大文字小文字を区別せず、末尾のドットを除いて比べる（`EXAMPLE.com.` は `example.com`。v0.4.17、#320）。HTTP/2 では `:authority` を使う。パスは照合の前に正規化する（下の「HTTP の転送の扱い」の「パス」）。`ClientIP` はクライアントの IP：接続元、または接続元が `global.trusted_proxies` の範囲なら、`X-Forwarded-For` を右から見て最初の信頼しないアドレス（Traefik と同じ。クライアントが左に書き足したアドレスは使わない）。`ip_allow`・`X-Real-IP`・アクセスログも同じ IP を使う。
- `match` の式の上限（v0.3.18）：括弧と `!` の入れ子は 32 段まで、1 つの式に書ける条件（`Host(...)` など。引数の数は数えない）は 256 個まで。超えると設定の誤り（API は 400、設定ファイルは起動・再読み込み・`--check-config` の誤り）。
- 時間の値（`10s`・`500ms`・`1m`・`2h` の形。`period`・`timeouts`・`health_check` の `interval` / `timeout`・`initial_interval`・`window` / `recovery`・`update_interval` など）は 365 日（`8760h`）まで（v0.3.18）。それより長い値は設定の誤り。
- URL の値（`servers[].url`・ルートの `to`・`forward_auth.address`・`oidc.issuer` と discovery の各エンドポイント・`global.crowdsec` の `lapi_url` / `appsec_url`・ACME の `directory` / `api_url` / `url`）は、どれも同じ厳しい読み方をする（v0.4.17、#324。ブラウザや UI の WHATWG の URL と rproxy の読み方がずれて、前段の確かめをすり抜けられないように）。外れたものは設定の誤り（API は項目の名前つきで `400 invalid`、設定ファイルは起動・再読み込み・`--check-config` の誤り。OIDC の discovery の応答なら、そのプロバイダへのサインインが 502）：
  - `http://` か `https://`（小文字）で始まる。
  - 見える ASCII の文字だけ（空白・制御文字・ASCII 以外は不可）。`\`（WHATWG は `/` と読む）と `#`（フラグメント）も不可。
  - ユーザー情報（`user:pass@`）は不可（`Host` に入ってしまい、WHATWG は取り除く）。
  - ホストは空でない。名前は英数字・`-`・`_`・`.`（空のラベル（`a..b`・`.`）と、`-` で始まる・終わるラベルは不可。末尾の `.` 1 つは可）、IPv4 は `a.b.c.d` の形だけ（`127.1`・`0x7f.0.0.1`・`010.0.0.1` のように最後のラベルが数字で、この形でないものは不可）、IPv6 は `[...]` でゾーン ID（`%25eth0`）なし。
  - ポートを書くなら 1〜65535 の 10 進の数字（`:`・`:0`・`:65536`・`:8a` は不可。v0.4.16 までは、こうした URL をポートなしとして 80 / 443 につないでいた）。
  - 後ろにパスを付ける URL（`oidc.issuer`・`lapi_url`・`appsec_url`・`--diff-api`）はクエリ（`?`）も不可。
  - OIDC の issuer が `https://` なら、discovery の `authorization_endpoint`・`token_endpoint`・`jwks_uri`・`end_session_endpoint` も `https://`。必須のエンドポイントが外れたら discovery の失敗、任意の `end_session_endpoint` が外れたら警告（`oidc.error`）を出してないものとして扱う（ログアウトは `/` へ）。
  - `RPROXY_UPDATE_SOURCE`（`https://` だけ）と `--check-config --diff-api` の URL も同じ読み方で、外れたら起動・`--check-config` の誤り。
- 転送先とは HTTP/1.1 で話す（サービスの `protocol` で HTTP/2 も。下の「Gateway API 向けの L7・TLS」）。`servers` は `weight`（既定 1）の重みつきラウンドロビン。`url` にパスがあれば、リクエストのパスの前に付ける。`https://` の転送先の証明書は、ルールの `tls.upstream` の `ca_file`（なければ Mozilla のルート）で検証し、`server_name` / `insecure_skip_verify` / クライアント証明書もそれに従う。`tls.upstream.tls` は使わない（URL の `https://` で決まる。指定すると `tls_config`）。サービスに `tls`（#236）があれば、そのサービスでは `tls.upstream` の代わりにそれを使う。
- 転送先への接続は、応答の本文を読み終えたあと、次のリクエストに使い回す（転送先ごとに待機中の接続は 1024 本まで、使われないまま 4 秒たったものは閉じる。`source_ip: transparent` のルールでは、送信元がクライアントごとに違うので使い回さない）。使い回そうとした接続を転送先が閉じていたら、新しい接続で送り直す。
- `health_check`（v0.3.2）: `interval`（既定 `10s`）ごとに各 `servers` へ `GET <URLのパス><path>`（`Host` は転送先のホスト）を送り、`timeout`（既定 `3s`）以内に 2xx / 3xx が返れば up、そうでなければ down。down の転送先はラウンドロビンから外し、戻れば入れる。最初の確認までは up として扱う。すべて down なら 503。状態が変わると `event: "http.health"` のログ（`service`、`server`、`up`、down の理由の `error`）。ルールの `stats.http.services.<サービス名>` に `[{"url","up"}]`、`/metrics` に `rproxy_http_server_up{protocol,listen,service,server}`（1 / 0）。サービスの転送先がすべて down なら、ルールの `down_services` にサービスの名前が入り、`rproxy_http_service_down{protocol,listen,service}` が 1（v0.3.20）。
- `balance`（v0.3.3）: `round_robin`（既定。`weight` の比率）、`least_conn`（処理中のリクエストが `weight` あたり一番少ない転送先）、`failover`（`servers` の上から順に、up の最初の転送先）。どれも down の転送先は外す（`health_check` の結果）。`sticky` のクッキーの転送先が up なら、そちらが優先。
- `sticky`（v0.3.2）: 初めてのクライアントには、選んだ転送先を示すクッキー（`<cookie>=<URL から作った 16 桁の値>; Path=/; HttpOnly; SameSite=Lax`、HTTPS なら `Secure` も）を付け、以後そのクッキーの転送先へ送る。その転送先が down か、知らない値なら選び直してクッキーを付け直す。値は URL から作るので、rproxy を再起動してもほかの転送先を足しても変わらない。
- `weight` で転送先を切り替えられる（例：新しい版を `weight: 1`、今の版を `weight: 9` にして 1 割だけ流す）。
- `pass_host_header`（既定 true）が false なら、`Host` は転送先の URL のホスト（とポート）にする。
- 転送先へは `X-Forwarded-For`・`X-Real-IP`（クライアントの IP）、`X-Forwarded-Proto`（`http` / `https`）、`X-Forwarded-Host`、`X-Forwarded-Port` を付ける。クライアントが送ってきた同名のヘッダは置き換える。ただし接続元が `global.trusted_proxies` の範囲なら、`X-Forwarded-For` は受けた値の後ろに接続元を足し、`X-Forwarded-Proto` / `-Host` / `-Port` は受けた値を保つ。RFC 7239 の `Forwarded` も同じく、`global.trusted_proxies` の範囲の接続元から受けたものだけを渡し、それ以外のクライアントが送ったものはリクエストの最初に（ミドルウェアより前に）取り除く（v0.4.18、#333。v0.4.17 まではそのまま渡していた。rproxy は `Forwarded` を付けないが、ルールの `headers` やサーバの ext_authz が付けたものは渡す）。ホップごとのヘッダ（`Connection` とそこに書かれたもの、`Keep-Alive`、`TE`、`Transfer-Encoding` など）は取り除く。
- `Connection: Upgrade`（WebSocket など）は、転送先が 101 を返せばそのまま中継する。ルールを削除すると切れる。HTTP/2 への Upgrade（`h2c`、RFC 9113 が Upgrade に許さない `h2`）は中継しない（v0.4.18、#333）：`Upgrade` からその名前を除き、ほかに残らなければ普通の HTTP/1.1 のリクエストとして転送する（RFC 9110 §7.8 のとおりサーバは Upgrade を無視してよい。HTTP/2 はクライアントとは rproxy が話す：TLS の ALPN か、平文の prior knowledge）。`Upgrade: h2c, websocket` なら `websocket` だけを中継する。
- 転送先に接続できなければ 502、`timeouts.connect`（既定 5 秒）・`timeouts.response`（既定 60 秒）を過ぎると 504。`event: "http.error"` のログを出す。`timeouts.response` は、リクエストの本文を送り終えてから応答ヘッダが届くまでの時間（アップロードにかかる時間は含めない。応答の本文にも上限はない）。

### HTTP の転送の扱い

rproxy はクライアントとは HTTP/1.1・HTTP/2・HTTP/3 で、転送先とは HTTP/1.1（サービスの `protocol` で HTTP/2、#233）で話す。そのあいだで次のように扱う（tests/http_semantics.rs で HTTP/1.1・HTTP/2・HTTP/3 のクライアントから確かめている）。

| 項目 | 扱い |
|---|---|
| `Cookie` | HTTP/2・HTTP/3 で複数のフィールドに分けて届いたもの（Chrome はそうする）は `"; "` で 1 本にまとめる（RFC 9113 §8.2.3 / RFC 9114 §4.2.1）。まとめたものをミドルウェア（`oidc`・`sticky`・`forward_auth`）も読む |
| `Set-Cookie` | 転送先の複数の `Set-Cookie` は 1 本ずつそのままクライアントへ（まとめない。`compress`・`headers` を通っても同じ）。`Domain` / `Path` / `Secure` などの属性、`Location` は書き換えない |
| そのほかのヘッダ | 同じ名前の複数のフィールドは順番どおり、値はバイトのまま（ASCII 以外も）渡す。`Authorization` は渡す |
| ホップごとのヘッダ | 両方向で取り除く：`Connection` とそこに書かれた名前、`Keep-Alive`、`Proxy-Connection`、`Proxy-Authenticate`、`Proxy-Authorization`、`TE`、`Trailer`、`Transfer-Encoding`、`HTTP2-Settings`、`Upgrade`（WebSocket などの `Upgrade` は付け直して中継する。`h2c` は中継しない）。クライアントが `Connection` に書いた名前は、リクエストの最初に、ミドルウェアより前に取り除く（v0.4.18、#333）：なので `Connection: X-Forwarded-User` のように書いても、認証のミドルウェアが付けた身元のヘッダや `headers` で付けたヘッダ、rproxy の付けるヘッダは消えない。逆に `Connection: Authorization`・`Connection: Cookie` と書いたクライアントの `Authorization`・`Cookie` は、`basic_auth`・`oidc`・`forward_auth` にも届かない（ホップごとのヘッダなので。v0.4.17 までは転送先にだけ届かなかった）。`Via` と `Forwarded`（RFC 7239）は付けない（Traefik・nginx の既定と同じ。`X-Forwarded-*` を使う）。HTTP/2 の転送先（`protocol`）へは、クライアントの `TE` に `trailers` があれば `te: trailers` だけを渡す |
| トレーラー | 本文の後のトレーラーは、HTTP/2 の転送先と HTTP/2・HTTP/3 のクライアントのあいだで両方向にそのまま渡す（gRPC の `grpc-status` など。tests/http_semantics.rs）。HTTP/1.1 のクライアントへは、`TE: trailers` を送ってきたときだけ chunked の後に付ける |
| `Host` | HTTP/2・HTTP/3 の `:authority`、HTTP/1.1 の absolute-form の宛先（`GET https://a.example/ HTTP/1.1`）の authority を、`Host` フィールドより優先する（RFC 9112 §3.2.2）。転送先には origin-form（パスとクエリ）で送る。`pass_host_header: false` なら転送先の URL のホスト。ルートの照合（`Host`・`HostRegexp`・`tls.misdirected`）では、ポートを除き、小文字にし、末尾のドットを 1 つ落とす（v0.4.17、#320。`Host: ADMIN.example.` は `Host(`admin.example`)` に当たる）。転送先へ送る `Host`・`X-Forwarded-Host` はクライアントが送ったまま（正規化しない） |
| パス（v0.4.17、#320） | ルートの照合の前に、HTTP/1.1・HTTP/2・HTTP/3 とも Traefik v3 の `sanitizePath` と同じく正規化し、ミドルウェア・`forward_auth`・`mirror`・転送先・アクセスログにも正規化したパスを渡す（`/%61dmin`・`//admin`・`/x/../admin`・`/admin/.` が `PathPrefix(`/admin`)` の認証や `ip_allow` を素通りしないように）。決まり：(1) パーセントで符号化した unreserved の文字（RFC 3986 2.3 の `A-Z a-z 0-9 - . _ ~`）だけを戻し、ほかの符号化（`%2F`・`%20`・`%E3` など）はそのまま、16 進は大文字にそろえる（`%2f` → `%2F`。`%2F` は区切りにならない）。(2) `.` の区切りを除き、`..` は前の区切りを取り除く。ルートより上へは行かない（`/../a` は `/a`、`/..` は `/`）。(3) 空の区切り（`//`）はまとめる。(4) 末尾の `/` は元のパスの末尾が `/` のときだけ残す（`/admin/.` は `/admin`、`/admin/./` は `/admin/`。Go の `path.Clean` に末尾の `/` を戻す Traefik と同じ）。(5) `%` の後に 16 進が 2 つ続かないパスは 400（`refused_by: bad_path`）。クエリは変えない。`*`（`OPTIONS *`）と空のパスはそのまま。すでに正規化されたパスは写さない（割り当てなし）。`http.raw_path: true` のルールは送られたまま照合・転送する（Traefik の `sanitizePath: false`。パスでの認証・`ip_allow` と組み合わせると上の素通りが起きるので安全でない）。正規化のあとにも、転送先の解釈の違いで残る回り込みがある：Tomcat などの `..;/`（`;` の後をパスの引数として読む）、`\` や `%5C` を区切りとして読む転送先（Windows・IIS）、`%2F` を戻してから区切りとして読む転送先、二重に戻す転送先（`%252e%252e` → `%2e%2e` → `..`）。そういう転送先の前では `http.strict_path: true`（v0.4.17、既定は無効）で、`%2F`・`%5C`・`%3B`・`%25`・`;`・`\` を含むパスを 400（`refused_by: strict_path`）にできる。アクセスログの `path` は正規化した後のパスで、変わったときは送られたままのパスを `raw_path` に残す（検知のルールが `../` を見られるように） |
| 身元のヘッダ（v0.4.17、#320） | ルールの認証のミドルウェアが転送先に付けるヘッダの名前は、クライアントが送ったものを、どのルートでも（認証のないルートでも）リクエストの最初に、ミドルウェアより前に 1 回だけ消す（なので `oidc` の後の `forward_auth` には `oidc` の付けた値が届く）：`basic_auth` の `user_header`、`oidc` の `X-Forwarded-User`・`-Email`・`-Groups`・`-Sub`、`forward_auth` の `response_headers`。`response_headers: ["*"]` と `protocol: grpc` の `forward_auth`（名前を認証サーバが決める）では、よく使われる名前も消す：oauth2-proxy の `X-Auth-Request-User`・`-Email`・`-Groups`・`-Preferred-Username`・`-Access-Token` と `X-Forwarded-User`・`-Email`・`-Groups`・`-Sub`・`-Preferred-Username`、Authelia の `Remote-User`・`-Email`・`-Groups`・`-Name`、Authentik の `X-Authentik-Username`・`-Groups`・`-Email`・`-Name`・`-Uid`・`-Jwt`。`_` を `-` と読むと同じ名前になるもの（`X-Forwarded_User`。CGI・WSGI の転送先は両方を `HTTP_X_FORWARDED_USER` にする）も消す。消さないのは認証に使う `Authorization`・`Proxy-Authorization`・`Cookie` と `Host` だけ（`forward_auth` の `request_headers` に書いた名前でも、身元のヘッダの名前なら消す）。認証のミドルウェアのないルールでは何も消さない。前に認証のプロキシ（信頼する前段）がいて同じ名前の身元のヘッダを付けてくる構成でも、認証のミドルウェアのあるルールでは消える（rproxy の認証のミドルウェアの値だけを信じる） |
| ヘッダの大きさ | HTTP/2・HTTP/3 は 1 リクエストのヘッダの合計 64 KiB まで（hyper の既定の 16 KiB では、大きなクッキーのブラウザで足りない）。HTTP/1.1 は約 400 KB まで。超えると 431 |
| 本文 | 流しながら中継する（`buffering` がなければため込まない）。chunked、`Expect: 100-continue`、`HEAD`（`Content-Length` を保つ）、`204` / `304` に対応 |
| タイムアウト | `timeouts.response` は本文を送り終えてから応答ヘッダまで。長いダウンロード・SSE・ロングポーリングの応答の本文は切らない |
| 接続の時間の上限（v0.4.17、#320） | `global.http.timeouts`（下の表）。長いアップロード・ダウンロードは長さでは切らず、黙っている時間だけで切る。gRPC と応答の始まったストリームの本文は切らない |
| 途中で切れた応答 | 転送先が応答の途中で切れたら（`Content-Length` に足りない、chunked の最後のチャンクがない、リセット）、クライアントにも完全な応答に見えないように切る：HTTP/1.1 は足りないまま接続を閉じる（chunked なら最後のチャンクを送らない）、HTTP/2 は RST_STREAM、HTTP/3 は RESET_STREAM。`compress` を通していても同じ（圧縮の終わりを付けない）。長さのない（接続を閉じて終わる）HTTP/1.0 型の応答は、転送先の側で途中かどうかが分からない |
| 途中で切れたリクエスト | クライアントが本文の途中で切れたら（HTTP/1.1 の切断、HTTP/2 の RST_STREAM、HTTP/3 のリセット）、転送先への接続も本文を終えずに切り、転送先に完全なリクエストとして渡さない |

`global.http.timeouts`（v0.4.17、#320）：`http` のルールのクライアントの接続の時間の上限。設定ファイルの `global` か、ファイルに書いていなければ `PATCH /config/global`（v0.4.19、#342。環境変数はない）。どちらも新しい接続から効く（今の接続はそのまま）。値は `10s` などの時間、`0s` は上限なし。省略した項目は既定。形の誤り（時間でない・知らない名前・`http2_ping_timeout: 0s`）は設定の誤り（起動・再読み込み・`--check-config`）。

| 項目 | 既定 | 意味 |
|---|---|---|
| `tls_handshake` | `10s` | `terminate` の TLS のハンドシェイク（HTTP/3 は QUIC のハンドシェイク）。今までの決まった 10 秒と同じ |
| `first_byte` | `10s` | 接続（TLS の後）から最初の 1 バイトまで。何も送らない接続を閉じる |
| `request_headers` | `30s` | 接続から最初のリクエストのヘッダがそろうまで（HTTP/1.1・HTTP/2 の前置き・HTTP/2 のヘッダ。1 バイトずつ送り続ける slowloris も）。HTTP/1.1 では、2 つめからのリクエストのヘッダ（前の応答の後の keep-alive の待ちを含む）にも hyper の `header_read_timeout` として効く（今までの hyper の既定の 30 秒と同じ）。HTTP/3 はストリームごとのリクエストのヘッダ |
| `idle` | `180s` | 処理中のリクエストがない接続を閉じるまで（HTTP/2 は GOAWAY、HTTP/3 も GOAWAY の後に閉じる。PING を返すだけのクライアントも閉じる）。応答の本文を送っているあいだ（長いダウンロード・SSE）と WebSocket は処理中 |
| `request_body_idle` | `60s` | リクエストの本文を読むあいだ、クライアントが何も送らない時間（全体の時間ではない。少しずつでも送り続ける長いアップロードは切らない）。応答のヘッダを送った後は効かない（そこからは両方向のやり取りでありうる：gRPC の双方向のストリーム、購読など）。`content-type: application/grpc…` のリクエストには最初から効かない（etcd の Watch・xDS のように最初のメッセージの後に長く黙るストリーム）。過ぎたら本文を誤りで終え（転送先へも完全なリクエストとして渡さない。tests/integrity.rs と同じ扱い）、HTTP/3 はストリームを止める |
| `http2_ping_interval` | `60s` | HTTP/2 で、受け取るものがこの間ないと PING を送る（`0s` で送らない） |
| `http2_ping_timeout` | `20s` | PING の答えを待つ時間。過ぎたら接続を閉じる（いなくなったクライアント） |
| `write_stall` | `60s` | v0.4.20（#356）。クライアントへの書き込み（HTTP/1.1・HTTP/2 の接続）が、1 バイトも受け取られないまま待つ時間。過ぎたら接続を閉じる（`conn.close` の `reason: write_stall`。GOAWAY も送れないので送らない）。応答を読まないクライアントが接続と転送先の応答を持ち続けないように。少しずつでも読むクライアントは切らない。nginx の `send_timeout` と同じ考え方で、HTTP/1.1 のダウンロードを止めた（読まずに置いた）クライアントも 60 秒で切れる（再開は `Range` で）。接続ごとの上限で、ルートごとには変えられない。Upgrade した接続には効かない（そちらは `upgraded_idle`）。HTTP/2 のストリームが流量制御で待つ時間（クライアントが WINDOW_UPDATE を送らない）は見ない（そのストリームが持つのは下の送りのバッファまで） |
| `http2_max_streams` | `128` | v0.4.20（#356）。時間ではないがここに置く。HTTP/2 のクライアントの接続 1 本で同時に開けるストリーム（1〜10000。nginx の `http2_max_concurrent_streams` と同じ既定。hyper の既定は 200）。1 本ずつが転送先へのリクエストになる。1 本のチャネルに長く続くストリームをたくさん開く gRPC のクライアントは、足りなければ上げる |
| `upgraded_idle` | `1h` | v0.4.20（#356）。Upgrade（WebSocket など、`101`）した接続で、どちらの向きにも 1 バイトも流れない時間。過ぎたら両方を閉じる（4 分の 1 ごとに見るので、閉じるのは最大 1.25 倍の後）。v0.4.19 までは上限がなかった |

- 上限で閉じるときは GOAWAY を送り、処理中のリクエスト（GOAWAY の最後のストリームまでに始まったもの）は終わるまで待つ。処理中のものがなければ 1 秒で閉じる。上限で閉じた接続は `conn.close` の `reason` が `first_byte_timeout`・`request_headers_timeout`・`idle`（HTTP/3 は `idle`）。HTTP/1.1 のヘッダの時間切れを hyper が先に見つけたときは、今までどおり `conn.error`（`read header from client timeout`）。
- 使えるかは `features.http_options` の `http_timeouts`（パスの正規化は `path_normalize`、`raw_path`、`strict_path`、身元のヘッダは `identity_headers`）。
- v0.4.20（#356、`features.http_stream_limits`）：Upgrade した接続（WebSocket）は終わるまでクライアントの接続として数える（ルールの `limits` の `max_connections`・`per_source.max_connections`、`conn.close` は Upgrade した接続が終わったとき。v0.4.19 までは Upgrade した時点で数から外れ、`limits` を超えて張れた）。HTTP/2 のクライアントの接続は、同時のストリームを `http2_max_streams`（既定 128）本まで、1 本のストリームが送れずに持つ応答を 128 KiB まで（hyper の既定は 400 KB）にする。

- アクセスログ（`event: "http.access"`）はリクエストごとに 1 行：`rule`、`route`（一致しなければ `(none)`）、`service`、`backend`、`client`、`method`、`host`、`path`（クエリは含めない）、`query`（クエリ。`?` なし、なければ空。v0.3.8 から。秘密になりやすい名前のパラメータ（`token`・`code`・`state`・`password`・`secret`・`key`・`signature`・`auth`・`session` などを名前に含むもの）は値を `REDACTED` に置き換える。GitLab の `private_token`、OIDC の `code` / `state` などをログに残さないため）、`protocol`（`HTTP/1.1` / `HTTP/2.0`）、`status`、`duration_ms`（応答の本文を送り終えるまで）、`bytes_in`（`Content-Length`）、`bytes_out`（応答の本文）、`user_agent`、`sni`、`tls_version`、`refused_by`、`middleware`、`user`、`auth_error`、`raw_path`（v0.4.17、#320。正規化でパスが変わったときだけ、送られたままのパス）、`cache`（v0.4.19、#340。`cache` のあるルートだけ `HIT`・`MISS`・`STALE`・`BYPASS`）。出す先は `global.access_log`。
  - `refused_by`・`middleware`（v0.3.20）：リクエストを断ったミドルウェアの種類（`ip_allow`・`basic_auth`・`forward_auth`・`oidc`・`crowdsec`・`rate_limit`・`in_flight`・`buffering`・`circuit_breaker`・`respond` など）と、設定での名前。ミドルウェアがエラー（4xx / 5xx）を返したときだけ入れ、ほかは空。リダイレクトや `respond` の 2xx は入れない。
  - `user`（v0.3.20）：`basic_auth` が通したユーザー名。
  - `auth_error`（v0.3.20）：`basic_auth` が断った理由：`no_credentials`（`Authorization` がない）、`unknown_user`、`bad_password`、`unavailable`（ユーザーのファイルを読めない）。断ったときのユーザー名とパスワードは出さない。（v0.4.20、#356）`busy`（bcrypt の照合がいっぱい、503）。
- `GET /metrics` の `rproxy_http_requests_total{protocol,listen,route,code}`（`code` は `2xx` など）と `rproxy_http_request_duration_seconds{protocol,listen,route}`（ヒストグラム。境界は 5ms〜10s）、`rproxy_http_limited_total{protocol,listen,route,middleware}`（`rate_limit` / `in_flight` で断った数）、`rproxy_http_blocked_total{protocol,listen,route,middleware}`（`crowdsec` で断った数）、`rproxy_http_cache_total{protocol,listen,route,middleware,result}`・`rproxy_http_cache_entries`・`rproxy_http_cache_bytes`（`cache`、v0.4.19）、`rproxy_http_cache_memory_bytes`・`rproxy_http_cache_memory_limit_bytes`（すべての `cache` の合計と `RPROXY_CACHE_MAX_MEMORY`、v0.4.19、#349）。`global.crowdsec` があれば `rproxy_crowdsec_decisions`（判定で止めているアドレスと範囲の数）、`rproxy_crowdsec_synced`（LAPI から一度でも取得できたら 1）、`rproxy_crowdsec_connected`（最後の取得が成功していれば 1。v0.3.20）、`rproxy_crowdsec_last_success_timestamp_seconds`（最後に取得できた時刻。v0.3.20。一度も取れていなければ出さない）。ラベルにパスは入れない。ほかに `rproxy_http_mirror_dropped_total{protocol,listen,route,middleware}`（`mirror` が送らなかった写しの数、v0.4.20、#356）・`rproxy_http_compress_skipped_total`（`compress` が枠がなく圧縮しなかった応答の数、v0.4.20、#356）。
- ミドルウェアはルートの `middlewares` に書いた順にリクエストへ働き、応答へは逆の順に働く（Traefik と同じ）。途中のミドルウェアが応答を返したら（リダイレクト・`respond`・拒否）、その先へは進まない。その応答にも、それまでに通ったミドルウェアの応答側（`headers` など）が働く。
- 使えるミドルウェア（v0.3.1。`features.middlewares`）:
  - `redirect_scheme`: `scheme` と違う方式で受けたリクエストを、同じホスト・パス・クエリの `scheme://` へリダイレクトする。`port` は既定のポート（80 / 443）なら省く。
  - `redirect_regex`: `http://host[:port]/path?query`（受けた URL）が `regex` に一致すれば、`replacement`（`$1`・`${name}` が使える）へリダイレクトする。一致しなければ次へ進む。
  - リダイレクトの状態コードは、`permanent` なら 301、そうでなければ 302。GET / HEAD 以外は 308 / 307（メソッドと本文を保つ）。`status`（301・302・303・307・308、#226）を書けばそれを使う。
  - `respond`: `status`・`body`・`content_type`（既定 `text/plain; charset=utf-8`）で応答する。`service` のないルート（ブロックやメンテナンス表示）に使う。
  - `ip_allow`: 接続元の IP が `source_range` になければ 403。
  - `headers`: `request` / `response` の `set`（空の値は削除）・`remove`。`frame_deny`（`X-Frame-Options: DENY`）、`content_type_nosniff`、`referrer_policy`、`csp`。`hsts` は HTTPS で受けたときだけ付ける。`cors` は `Origin` が `allow_origins`（`*` も可）にあるとき `Access-Control-Allow-Origin`（`allow_credentials` なら `Access-Control-Allow-Credentials` も）を付け、プリフライト（`OPTIONS` と `Access-Control-Request-Method`）には rproxy が 204 で答える。`Vary: Origin` は許したオリジンでもそうでなくても付ける（v0.4.19、#340。前は許したときだけ。キャッシュがオリジンごとに答えを分けるように）。
  - `rate_limit`: トークンバケット。`period`（既定 `1s`）あたり平均 `average` 件、一度に `burst` 件まで（既定 1。Traefik と同じく、省くと 1 件ずつしか通さない）。超えたら 429 と `Retry-After`（秒）。`source` は `ip`（既定。`global.trusted_proxies` を反映したクライアントの IP。IPv6 は /64 ごと：v0.4.18、#333。1 台のホストがふつう /64 を持ち、リクエストごとにアドレスを替えられるため）か `header:<名前>`（そのヘッダの値ごと。ヘッダがなければクライアントの IP。64 バイトより長い値は SHA-256 で覚える：v0.4.18、#333）。
  - `in_flight`: クライアントの IP ごとに、同時に処理するリクエストを `amount` 件まで（超えたら 429）。応答の本文を送り終えたとき（WebSocket なら接続が終わったとき）に空く。
  - `crowdsec`: クライアントの IP（`global.trusted_proxies` を反映）が LAPI の判定にあれば 403。`appsec: true` なら、続けて AppSec にリクエストを問い合わせ、403 が返れば 403（`X-Crowdsec-Appsec-Ip` / `-Uri` / `-Host` / `-Verb` / `-Api-Key` / `-User-Agent` / `-Http-Version` と元のヘッダを送る。本文は `Content-Length` が 1 MiB 以下のときだけ送り、それより大きいか長さのない本文はヘッダだけで問い合わせる。本文は `Content-Length` より多くは読まず、読むのは全体で 30 秒か 8 KiB/s で読める時間の長い方まで（1 MiB で 128 秒。v0.4.20、#355）。送るのを止めたクライアントはそれより先に `global.http.timeouts.request_body_idle`（読む間の沈黙）で終わる。`bandwidth.upload` の低いルールでは、1 MiB 近い本文は 8 KiB/s より遅いと読み切れない。読めなかったときは AppSec に問い合わせられなかったときと同じく `on_error` に従い、通すときも本文は誤りのまま渡す（途中までの本文を完全なものに見せない。転送先へのリクエストは 400 になり、クライアントの本文の失敗なので `outlier_detection`・`circuit_breaker`・`retry` では転送先の失敗に数えない。v0.4.20 から、ほかのクライアントの本文の失敗（途中で切れた、`request_body_idle`）も同じ））。`on_error`（既定 `allow`）は、LAPI から一度も取得できていないときと AppSec に問い合わせできないとき（時間切れ 3 秒、200 / 403 以外の応答）に通すか 403 にするか。
    - AppSec は本文の形で避けられる：`Content-Length` のない本文（HTTP/1.1 の chunked、長さを書かない HTTP/2・HTTP/3）と 1 MiB を超える本文は、本文を見ずにヘッダだけで問い合わせる（#356 の点検で確かめた。本文の中身で守るなら、前に `buffering` を置いて長さを決めるか、転送先の側でも確かめる）。
  - `rate_limit` / `in_flight` の数はルールの `http` を変えると最初からになる。覚えておく送信元は 1 つのミドルウェアで 10 万件まで（超えたら長く使っていない方から半分を忘れる）で、満杯に戻ったバケットは定期的に捨てる。
    - v0.4.20（#356）：10 万件を超えたら、まず満杯に戻ったバケット（新しいものと同じ）を捨て、それでも 4 分の 3 より多ければ長く使っていない方から半分を忘れる（制限されているクライアントのバケットが、たくさんのアドレスで追い出されないように）。5 万件を超えるあいだは、IPv6 のクライアントを /64 ではなく /48 ごとにまとめる（1 つの /48 の /64 を替えながら送っても表を埋められない）。
  - `strip_prefix`: パスが `prefixes` のどれか（先に書いたもの優先）で始まれば取り除き、`X-Forwarded-Prefix` を付ける。`add_prefix`: パスの前に付ける。`replace_path`: パスを置き換え、元のパスを `X-Replaced-Path` に入れる。`replace_path_regex`: 一致したときだけ置き換える（`X-Replaced-Path` も）。クエリは保つ。
- v0.3.2 で使えるようになったミドルウェア:
  - `compress`: クライアントの `Accept-Encoding` に合わせて応答を `br`・`zstd`・`gzip` で圧縮する。`encodings`（既定 `[br, zstd, gzip]`）は使う形式と優先順（`q` 値が同じときの順）。`min_size`（既定 1024 バイト）より `Content-Length` が小さい応答、すでに `Content-Encoding` のある応答、画像（SVG を除く）・動画・音声・`font/woff*`・圧縮済みの形式（zip・gzip・zstd・pdf など）・`text/event-stream`・gRPC、`Cache-Control: no-transform`、HEAD・204・206・304 はそのまま。圧縮したら `Content-Length` を外し、`Vary: Accept-Encoding` を足し、強い `ETag` を弱い `W/` にする。本文は流れてきた分ずつ圧縮して送る（長く続く応答も止めない）。
    - v0.4.20（#356）：br と zstd の窓は 256 KiB（br の既定は 4 MiB、zstd は応答の大きさに合わせて最大 8 MiB）。プロセス全体で同時に圧縮する応答は 256 件まで（ひとつの encoder が応答の終わりまで窓と表を持つため）。長さの分からない応答（続くかもしれないストリーム）は、半分の 128 件が埋まっていたら圧縮しない（長いストリームが枠を占めないように）。超えた応答は圧縮せずにそのまま送り、`/metrics` の `rproxy_http_compress_skipped_total` に数える。
  - `buffering`: リクエストの本文を先に読み切る。`max_request_body`（バイト）を超えたら 413（`Content-Length` で分かればすぐに、分からなければ読みながら）で、転送先には送らない。読み切った本文は `retry` で送り直せる。
  - `retry`: 転送先に接続できない・応答がない（502 / 504 になるもの）ときに、次の転送先へ送り直す。`attempts` は最初の 1 回を含む回数、`initial_interval`（既定 `100ms`）は最初の待ち時間で、回ごとに倍になる。送り直すのは冪等なメソッド（GET・HEAD・OPTIONS・PUT・DELETE・TRACE）で、本文がないか、`buffering` で読み切った本文のときだけ（WebSocket などの Upgrade は送り直さない）。転送先が返した 5xx は、`status`（#231）に書いたものだけ送り直す。
  - `circuit_breaker`: 応答のうち 5xx（502 / 504 を含む）の割合が `window` の中で `failure_percent` 以上になったら（10 件以上あるときに判定）、`recovery` のあいだ転送先へ送らずに 503 を返す。`recovery` を過ぎたら 1 件だけ通し、成功すれば元に戻し、失敗すればまた `recovery` だけ止める。状態は `event: "http.breaker"` のログ。数はルールの `http` を変えると最初からになる。
  - `errors`: 応答の状態コードが `status`（`"500-599"`・`"404"` のような範囲か値）に入れば、`service` の `path`（`{status}` は状態コードに置き換える）を GET し、その本文とヘッダで返す。状態コードは元のまま。ページを取れなければ元の応答を返す。メンテナンス表示には、`respond` のルートを `priority` を上げて一時的に足すか、`errors` のページを使う。
- 認証のミドルウェア（v0.3.2、#59）。HTTP/1.1・HTTP/2・HTTP/3 のどのリクエストにも働く:
  - `basic_auth`: `users_file`（htpasswd 形式。bcrypt `$2y$`（`htpasswd -B`）・`$apr1$`（`htpasswd` の既定）・`{SHA}` を読む。ほかの形式や平文の行があればファイル全体を誤りとして扱う）の利用者だけを通す。通らなければ 401 と `WWW-Authenticate: Basic realm="<realm>"`（`realm` の既定 `rproxy`）。
    - 通ったリクエストの `Authorization` は転送先に渡さない（`keep_authorization: true` で渡す。Traefik の既定の `removeHeader: false` と同じにするならこちら）。`user_header`（例 `X-Forwarded-User`）を書くと、利用者の名前をそのヘッダで渡す（クライアントが送った同名のヘッダは取り除く）。
    - bcrypt の照合は別のスレッドで行い、通った組み合わせは覚えておく（ファイルが変われば忘れる）。ファイルにないユーザーでも、ファイルで最も重いハッシュ（コストの最も大きい bcrypt、なければ `$apr1$`、`{SHA}` の順。ファイルを読むたびに 1 回選ぶ）と照合してから断る（v0.4.18、#333）。応答の時間でどのユーザー名があるかが分からないのは、ファイルのハッシュがすべて同じ形式・同じコストのときだけ（形式やコストが混ざると、軽いハッシュのユーザーは速く答える）。すべて同じコストの bcrypt（`htpasswd -B -C <コスト>`）にそろえるのを勧める。
    - v0.4.20（#356）：bcrypt の照合はプロセス全体で CPU の数だけ同時に行い、ほかは 1 秒まで待つ（待つのは CPU 1 つあたり 8 件まで）。それを同じユーザー名・パスワードのリクエストが同時に来たら、照合は 1 回で結果を分ける（覚えた組み合わせが空のときに、正しい利用者が並んで 503 にならないように）。超えたら照合せずに 503 と `Retry-After: 1`（アクセスログの `auth_error: busy`）。間違ったパスワードを大量に送られても、ブロッキングのスレッドが増え続けない。
  - `forward_auth`: リクエストごとに `address` へ `GET` を送り、2xx なら通す（Traefik の forwardAuth と同じ）。
    - 認証サーバへは、クライアントのヘッダ（`request_headers` を書けばその名前だけ。ホップごとのヘッダと `Host` は除く）と、`X-Forwarded-Method`・`X-Forwarded-Proto`・`X-Forwarded-Host`・`X-Forwarded-Uri`（パスとクエリ）・`X-Forwarded-For` を送る。`X-Real-IP`（rproxy の見たクライアントの IP）も送る（v0.4.18、#333）。`trust_forward_header: false`（既定）ならクライアントが送った `X-Forwarded-*`・`X-Real-IP`・`Forwarded`（RFC 7239）は捨てて付け直し（`Forwarded` は付けない）、true なら受けた値を保つ（`X-Forwarded-For` は後ろに接続元を足す。信頼しない接続元の `Forwarded` は転送先には渡さないが、認証サーバには送る）。
    - 2xx なら、認証サーバの応答のうち `response_headers` に書いたヘッダで、転送先へのリクエストの同名のヘッダを置き換える。2xx 以外（401・302 のサインイン画面へのリダイレクトなど）は、その応答をそのままクライアントに返す。
    - 認証サーバに接続できなければ 502、`timeout`（既定 `10s`）以内に答えがなければ 504（`event: "http.error"`）。認証サーバへの接続は使い回す。
    - v0.4.20（#356）：通したとき（2xx）の認証サーバの応答の本文は、接続を使い回すために 64 KiB・1 秒まで読み捨てる（それを超えたらその接続は使い回さない）。v0.4.19 までは上限なく読み込んでいた。
    - v0.4.3 から（Gateway API の `ExternalAuth` のため。どれも省略でき、省略すれば上のとおり。`features.forward_auth` に使える項目の名前）：
      - `service`：`address` の代わりに、ルールの `http.services` の名前（転送先・`balance`・`health_check`・`tls` をそのまま使う）。問い合わせるパスは `path`（既定 `/`）。`timeout` は 1 回の問い合わせの上限（サービスの `timeouts.response` より先に効く）。
      - `client_request: true`：Envoy の HTTP の ext_authz の形。`GET` ではなくクライアントのメソッドで、パスは `address` のパス（`service` なら `path`）の後ろにクライアントのパスとクエリをつないだもの（`/auth` + `/app/x?q=1` → `/auth/app/x?q=1`）、`Host` はクライアントのもの、`Content-Length` は送る本文の長さ（本文を送らなければ 0）。`X-Forwarded-*` はそのまま付ける。`request_headers` を書かなければクライアントのヘッダをすべて送る（Gateway API の「書かなければ `Authorization` などだけ」はコントローラが名前を書く）。
      - `allow_status`：通す状態コード（`"200"`・`"200-204"` のような値か範囲の一覧。既定は 2xx）。ほかの状態コードの応答はそのままクライアントに返す。
      - `response_headers: ["*"]`：通したとき、応答のヘッダをすべて転送先へのリクエストに写す（同名のヘッダは置き換え）。応答そのものを表すもの（ホップごとのヘッダ、`Host`・`Content-Length`・`Content-Type`・`Content-Encoding`・`Transfer-Encoding`・`Date`）は写さない。`"*"` はほかの名前と一緒に書けない。
      - `forward_body: {max_size: <バイト>}`：クライアントの本文を `max_size` まで読み切って（`buffering` と同じ）認証サーバにも送る。長いものは 413、本文が途中で切れたら 400。読み切った本文は転送先にも送る（`retry` で送り直せる）。
      - `protocol: grpc`：Envoy の ext_authz v3 の gRPC（`envoy.service.auth.v3.Authorization/Check`）で問い合わせる。`address` は `http://`（HTTP/2 の prior knowledge、h2c）だけ。TLS なら `service`（`protocol: h2`・`tls`）を使う（`service` は `protocol` が `h2` か `h2c` のもの）。`CheckRequest` には接続元・接続先のアドレス、時刻、メソッド、ヘッダ（`request_headers` を書けばその名前だけ。`:authority`・`:method`・`:path`・`:scheme` はいつも。同じ名前のヘッダは `,` でつなぐ）、パス（クエリを含む）、ホスト、スキーム、プロトコル、本文の大きさ、`forward_body` の本文を入れる。`X-Forwarded-*`・`X-Real-IP`・`Forwarded` は HTTP の `forward_auth` と同じ（`X-Forwarded-Method`・`-Proto`・`-Host`（ルートの照合と同じ正規化したホスト）・`-Uri`・`-For` と rproxy の見たクライアントの IP の `x-real-ip` を付け、クライアントが送ったものは `trust_forward_header: true` のときだけ、`request_headers` を書いたならその名前のものだけ渡す。ただし `X-Forwarded-For` は rproxy がいつも付けるので、true なら `request_headers` になくても受けた値の後ろに接続元を足して送る（HTTP の `forward_auth` も同じ）。v0.4.18、#333。v0.4.17 まではクライアントの `X-Forwarded-*` をそのまま渡していた）。`content-length` は Envoy と同じくヘッダに含める。HTTP の `forward_auth` と違い、`Host` はヘッダではなく `:authority` で渡す。`CheckResponse` の `status.code` が 0 なら通し、`ok_response.headers`（`append` の指定どおり。指定がなければ置き換え）を転送先へのリクエストに、`headers_to_remove` を外し、`response_headers_to_add` をクライアントへの応答に付ける。0 でなければ `denied_response` の状態コード（なければ 403）・ヘッダ・本文で答える。gRPC の誤り（`grpc-status` が 0 でない、応答が読めない）は 403、つながらなければ 502、時間切れは 504。`client_request`・`allow_status`・`path`・`response_headers` は使えない（認証サーバの答えが決める）。
      - 転送先ごとのミドルウェア（`servers[].middlewares`）にも書ける（その転送先へ送るリクエストだけを問い合わせる。Gateway API の backendRef の `ExternalAuth`）。
  - `oidc`: OpenID Connect（Keycloak など）のサインイン（認可コードフロー + PKCE）。oauth2-proxy なしで保護できる。
    - `issuer`（例 `https://sso.example.com/realms/main`）の `/.well-known/openid-configuration` を最初に使うときに読む（失敗したら 10 秒おいて試し直す）。HTTPS の証明書は `ca_file`（なければ Mozilla のルート）で検証する。
    - プロバイダには、クライアント `client_id`（confidential。シークレットは `client_secret_file` の 1 行目、client_secret_basic で送る）と、リダイレクト URI `https://<ホスト><callback_path>`（`callback_path` の既定 `/_rproxy/oidc/callback`）を登録する。`scopes` は `openid` に足すスコープ（例 `[profile, email]`）。
    - サインインしていない GET / HEAD はプロバイダのサインインへ 302（元の URL はサインイン後に戻る。戻り先は同じサイトのパスだけ）。それ以外のメソッドは 401。
    - 戻り先（v0.4.20、#356）：`/` で始まり、`//`・`/\` で始まらず、`\` と制御文字を含まないパスだけ（ブラウザは `\` を `/` と読むので、`/\evil.example` はほかのサイトへの開いたリダイレクトだった）。ほかは `/` へ戻す。
    - `callback_path` と `logout_path`（既定 `/_rproxy/oidc/logout`）はどのルートに一致したかにかかわらず、この `oidc` ミドルウェアが答える（ルートの `match` に含めなくてよい）。ログアウトはクッキーを消して、プロバイダの `end_session_endpoint` へ `client_id` と `post_logout_redirect_uri=<scheme>://<ホスト>/` を付けて送る（プロバイダ側に許可する URI として登録する）。
    - ログアウトは `POST`（v0.4.18、#333。v0.4.17 までは `GET` でログアウトしていた）：ほかのサイトが画像やリンクでログアウトさせられないように、`GET` / `HEAD` には `logout_path` へ `POST` するボタン 1 つのページ（`Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`、`X-Frame-Options: DENY`）を返す。`POST` は、`Origin` がそのサイト（`<scheme>://<ホスト>`）か、`Origin` がなく `Sec-Fetch-Site` が `same-origin` か `none` のときだけログアウトする（ほかのサイトからは 403。どちらも送らないブラウザ以外のクライアントは通す）。ほかのメソッドは 405。アプリのログアウトのリンクは、`logout_path` へ `POST` するフォームにする（リンクのままでも、確かめのページを 1 つ挟んでログアウトできる）。
    - ID トークンは JWKS（RS256/384/512・PS256/384/512・ES256/384。知らない `kid` なら 1 分に 1 回まで取り直す）で署名を確かめ、`iss`・`aud`（`client_id` を含む）・`exp`・`nonce` を確かめる。
    - セッションはクッキー `cookie_name`（既定 `_rproxy_oidc`。`HttpOnly`・`SameSite=Lax`、HTTPS なら `Secure`）に AES-256-GCM で暗号化して持つ（中身は利用者の名前・メール・グループ・期限・リフレッシュトークン）。鍵は `cookie_secret_file` の 1 行目（16 文字以上。`openssl rand -base64 32` など）から作る。変えるとすべてのセッションが無効になる。
    - ID トークンの期限の 30 秒前を過ぎたら、リフレッシュトークンで取り直してクッキーを付け直す。取り直せなければサインインし直す。
    - v0.4.20（#356）：同じリフレッシュトークンのリクエストが同時に来たら、トークンのエンドポイントへは 1 回だけ問い合わせ、その結果を 10 秒のあいだ同じトークンのリクエストに渡す。トークンのエンドポイントへの問い合わせは 1 つの `oidc` で同時に 16 件まで（2 秒待っても空かなければ、サインインのコールバックは 503、リフレッシュはまだ期限内ならそのまま通す）。サインインの `state` は 1 回だけ使える（同じ state のクッキーを送り直しても、トークンのエンドポイントへは問い合わせない。400）。覚える数は 1 つの `oidc` で 65536 件まで（期限の 10 分を過ぎたもの、次に古いものから忘れる）。プロバイダの応答（discovery・JWKS・トークン）は 1 MiB まで読む（CrowdSec の LAPI の応答は 512 MiB まで。大きなブロックリストの最初の取得のため。長さのない（chunked の）大きな応答を読むあいだは、一時その 2 倍近いメモリを使うことがある）。
    - 転送先へは `X-Forwarded-User`（`preferred_username`、なければ `email`、なければ `sub`）・`X-Forwarded-Sub`・`X-Forwarded-Email`・`X-Forwarded-Groups`（`groups_claim`（既定 `groups`、ドット区切りで `realm_access.roles` なども）の値をカンマ区切り）を付ける。クライアントが送った同名のヘッダと、rproxy のクッキーは取り除く。Keycloak ではクライアントに「Group Membership」のマッパーを足すと `groups` が入る。
    - サインイン・ログアウト・失敗は `event: "oidc.login"` / `"oidc.error"` / `"oidc.refresh"`。
  - 秘密のファイル（`users_file`・`client_secret_file`・`cookie_secret_file`）がない・中身が誤っていれば `invalid`（設定ファイルなら起動しない）。読めない（権限）なら起動は続け、そのミドルウェアを通るリクエストに 503 を返す。ファイルは変わったら（数秒以内に）読み直し、SIGHUP でも読み直す。読み直しに失敗したら今の中身を使い続ける（`reload.secret` の警告）。所有者とモードは docs/PERMISSIONS.md。
- `source_ip` は `proxy` か `transparent`（転送先への接続の送信元をクライアントにする）。`proxy_v1` / `proxy_v2` は使えない（`invalid`。クライアントの IP は `X-Forwarded-For` で渡す）。ただし passthrough の route には route ごとの `source_ip`（`proxy_v1` / `proxy_v2`）を書ける（v0.4.13、#297）。passthrough でない `tls.routes` は使えない（`tls_config`。`Host(...)` で振り分ける）。
- 接続の統計（`stats`）はクライアントとの接続単位で、`rx_bytes` はクライアントから、`tx_bytes` はクライアントへのバイト数。
- DB の `options` 列の JSON にも `http` を保存できる（`{"tls", "starttls", "starttls_required", "allow_from", "http", "crowdsec", "targets", "balance", "health_check"}`。`crowdsec` は v0.3.2、`targets` / `balance` / `health_check` は v0.3.3 から）。`targets` が空でなければ `dist_addr` / `dist_port` は読まない（UI は `''` / `0` を入れる）。

## v0.4 の設定

v0.4.0 で形を決めて中身まで入れた設定（docs/DESIGN-v0.4.md。設計との違いはその「15. 実装での設計との違い」）。v0.4.0 では下の表の項目がすべて動き、`GET /capabilities` の `features` の v0.4 の項目はすべて true（`performance` はすべての項目の名前、`middlewares` に `geoip`、`services` に `outlier_detection`）。形が不正なら `400 invalid`。どれも省略でき、省略したときの動きは v0.3 と同じ。制御 API のクライアント証明書（`--tls-client-auth`・`--tls-client-ca`、トークンの `client_cert`）の組み合わせの誤りは、守りが弱くならないように起動を止める設定のエラー。

| 項目 | 場所 | 形 | features |
|---|---|---|---|
| ラベル（#28・#166） | ルールの `labels` | `{キー: 値}`。キーは英数字と `._/-`（63 文字まで）、値は 253 文字まで、16 個まで。動きには使わない（ログ・`/metrics`） | `labels` |
| L4 の制限（#165） | ルールの `limits` | `max_connections`、`per_source`（`prefix_v4`・`prefix_v6`・`max_connections`・`new_connections`・`packets`（udp だけ）・`max_sources`）。速さは `{average, period, burst}`（L7 の `rate_limit` と同じ） | `limits` |
| 帯域（#166） | ルールの `bandwidth` | `upload`・`download`（`"10Mbps"`、8kbps〜100Gbps）、`burst`（`"1MiB"`）、`per_source`（`upload`・`download`・`prefix_v4`・`prefix_v6`・`max_sources`）。TCP は待たせ、UDP は捨てる | `bandwidth` |
| GeoIP（#168。下の「GeoIP」） | ルールの `geoip`、ミドルウェアの `geoip`、`global.geoip` | `allow_countries`・`deny_countries`（ISO 3166-1 alpha-2）、`allow_asns`・`deny_asns`、`unknown`（`allow` / `deny`）。`global.geoip` は `country_db`・`asn_db`（mmdb）・`check_interval`・`log_country`。国のリストは `country_db`、ASN のリストは `asn_db` が要る | `geoip`、`middlewares` の `geoip` |
| 受け身のヘルスチェック（#170。下の「受け身のヘルスチェック」） | ルールの `outlier_detection`（L4。`http` のルールでは `invalid`）、`http.services.<名前>.outlier_detection` | L4：`consecutive_failures`・`short_lived`・`ejection_time`・`max_ejection_time`・`max_ejected_percent`。L7：`consecutive_5xx`・`consecutive_gateway_failures`・`failure_percent`・`min_requests`・`window`・`ejection_time`・`max_ejection_time`・`max_ejected_percent` | `outlier_detection`、`services` の `outlier_detection` |
| performance（#194・#184） | `global.performance` | `workers`、`udp_shards`（1〜64 か `auto`）、`cpu_affinity`（`none` / `auto` / `"0-3,6"`）、`busy_poll_usecs`、`splice`（`enabled`・`after`・`full_reads`・`pipe_size`）、`xdp`（#260、カーネルでの転送。下の「performance」）、`dpdk`（#261、DPDK のデータプレーン。`--features dpdk` のビルドだけ）。項目ごとに、設定ファイル → 環境変数 `RPROXY_WORKERS`・`RPROXY_UDP_SHARDS`（数か `auto`）・`RPROXY_CPU_AFFINITY`・`RPROXY_BUSY_POLL_USECS`・`RPROXY_SPLICE*` → 既定の順。再起動まで効かない。下の「performance」 | `performance`（効く項目の名前。すべて） |
| ルールの組（#28） | `GET /rulesets`、`GET` / `PUT` / `DELETE /rulesets/{name}` | 下の「ルールの組・状態・readiness」 | `rulesets` |
| 状態（#28） | ルールの表示の `conditions` | `[{"type","status","reason","message","last_transition"}]`。type は `Accepted`・`Programmed`・`ResolvedRefs`・`BackendsHealthy`（下の「ルールの組・状態・readiness」） | `conditions` |
| readiness（#28） | `GET /readyz` | 認証なし。`200 {"ready": true}` / `503 {"ready": false, "reason": "starting" \| "draining"}` | `readyz` |
| 変更前の差分（#169） | `?dry_run=true`（`POST /rules`・`PATCH`・`DELETE`・`PUT /rulesets/{name}`・`POST /config/reload`）、`POST /config/plan`、`--check-config --diff` | 応答は `{"dry_run","action","change","rule","before","after","diff":[{"path","before","after"}],"warnings"}`。`change` は `none`・`in_place`・`recreate` | `dry_run` |
| API で作ったルールの保存（#144） | トークンの `persist: true`、テーブル `rproxy_rules`、`--node-name` | 表示に `origin: "api"`・`persisted`・`created_by`・`created_at` | `persistence` |
| 制御 API の守り（#167） | `--tls-client-ca`・`--tls-client-auth`、トークンの `client_cert`、`--token-warn-days`、`--api-lockout-failures`・`--api-lockout-window`・`--api-lockout-duration` | `client_cert` はトークンの `sha256` の代わり、両方あれば両方が要る。期限が近いトークンは `token.expiring`、続けて失敗した送信元は `429 locked_out`（既定で有効）。上の「制御 API の守り」 | `client_cert_auth`、`token_expiry`、`api_lockout` |
| 再起動なしの更新・自動更新（#174） | SIGUSR2・`POST /admin/upgrade`、`--handoff-*`、`RPROXY_UPDATE*`、`GET` / `POST /admin/update`、`rproxy-api launch` | 同じマイナーの中で待ち受けのソケットを新しいプロセスに渡す。自動更新は署名（minisign）を確かめてから。docs/UPGRADE.md | `handoff`、`self_update` |

- `limits`・`bandwidth`・`geoip`・`outlier_detection`・`labels` は `PATCH` で付けると丸ごと置き換える（`{}` で外す、省けば今のまま）。DB の `options` でも同じ形で読む。
- ルールの `stats` に `limited`（#165）と `counters_since`（#166、数え始めの Unix 秒。引き継ぎでは変わらない）が出る（動いているルール）。数はメモリにだけあり、再起動（異常終了の後も）では 0 から数え直す（`counters_since` も起動の時刻になる）。`stats.targets[]` に `ejected_until`（外していなければ null）・`ejections`（#170）が出る。
- トークンの入れ替え：新しいトークンを足して SIGHUP、クライアントを切り替えてから古いトークンを消して SIGHUP（`expires` を付けておくと `token.expiring` で知らせる）。詳しくは上の「制御 API の守り」。

### performance（`global.performance`、#194・#184）

```yaml
global:
  performance:
    workers: 8              # tokio のワーカースレッドの数（既定：使える CPU の数。cpu_affinity の一覧があればその数）
    udp_shards: auto        # UDP のポートごとの SO_REUSEPORT のソケットの数。1〜64 か auto（= workers）。既定 1
    cpu_affinity: none      # none・auto（ワーカー i を i 番目の CPU に固定）・"0-3,6"（ワーカーを一覧の CPU に順に固定し、ほかのスレッドは一覧の中で動かす）
    busy_poll_usecs: 0      # 待ち受けのソケット（受け付けた接続も引き継ぐ）の SO_BUSY_POLL（マイクロ秒）。0〜1000、0 で使わない
    splice: {enabled: true, after: 0, full_reads: 4, pipe_size: 0}   # L4 の平文の TCP の splice(2)（docs/PERFORMANCE.md）
    xdp:                    # UDP の L4 を XDP / AF_XDP で（#260。オプトイン、起動時の試験に通ったときだけ使う）
      mode: off             # off（既定）・af_xdp（受信・送信を XSK で）・native（XDP のプログラムだけで転送）
      interfaces: [eth0]    # 使う NIC（省けばルールの待ち受けアドレスから決める）
      attach: auto          # auto・driver（ネイティブ）・generic（skb）
      zero_copy: auto       # auto・true・false
      queues: auto          # 使う RX キューの数（1〜256 か auto）
      ring_size: 2048       # XSK の ring の大きさ（64〜16384 の 2 のべき）
      frame_size: 4096      # UMEM の 1 フレーム（2048 か 4096）
      batch: 64             # 1 回にまとめるパケットの数（1〜1024、ring_size 以下）
      busy_poll: false      # SO_PREFER_BUSY_POLL
      fallback: true
    dpdk:                   # L4 の UDP を DPDK で（#261、実験。--features dpdk のビルドだけ。docs/PERFORMANCE.md）
      enabled: false        # 既定 off
      eal_args: []          # EAL にそのまま渡す（例 ["--in-memory", "--file-prefix=rproxy"]）。-l・-a・--vdev は下の項目から作るので書かない
      lcores: "2-5"         # 転送に専有する CPU（enabled のとき必須。cpu_affinity と重ねない）
      ports:                # pci か vdev のどちらか
        - pci: "0000:3b:00.0"         # vfio-pci に付け替えた NIC（vdev なら "net_tap0,iface=dtap0"・"net_af_packet0,iface=eth1" など）
          rx_queues: 4                # 1〜64、既定 1（RSS で lcore に配る）
          tx_queues: 4                # 1〜64、既定 1。lcore の数以上
          rx_desc: 1024               # 64〜16384、既定 1024
          tx_desc: 1024
          addresses: ["198.51.100.2/24"]   # ポートの IPv4 のアドレス（enabled のとき必須）。UDP のルールはここで待ち受ける
          gateway: 198.51.100.1       # ほかのネットワークへの次の宛先（ポートのネットワークの中）
      mempool: { mbufs: 65535, cache: 256 }   # mbufs 1023〜16777216、cache 512 まで（mbufs / 1.5 まで）
      hugepages: { size: 2MB }       # 2MB か 1GB。起動の前に空きを確かめるだけ（用意はホストで）
      burst: 32             # 1〜512
      fallback: true        # 使えないとき今の処理に戻る（false なら起動を止める）
```

- 項目ごとに、設定ファイル → 環境変数・引数（`RPROXY_WORKERS`・`RPROXY_UDP_SHARDS`・`RPROXY_CPU_AFFINITY`・`RPROXY_BUSY_POLL_USECS`・`RPROXY_SPLICE`・`RPROXY_SPLICE_AFTER`・`RPROXY_SPLICE_FULL_READS`・`RPROXY_SPLICE_PIPE_SIZE`）→ 既定の順で決める。`splice` の中も項目ごと。どれも起動のときだけ決まり、ファイルを変えたら `restart_needed` に出る。
- 起動時に `event = "performance"` の行に、効いている値と出どころ（`sources`：`workers=file` など）を出す。ワーカーのスレッドの名前は `rproxy-wrk-<番号>`。
- `cpu_affinity` の一覧の CPU が存在しない・このプロセスが使えない（cgroup・taskset）ものは除いて `degraded`（`part: global.performance.cpu_affinity`）。一覧が `workers` より少ないのは設定の誤り。
- `busy_poll_usecs` を `net.core.busy_read` より大きくするには `CAP_NET_ADMIN` が要る。設定できなければ `degraded` を 1 回出して普通に待つ。
- `xdp`（#260）：環境変数 `RPROXY_XDP_MODE`・`RPROXY_XDP_INTERFACES`（カンマ区切り）・`RPROXY_XDP_ATTACH`・`RPROXY_XDP_ZERO_COPY`・`RPROXY_XDP_QUEUES`・`RPROXY_XDP_RING_SIZE`・`RPROXY_XDP_FRAME_SIZE`・`RPROXY_XDP_BATCH`・`RPROXY_XDP_BUSY_POLL`・`RPROXY_XDP_FALLBACK` でも指定できる（項目ごとに設定ファイルが先）。値の誤りは設定の誤りで起動を止める。
  - 起動時に、求められた速い道ごとにテストデータを実際に流して確かめてから使う（カーネルの版では決めない）。結果は機能ごとに `event = "performance.probe"` の行（`feature`・`requested`・`active`・`mode`・`reason`・`tests`）と `GET /capabilities` の `performance`（`{"xdp": {"requested", "active", "mode", "reason"}}`）に出る。使えなければ `degraded`（`part: global.performance.xdp.mode`、`reason`）を出して今の処理で動く。`fallback: false` なら起動を止める。何も求めなければ何も試さない。
  - 動いている間は数えたり見張ったりしない。速い道の操作が失敗して接続を今の処理に戻したときだけログに出す。
  - `rproxy-api --check-kernel`（`--config` / `RPROXY_CONFIG` で何を求めているかを読む）：すべての速い道を同じテストで確かめて表で出す（`--check-kernel-format json` で JSON）。求めたものがすべて使えれば 0、そうでなければ 1 で終わる（導入前の確認・Kubernetes の initContainer）。
  - `dpdk`（#261）：環境変数はなし（設定ファイルだけ）。`features.performance` に `dpdk` があるのは `--features dpdk` のビルドだけで、ほかのビルドでは無視して `degraded`。起動時の試験（ヒュージページ・EAL・mempool・rproxy のループバックのポート `net_ring_rpchk` にテストのデータグラムを通して比べる・ポートの起動）も同じ枠組みで、`performance.probe`（`feature: dpdk`）・`degraded`（`part: global.performance.dpdk`）・`GET /capabilities` の `performance.dpdk`（`requested` は `on` / `off`、`mode` に DPDK の版・lcore・ポートのリンク）・`--check-kernel` の `dpdk.enabled=true` の行に出る。使えるときは、待ち受けのアドレスが `ports[].addresses` の UDP のルールを DPDK の lcore が転送する（ログの `conn.open` などに `path: dpdk`、ルールごとに `dpdk.rule`）。そのアドレスでは `source_ip` の `proxy_v1` / `proxy_v2` / `transparent`、`tls`（DTLS・sni）、`http` は使えない（`bind_failed`）。IPv4 だけ。要るもの：root（か vfio と hugetlbfs への権限）、ヒュージページ、NIC の vfio-pci への付け替え（docs/PERFORMANCE.md の手順）。
  - 要る権限は `CAP_BPF`（古いカーネルは `CAP_SYS_ADMIN`）と `CAP_NET_ADMIN`（AF_XDP は `CAP_NET_RAW` も）。docs/PERMISSIONS.md。この版では速い道で転送する処理は入っておらず、求めても理由つきで今の処理に戻る。AF_XDP は cargo の機能 `kernel-offload` のビルドで起動時の試験（`--check-kernel`）まで入っているが、試験に通っても転送には使わない（`active: false`。NIC・キューの調整と実機での測定が要るので保留、docs/PERFORMANCE.md）。
  - 平文の L4 TCP を eBPF の sockmap でカーネルの中で中継する案（`global.performance.ebpf`）は試して採らなかった（並列・両方向の大きな転送でカーネルのバックログが止まる。docs/PERFORMANCE.md）。設定にはない（書けば誤り）。

### 変更前の差分（dry run、#169）

- `POST /rules?dry_run=true`・`PATCH /rules/...?dry_run=true`・`DELETE /rules/...?dry_run=true`：実際の操作と同じ検証（同じ `400` / `403` / `404` / `409`）をして、`200` で差分を返す。何も変えない：待ち受けを開かず、名前解決もしない（証明書・秘密のファイルは読んで確かめる）。スコープ・`allow_listen_ports`・`acme:write` も実際の操作と同じ。`audit` のログには残さない。
  ```json
  {"dry_run": true, "action": "update", "change": "in_place", "rule": "tcp/0.0.0.0:443",
   "before": {<今のルールの表示>}, "after": {<POST /rules の本文の形>},
   "diff": [{"path": "remote_port", "before": 80, "after": 8080}], "warnings": []}
  ```
  - `action`：`create`・`update`・`delete`・`none`（変わらない）。
  - `change`：`update` の効き方だけを表す。`in_place`（接続を切らずに変わる。PATCH の変更はすべてこれで、PATCH で変えられないものは実際の操作と同じく `400 unsupported`）・`recreate`（待ち受けを作り直す。今の接続は切れる：`failed` のルールを動かすとき、設定ファイル・組の変更で PATCH では変えられないもの）。`create`・`delete`・`none` は常に `none`（`PUT /rulesets` の `results` と同じ。削除で切れる接続の数は `warnings`）。
  - `before` はルールの表示（`GET /rules/...` と同じ）、`after` はルールの形（`POST /rules` の本文の形。状態・統計・`origin` はない）。`diff` は形どうしを比べた、変わった項目の JSON のパス（`.` でつなぐ。配列は丸ごと）と前後の値。作成は `{}` から、削除は `{}` へ。
  - `warnings`：削除で切れる接続の数など。
- `POST /config/reload?dry_run=true`：設定ファイルを読んで、反映したら何が変わるかを返す（反映しない）。`POST /config/plan`：本文の設定（設定ファイルと同じ形の JSON）を同じように比べる（ファイルは読まない。設定ファイルを使っていなければ、固定ルールはまだないものとして比べる）。どちらもスコープ（`admin`）と Unix ソケットの決まりは `POST /config/reload` と同じ。
  ```json
  {"dry_run": true, "added": 1, "removed": 0, "changed": 1, "unchanged": 3, "failed": 0,
   "restart_needed": ["global.trusted_proxies"],
   "changes": [{"rule": "tcp/0.0.0.0:443", "action": "update", "change": "in_place", "diff": [...]}],
   "warnings": [{"rule": "...", "message": "..."}]}
  ```
  - 数は `POST /config/reload` の答えと同じ意味（`failed` は作られるが `failed` になるもの：この版で動かない設定、証明書を読めない、API のルールが同じアドレスを持っている）。`changes` は変わるルールだけ（変わらないものは `unchanged` の数だけ）。`restart_needed` は起動したときの `global` との違い。
  - 誤りがあれば、反映と同じく `400 {"code":"invalid","error","errors":[...],"warnings":[...]}`。
- `rproxy-api --check-config [PATH] --diff [--diff-api unix:/path|URL] [--diff-token-file FILE]`：検証に通ったら、動いている rproxy に `POST /config/plan` で問い合わせて差分を出す。問い合わせ先の既定は `RPROXY_API_SOCKET`、なければ `http://<RPROXY_API_ADDR の先頭（0.0.0.0 / :: なら loopback）>:<RPROXY_API_PORT>`（`RPROXY_TLS_CERT` があれば https で、その証明書を信頼する）。トークンは平文の 1 行のファイル（`admin` のスコープが要る）。
  - `text` の出力は検証の結果の後に 1 行に 1 つの変更（`+` 作成・`~` 変更（変わった項目）・`-` 削除、`!` 再起動が要る `global`）と `plan: N to add, ...`。`json` は `Report` に `plan`（上の答え）を足したもの。
  - 終了コード：検証の誤り・問い合わせの失敗（つながらない、断られた）は 1、差分があってもなくても成功なら 0。
- 組（`PUT /rulesets/{name}?dry_run=true`、#28）も同じ差分の作り方（`config::plan` の `in_place`・`rule_diff`）で、`results` の `action`・`change` の意味も同じ（`diff` は `update` だけ）。

### API で作ったルールの保存（#144）

- トークンファイルで `persist: true` を付けたトークン（YAML の書き方だけ。既定は false）で作ったルールは `origin: "api"` になり、rproxy のテーブル `rproxy_rules` に保存する。UI のテーブル（`forward_rules`）には書かない。UI 用のトークンには付けない（UI は自分の DB に保存するので二重になる）。
- 書くのは作成・変更・削除の応答の前。`api` のルールは、どのトークンで変えても・消しても行を書き直す・消す（行がルールと食い違わないように）。`persist: true` のトークンでも、`dynamic` のルール（UI・保存しないトークンのもの）を変えたときは保存しない。
- 表示：`origin: "api"` のルールに `persisted`（行が最新か）・`created_by`（作ったトークンの名前）・`created_at`（Unix 秒）、v0.5.5 から `updated_by`・`updated_at`（最後に変えたトークンと Unix 秒。行の列と同じ）。書けなかったとき（DB に届かない、テーブルがない）はルールを動かしたまま `persisted: false`、ログに `event = "degraded"`（`part: "db"`）。`RPROXY_DATABASE_URL` がなければ保存しない（`persisted: false`）。保存したら `rule.persist`（`action: save` / `delete`、`token`）。
- 起動時は UI の `forward_rules` を復元してから、`rproxy_rules` の自分の `node`（`--node-name` / `RPROXY_NODE_NAME`、既定はホスト名）の行を `origin: "api"` で復元する。同じキーが両方にあれば UI の行を使い、`restore.conflict`（warn）を出す。テーブルが読めなければ `degraded`（`part: "db"`）を出して、UI のルールだけで起動する。`spec_version` がこの版より新しい行は `restore.skip` で読み飛ばす。
- 書き込みの道（v0.4.14）：DB への仕事（ルール・組の書き込み、起動時と定期の読み込み、ノードのロック）はすべて 1 本の列に並び、1 つの係が 1 本の接続で順に実行する。API の変更は列に入れて確定（COMMIT）を待ってから答える（`persisted: true` は DB で確定したこと）。列がいっぱい（256 件）・DB に届かないときはすぐに `persisted: false` で答え、待ち続けない。
  - 書き込みは 1 件ずつのトランザクションで、接続のセッションは 1 つの文を 3 秒で終わらせる（`max_statement_time`・`innodb_lock_wait_timeout`・`lock_wait_timeout`）。止まったプロセスが送っていた書き込みも、6 秒（文と COMMIT）のうちに確定か取り消しで終わる（確定する前に接続が切れたものは MariaDB が取り消す）。
  - MySQL（MariaDB でない）：`max_statement_time` がなく（`max_execution_time` は SELECT だけ）、書き込みの文そのものには時間の上限がない。行のロック（`innodb_lock_wait_timeout`）とテーブルのメタデータのロック（`lock_wait_timeout`。既定は 1 年）を待つのは 3 秒までにするが、それ以外で長くかかる文は止めない。接続のときに `degraded`（`part: "db"`）を出す。kill の直後の起動が、まだ動いている書き込みより先に行を読むことがありうる（MariaDB を勧める）。
  - 接続はノードごとのロック（`GET_LOCK`。名前は `rproxy-node-` と `node` の SHA-256 の先頭 32 桁）を持つ。MariaDB はその接続の文を終えるまでロックを放さないので、起動時はロックを最大 8 秒待ってから行を読む（`kill -9`・OOM killer の直後の起動で、確定の途中だった書き込みより先に読まない）。セッションの `wait_timeout` は 30 秒で（空いている接続は 10 秒ごとに ping。ping はロックを持っているかも確かめる文で、接続が切れて開き直したときはそこでロックを取り直す）、ホストごと止まって閉じられなかった接続も MariaDB が 30 秒のうちに切る。8 秒で取れないとき：持っている接続が 15 秒より長く何もしていなければ（生きている rproxy は 10 秒ごとに文を送る）残った接続とみなし、読める行で復元して `restore.wait`（warn、持っている接続の `connection`・`host`・`idle_secs`）を出し、5 秒ごとにロックを試し、取れたら行と照らし直す。そうでなければ合わせて 40 秒まで待ち、それでも持っていて、その間に文を送っていれば（`PROCESSLIST` の `TIME` が 0 に戻る、文が始まる）同じ名前の生きているプロセスとみなして起動をやめる（下）。1 回目は文の途中、2 回目は 15 秒より短く何もしていない（文が間に終わった）ときは決められないので（MySQL では、落ちたホストの長い書き込みが終わったときもこう見える）、断らずにもう 20 秒待ってもう 1 回見る。それでも決められなければ断らずに `restore.wait` で起動する（v0.4.15、#307）。ロックを取ったプロセスは、取った時から（復元の前から）10 秒ごとに ping を送るので、復元に時間がかかっても生きて見える（v0.4.15、#307）。
  - 定期の照合（`RPROXY_PERSIST_CHECK_SECS`、既定 60 秒、0 でロックを持っていないときだけ）：列が空のとき、ロックを待たずに取れたら、まず書けなかったもの（`persisted: false` のルール・組、消せなかった行）を API の変更と同じように書き直し（1 回に 32 件まで、1 件失敗したらその回はやめる。API の変更は止めない）、次に行を読み、API の変更が途中でなく読んだ後に書き込みが列に入っていなければ、自分の `node` の行に合わせて `origin: "api"` のルール（組のものを除く）を作る・置き換える・消す（行が正：再起動で動くのは行のほう。1 回に 64 件まで。`persist.reconcile`）。UI・固定・組のルールには触らない（そのキーの行は `restore.conflict` を 1 回出して残す）。ルールにならない行（検証で落ちる）は `GET /rules` に `failed` として出し（v0.4.18、#327。下の「戻すときに検証で落ちたルール」）、行が変わるまで試さない。組（`rproxy_rule_sets`）は書き直すだけで、動いている組は変えない。取れなければ次の回に回す。
  - **`node` の名前はノードごとに違うこと**（既定はホスト名。`--node-name` / `RPROXY_NODE_NAME`）。DB があって、同じ名前のプロセスがほかに動いていると、後から起動した方は上の 40 秒（決められないときは 60 秒）の待ちの後に `persist.duplicate_node`（error、`phase: "startup"`、相手の `connection`・`host`、`--node-name` / `RPROXY_NODE_NAME` を設定するように）を出し、`fatal` で終わる（終了コード 1。ロックは取り上げない）。systemd のユニット（`Restart=on-failure`）ではこの誤りをログに出しながら再起動を繰り返すので、名前を直すか片方を止める。kill の後の残った接続（同じホストの `kill -9` は接続がすぐ閉じる。ホストごと止まったときは `wait_timeout` の 30 秒）では止まらない。引き継ぎ（SIGUSR2）の新しいプロセスは、古いプロセスがロックを持っていると知っているので確かめない。この確かめは待ち受け（固定ルール・制御 API）を開く前にするので、断られるプロセスは転送も API も始めない。
  - `RPROXY_NODE_NAME` を固定した配置で、新旧のプロセスが重なる入れ替え（blue/green、Kubernetes の `RollingUpdate` で `maxSurge` が 1 以上など）では、新しい方が断られる。古い方を先に止める（Kubernetes では `strategy: Recreate`）か、インスタンスごとに違う名前にする（その名前の行だけが戻ることに注意）。同じホストでの入れ替えは引き継ぎ（SIGUSR2）を使う。
  - DB に届かないあいだに起動して後からロックが取れないと分かったとき（相手が先にいた）は、止めずにロックを取らず（取り上げない）、その書き込みは `persisted: false` になり、ロックが 46 秒（`wait_timeout` と書き込みの時間より長く）取れないままなら `persist.duplicate_node`（error、相手の `connection`・`host`）を出す。書き込みが通ればそこで数え直す。
  - 照合が行を正とするのは、行が最新と分かっているルールだけ：書き込みは列に入れる前に「書きかけ」として覚え、通ったら消す。書きかけ・書けなかった（`persisted: false`）ルールと、消せなかった行のキーには、照合は行を当てない（書き直すだけ）。クライアントが応答の前に切れても（フロントのタイムアウトなど）、変更は最後まで（行を書くまで）進む。
  - 引き継ぎ（SIGUSR2）では、古いプロセスは状態の写しを取る前に途中の API の変更（ルール・組の作成・変更・削除）が終わるのを最大 10 秒待ち、写しから drain に入るまで変更を止める（v0.4.15、#305。写しが古いプロセスの最後の状態になる）。引き継ぎが始まる前に受け付けて順番を待っていた変更は、何も変えずに `503 upgrading` で断る（新しいプロセスに送り直す。古いプロセスでだけ動いて失われることはない）。10 秒で終わらない変更があれば引き継ぎをしない（`handoff.failed`。古いプロセスが動き続け、変更はそこで書かれる。自動更新はその版を悪い版にしない）。古いプロセスは drain に入るときに列を終えてから接続を閉じてロックを放し、新しいプロセスが取る。drain を待つ削除（`DELETE ?drain_secs`）は、行の削除を drain の前に列に入れ、drain のあいだはほかの変更もロックの手放しも止めない。古いプロセスで書けていなかったもの（`persisted: false` のルール・組、消せなかった行）は新しいプロセスに渡り、新しいプロセスが書き直す。
  - 列は trait（`config::persist::queue::PersistQueue`）の後ろにあり、今はプロセスの中の実装（上限つきの channel と 1 つのタスク）だけ。外の列（Redis など）に替えても呼び出し側は変わらない。
- テーブルの定義と GRANT は UI リポジトリの `db/` の migration に置く。rproxy が使う定義：

```sql
CREATE TABLE rproxy_rules (
  node         VARCHAR(255) NOT NULL,   -- RPROXY_NODE_NAME (default: the host name)
  protocol     VARCHAR(3)   NOT NULL,   -- tcp / udp
  listen_addr  VARCHAR(45)  NOT NULL,   -- IPv6 without brackets
  listen_port  INT UNSIGNED NOT NULL,
  spec         JSON         NOT NULL,   -- the rule in the shape of the body of POST /rules
  spec_version INT UNSIGNED NOT NULL DEFAULT 1,
  created_by   VARCHAR(255) NOT NULL,   -- token name
  created_at   DATETIME(3)  NOT NULL,
  updated_by   VARCHAR(255) NOT NULL,
  updated_at   DATETIME(3)  NOT NULL,
  PRIMARY KEY (node, protocol, listen_addr, listen_port)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON rproxy.rproxy_rules TO 'rproxy'@'%';
```

  `spec` はルールの形（`POST /rules` の本文の形、dry run の `after` と同じ）。`spec_version` は `spec` の読み方の版（今は 1）。時刻は DB のセッションのタイムゾーンで書き、`UNIX_TIMESTAMP` で読む。
### Gateway API 向けの L7・TLS（#224・#226〜#236）

rproxy-gateway（#28）が Gateway API の HTTPRoute・GRPCRoute・TLSRoute・BackendTLSPolicy を写すための設定。どれも省略でき、省略したときの動きはいままでと同じ。使えるかは `GET /capabilities` の `features` で分かる（`middlewares` に `cors`・`mirror`・`replace_host`、`services` に `protocol`・`tls`、`http_options` に下の名前、`tls_route_targets`）。

| 項目 | 場所 | 形 | features |
|---|---|---|---|
| ヘッダを足す（#224） | `headers` の `request` / `response` | `add: {名前: 値}` | `http_options` の `headers_add` |
| リダイレクトの状態コード（#226） | `redirect_scheme`・`redirect_regex` | `status`: 301・302・303・307・308 | `http_options` の `redirect_status` |
| ルートの時間の上限（#227） | `http.routes[].timeouts` | `{"request": "10s", "backend_request": "5s"}` | `http_options` の `route_timeouts` |
| Host の書き換え（#228） | ミドルウェア `replace_host` | `{"host": "one.example.org"}` | `middlewares` の `replace_host` |
| 転送先ごとのミドルウェア（#229、v0.4.3 で `cors`・リダイレクト・`mirror`） | `http.services.<名前>.servers[].middlewares` | `http.middlewares` の名前の一覧 | `http_options` の `server_middlewares`（使える種類は `server_middleware_kinds`） |
| ルートを選ぶ前のミドルウェア（v0.4.22、#386、GEP-5224 の listener のフィルタ） | `http.pre_routing` | `http.middlewares` の名前の一覧（書いた順） | `http_options` の `pre_routing`（使える種類は `pre_routing_kinds`） |
| CORS（#230） | ミドルウェア `cors` | `allow_origins`・`allow_methods`・`allow_headers`・`expose_headers`・`allow_credentials`・`max_age` | `middlewares` の `cors` |
| 状態コードでの送り直し（#231） | `retry` | `status: ["500", "502-504"]` | `http_options` の `retry_status` |
| ミラー（#232） | ミドルウェア `mirror` | `{"service": "<名前>", "percent": 20}` か `{"service": "<名前>", "fraction": {"numerator": 1, "denominator": 3}}` | `middlewares` の `mirror` |
| 転送先との HTTP/2（#233） | `http.services.<名前>.protocol` | `http1`（既定）・`h2`・`h2c`・`auto` | `services` の `protocol` |
| サービスごとの転送先の TLS（#236） | `http.services.<名前>.tls` | `server_name`・`ca_file`・`subject_alt_names`・`cert_file`・`key_file`・`chain_file`・`insecure_skip_verify`・`key_exchange`（v0.4.25） | `services` の `tls`（`key_exchange` は `tls_key_exchange`） |
| 名前ごとの複数の宛先（#234） | `tls.routes[]` | `targets: [{addr, port, weight, backup}]`・`balance`（`remote_addr` / `remote_port` の代わり） | `tls_route_targets` |
| 名前ごとの転送先への TLS（v0.4.7、TLSRoute の終端の BackendTLSPolicy） | `tls.routes[].upstream` | ルールの `tls.upstream` と同じ項目（`tls`・`server_name`・`ca_file`・`cert_file`・`key_file`・`chain_file`・`insecure_skip_verify`）。tcp の `terminate` の passthrough でない route だけ。あればその route ではルールの `tls.upstream` の代わりに使う（`tls: false` なら平文）。ファイルはルールの作成・変更のときに読む | `tls_route_upstream` |
| 名前ごとの送信元 IP の渡し方（v0.4.13、#297） | `tls.routes[].source_ip` | `proxy`・`proxy_v1`・`proxy_v2`。TLS を終端しない route（`terminate` の `passthrough` の route、`sni` のルールの route）だけ。省けばルールの `source_ip`（下の「`tls.routes[]` の `source_ip`」） | `route_source_ip` |
| クライアント証明書を確かめない（#238、`AllowInsecureFallback`） | `tls.client_auth.mode` | `optional_no_verify`（上の「証明書を確かめない `optional_no_verify`」） | `client_auth_modes` |
| 固定の状態コードの転送先（#235） | `http.services.<名前>.servers[]` | `{"status": 500, "weight": 1}`（`url` の代わり） | `http_options` の `server_status` |
| 421 Misdirected Request（v0.4.3） | `tls.misdirected` | `{"groups": [["*"], ["b.example"], ["**.w.example"]]}` | `http_options` の `misdirected` |
| 外部の認可（v0.4.3、`ExternalAuth`） | ミドルウェア `forward_auth` | `service`・`path`・`client_request`・`allow_status`・`response_headers: ["*"]`・`forward_body`・`protocol: grpc`（上の「`forward_auth`」） | `forward_auth` |

例（HTTPRoute 1 つの規則を写したもの）：

```json
{
  "routes": [{
    "name": "r0", "match": "Host(`app.example`) && PathPrefix(`/api/`)",
    "service": "r0", "middlewares": ["r0-hdr", "r0-cors", "r0-mirror", "r0-retry"],
    "timeouts": {"request": "10s", "backend_request": "2s"}
  }],
  "services": {
    "r0": {
      "protocol": "h2c",
      "servers": [
        {"url": "http://10.1.0.5:8080", "weight": 5, "middlewares": ["r0-b0"]},
        {"url": "http://10.1.0.6:8080", "weight": 5, "middlewares": ["r0-b0"]},
        {"status": 500, "weight": 10}
      ]
    },
    "r0-shadow": {"servers": [{"url": "http://10.1.0.9:8080"}]},
    "tls-svc": {"servers": [{"url": "https://10.1.0.7:8443"}],
      "tls": {"server_name": "abc.example.com", "ca_file": "/var/run/rproxy-gateway/certs/0123456789abcdef.crt",
              "subject_alt_names": ["abc.example.com", "spiffe://abc.example.com/test-identity"]}}
  },
  "middlewares": {
    "r0-hdr": {"headers": {"request": {"set": {"X-Header-Set": "v"}, "add": {"X-Header-Add": "v"}, "remove": ["X-Header-Remove"]}}},
    "r0-b0": {"headers": {"request": {"set": {"Backend": "v1"}}}},
    "r0-cors": {"cors": {"allow_origins": ["https://www.foo.com", "https://*.bar.com"], "allow_methods": ["GET", "OPTIONS"],
                         "allow_headers": ["x-header-1"], "expose_headers": ["x-header-3"], "allow_credentials": true, "max_age": 3600}},
    "r0-mirror": {"mirror": {"service": "r0-shadow", "percent": 20}},
    "r0-retry": {"retry": {"attempts": 4, "status": ["500", "502-504"], "initial_interval": "100ms"}},
    "r0-host": {"replace_host": {"host": "one.example.org"}},
    "r0-redirect": {"redirect_regex": {"regex": "^http://([^/:]+)(:\\d+)?/(.*)$", "replacement": "https://$1/$3", "status": 303}}
  }
}
```

- **`headers` の `add`**（#224）：同じ名前のヘッダ（大文字小文字を区別しない）があれば、その値（複数のフィールドなら `,` でつないだもの）の後ろに `,` で足して 1 本にする（`a` → `a,v`）。なければ足す。順は `remove` → `set` → `add`。転送先へ（`request`）も応答へ（`response`）も同じ。
- **リダイレクトの `status`**（#226）：指定すると、`permanent` とメソッドによる切り替え（GET・HEAD 以外は 308 / 307）より優先する。301・302・303・307・308 のほかは `400 invalid`。
- **ルートの `timeouts`**（#227）：`0s` は上限なし（省略と同じ）。
  - `request`：リクエストを受けてから応答の本文を送り終えるまで（ミドルウェア・`retry` の送り直し・待ち時間を含む）。応答ヘッダの前に過ぎたら 504（`event: "http.error"`、`error: "request timed out"`）。応答ヘッダの後に過ぎたら応答を途中で切る（HTTP/1.1 は接続を閉じる、HTTP/2 は RST_STREAM、HTTP/3 はストリームのリセット。完全な応答に見せない）。
    - v0.4.19 までは、上のとおり書いていたがミドルウェアの中では効いていなかった（数え始めはルートの照合の後でも、期限を見るのは転送先へ送るところからだった）。v0.4.20（#356）から、ミドルウェア（本文を読み切る `buffering`・`forward_auth` の `forward_body`、認証サーバ・OIDC のプロバイダへの問い合わせ、`cache` の答えを待つあいだなど）にも効く。ミドルウェアのあいだに過ぎたら 504（`error: "request timed out in the middlewares"`、アクセスログの `refused_by: request_timeout`）。前にある `circuit_breaker` はこれを転送先の失敗に数えない。
  - `backend_request`：転送先への 1 回の送信の、送り始めから応答の本文の終わりまで。応答ヘッダの前に過ぎたら 504（`retry` が送り直せるなら次の転送先へ）。応答ヘッダの後は `request` と同じく切る。このルートではサービスの `timeouts.response` の代わりに使う（`timeouts.connect` はそのまま）。
  - 101（WebSocket など）の後の中継は数えない。
- **`replace_host`**（#228）：転送先へ送る `Host`（HTTP/2 の転送先なら `:authority`）を `host`（`host[:port]`）にする。サービスの `pass_host_header` より優先。`X-Forwarded-Host` はクライアントが送った値のまま。`match` には効かない（ルートを選んだ後に働く）。
- **ルートを選ぶ前のミドルウェア**（v0.4.22、#386。Gateway API の listener の `filters.requests`、GEP-5224）：`http.pre_routing` に `http.middlewares` の名前を並べると、そのルールが受けた**すべての**リクエストに、ルートの照合の前に書いた順で働く（`default` のリクエストにも）。
  - ルートは、それらが変えた後のパス・ヘッダ・メソッドで 1 回だけ照合する（例：`forward_auth` の `response_headers` で写した認可サーバのヘッダを `Header(...)` で見てルートを選ぶ。`strip_prefix` などで変えたパスで照合する）。
  - `Host`・`:authority` の変更は効かない：照合にも転送先にも、クライアントが送った値を使う（ミドルウェアが変えたら元に戻す。5xx で断ることはしない）。待ち受け（ルール）の選び直しもしない。
  - 答えたもの（`forward_auth` の認可サーバの 401 / 403 など、`ip_allow` の 403、リダイレクト）はそのまま返し、ルートの照合には進まない。どのルートにも合わないリクエストでも、404 や `default` の前に断る。
  - 応答へは逆の順で、ルートのミドルウェアの応答側の後に働く（`headers` の `response`・`cors`・`compress`・`errors`・`circuit_breaker` の結果など）。
  - ルートの `timeouts.request` はリクエストを受けたとき（ルートを選ぶ前のミドルウェアの前）から数える。ルートはまだ決まっていないので、ルートを選ぶ前のミドルウェアのあいだは止めず（`forward_auth` の `timeout` などそれぞれの上限）、照合の後で過ぎていれば、ルートのミドルウェアも転送先も通さずにすぐ 504（`refused_by: request_timeout`）。`circuit_breaker` は 1 つのリクエストを 1 回数え、ファイルの枠の 503（`BudgetRefused`）と時間切れの 504 は転送先の失敗に数えない（ルートのミドルウェアと同じ）。
  - 使える種類：`redirect_scheme`・`redirect_regex`・`ip_allow`・`headers`・`strip_prefix`・`add_prefix`・`replace_path`・`replace_path_regex`・`respond`・`rate_limit`・`in_flight`・`crowdsec`・`compress`・`buffering`・`circuit_breaker`・`errors`・`basic_auth`・`forward_auth`（`forward_body` も）・`oidc`・`geoip`・`cors`。ルート・転送先に結びつく `retry`・`mirror`・`cache` と、Host を変える `replace_host` は置けない（`400 invalid`）。一覧は `features.pre_routing_kinds`、使えるかは `features.http_options` の `pre_routing`。
  - 1 つのミドルウェアは 1 つのリクエストに 1 回だけ働く：ルートの `middlewares` にも同じ名前があれば、ルートではリクエスト側も応答側も飛ばす（`circuit_breaker`・`in_flight`・`basic_auth` などが 2 回目で壊れないように。rproxy-gateway は listener とルートに同じ ExtensionRef を置ける）。`pre_routing` の中で同じ名前を 2 回書くと `400 invalid`。飛ばすのはルートの `middlewares` だけで、転送先ごとの `servers[].middlewares` は同じ名前でも働く。ルートの `cache` の検証（後ろに置けない種類など）も、飛ばした後の並びで見る。
  - パスを変えたら、照合の前にもう一度正規化する（#320 と同じ。`http.strict_path` の確かめも。`http.raw_path` のルールは正規化しない）。`strip_prefix` で `/../admin` になっても `/admin` として照合する。正規化できないパスは 400（`refused_by: bad_path`）。
  - 認証（`basic_auth`・`forward_auth`・`oidc`）を置くと、どのルートの `cache` にも `share_after_auth: true` が要る（ルートの中で前に置いたときと同じ。#340）。
  - ACME の HTTP-01 の答え、421（`tls.misdirected`）、400（`bad_path`・`strict_path`）は、これより前に答える。
  - アクセスログの `route` は選んだルート（断ったときは選ぶ前なので `(none)`）、`refused_by`・`middleware` は断ったミドルウェア。
  - 空（既定）のときは今までと同じ。
- **転送先ごとのミドルウェア**（#229）：`servers[].middlewares` のミドルウェアは、その転送先へ送るリクエストにだけ、ルートのミドルウェアの後に働く（`retry` の送り直しでは、送り直す先の転送先のもの）。応答へは逆の順で、ルートのミドルウェアの応答側より先に働く。使える種類は `headers`・`replace_host`・`strip_prefix`・`add_prefix`・`replace_path`・`replace_path_regex`、v0.4.3 から `cors`・`redirect_scheme`・`redirect_regex`・`mirror`・`forward_auth`（ほかは `400 invalid`。`features.server_middleware_kinds` に一覧）。
  - v0.4.3 で足した種類（Gateway API の backendRef の `CORS`・`RequestRedirect`・`RequestMirror` のフィルタ）：`cors` はその転送先に当たったプリフライトに答え、その転送先の応答に CORS のヘッダを付ける。`redirect_scheme`・`redirect_regex` はその転送先に当たったリクエストに転送先へ送らずリダイレクトで答える（`retry` の送り直しはしない）。`mirror` はその転送先へ送るリクエストの写しを、そこまでのミドルウェア（ルートのもの、その転送先の前のもの）を通った形で `service` の転送先へも送る（`X-Forwarded-*` もそのまま。1 つのリクエストで 1 回だけ：`retry` の送り直しでは、最初に `mirror` のある転送先に当たったときだけ）。本文は流れてくるそのまま、`buffering` で読み切った本文はそれを写す。`mirror` の先のサービスの転送先が自分で `mirror` を持つと `400 invalid`（写しを写さない）。
- **`cors`**（#230）：
  - `allow_origins`：`https://www.foo.com`（スキーム・ホスト・ポートの完全一致、大文字小文字を区別しない）、`*`（すべて）、`https://*.bar.com`（`*` は 1 文字以上の何にでも一致。`.` を含む）。`*` は先頭のラベルとしてだけ書ける（`https://*bar.com` は `evilbar.com` に一致してしまうので `400 invalid`。セキュリティレビュー L13）。`*` と `allow_credentials: true` を同時に書くと、どのサイトにも資格情報つきのリクエストを許すことになるので `config.warning` を出す（Gateway API の決まりどおり `Origin` をそのまま返す）。
  - プリフライト（`OPTIONS` で `Origin` と `Access-Control-Request-Method` があるもの）は、オリジンを許すなら rproxy が 204 で答える：`Access-Control-Allow-Origin`（`allow_origins` が `*` で `allow_credentials` が false なら `*`、ほかは `Origin` の値）、`Access-Control-Allow-Methods`（`allow_methods` をカンマ区切りで。`*` なら、`allow_credentials` のときは求められたメソッド、そうでなければ `*`）、`Access-Control-Allow-Headers`（同じく。`*` なら `allow_credentials` のときは `Access-Control-Request-Headers` の値）、`Access-Control-Expose-Headers`、`Access-Control-Max-Age`（`max_age` があれば）、`Access-Control-Allow-Credentials: true`（`allow_credentials` のとき）、`Vary: Origin`。許さないオリジンのプリフライトも rproxy が 204 で答え、CORS のヘッダは付けない（`Vary: Origin` だけ。転送先へは送らない。#238。転送先が許してしまわないように）。`Origin` のない `OPTIONS` はプリフライトではないので転送先へ。
  - ふつうのリクエストは転送先へ送り、オリジンを許すなら応答に `Access-Control-Allow-Origin`・`Access-Control-Allow-Credentials`・`Access-Control-Expose-Headers` を付ける（転送先が返した同じ名前のヘッダは置き換える）。`Vary: Origin` は許さないオリジン・`Origin` のないリクエストにも付ける（v0.4.19、#340。前は許したときだけ）。`allow_origins` が `*` で `allow_credentials` が false のとき、`Access-Control-Allow-Origin` は `*` だが、資格情報（`Cookie` か `Authorization`）付きのリクエストには `Origin` の値を返す（v0.4.12 から。Gateway API v1.5 の conformance の期待。v1.6 はどちらでもよい）。`Access-Control-Allow-Credentials` は付けないので、ブラウザがその応答を使わないのは前と同じ。
  - `headers` の `cors` はいままでのまま。
- **`retry` の `status`**（#231）：転送先がこの状態コード（`"500"`・`"502-504"` のような値か範囲）を返したら、その応答を捨てて次の転送先へ送り直す（`balance` で選び直すので、転送先が 1 つなら同じ転送先へ。#238）。最後の回の応答はそのまま返す。送り直せる条件（冪等なメソッド、本文がないか `buffering` で読み切ったもの、Upgrade でない）と `attempts`（最初の 1 回を含む回数）・`initial_interval`（待ち時間。回ごとに倍）はいままでと同じ。Gateway API の `attempts` は送り直しの回数なので、写すときは `attempts + 1`。
- **`mirror`**（#232）：
  - 転送先へ送るリクエストの写しを、`service`（`http.services` の名前）の転送先へも送る。写しはルートの `middlewares` でそこまでのミドルウェアを通った形（ヘッダの書き換えの後ろに書けば書き換えた形）。`Host` は `service` の `pass_host_header` に従う。
  - `percent`（0〜100）か `fraction`（`numerator` / `denominator`、`denominator` の既定 100）の割合だけ写す（両方は `400 invalid`。省略で全部）。割合は数で揃える（無作為ではなく、`n` 件目を黄金比で散らす）。
  - ミラーの応答は読み捨て、つながらない・遅い・失敗はクライアントの応答に影響しない（ログは `event: "http.mirror"` の debug）。本文は流れてくる分を写し、ミラーが追いつかない（64 フレーム分たまった）ときはミラーの送信だけを途中で止める。
  - v0.4.20（#356）：1 つの `mirror` が同時に送る写しは `max_in_flight`（既定 64、1〜10000）件まで。写しは出来るだけのもので、おおよそ `max_in_flight` ÷ ミラーの応答の時間（64 件・100 ms なら毎秒 640 件）を超えると写さないものが出る。いっぱいなら写さず、`stats.http.mirror_dropped`（ルートごとは `routes.<名前>.mirror_dropped.<ミドルウェア>`）と `/metrics` の `rproxy_http_mirror_dropped_total{protocol,listen,route,middleware}` に数える。写し 1 件のやり取り（リクエスト・本文・応答）は 10 秒まで（クライアントの応答とは関係なく打ち切る）。応答の本文は 1 フレームずつ読み捨てる（ため込まない）。
  - 前のミドルウェアが答えたリクエスト（リダイレクト・拒否）は写さない。1 つのルートに複数書ける。
- **`protocol`**（#233）：
  - `http1`（既定）：いままでどおり HTTP/1.1。
  - `h2`：`https://` の転送先と TLS（ALPN `h2`）の HTTP/2。転送先が `h2` を選ばなければ 502。
  - `h2c`：`http://` の転送先と、前置きから始める HTTP/2（prior knowledge）。
  - `auto`：`https://` の転送先は ALPN で `h2` と `http/1.1` を提示して、転送先が選んだほうで話す。`http://` の転送先は HTTP/1.1。
  - `h2` は `http://`、`h2c` は `https://` の転送先とは組み合わせられない（`400 invalid`）。
  - HTTP/2 の転送先とは、接続を多重化して使い回す（閉じられたら次のリクエストでつなぎ直す）。1 本の接続に 100 件を超えて流すときは、転送先ごとに 8 本まで接続を足す。それでも空きがなく、転送先の `SETTINGS_MAX_CONCURRENT_STREAMS` で本文のあるリクエストがストリームを得られないときは、`timeouts.connect` の間待って 504（セキュリティレビュー M6：遅い本文で全部のリクエストが止まらないように）。接続を開くのは一度に 1 つで、空きのある接続を使うリクエストは待たない。`source_ip: transparent` のルールではクライアントごとに新しい接続。
  - トレーラーは両方向にそのまま流す（gRPC の `grpc-status` など）。クライアントの `TE` に `trailers` があれば、HTTP/2 の転送先へ `te: trailers` を渡す（ほかのホップごとのヘッダはいままでどおり取り除く）。
  - `timeouts`・`retry`・`health_check`（HTTP/2 で `GET`）・`outlier_detection`・`sticky` は HTTP/1.1 の転送先と同じ。HTTP/2 の転送先への Upgrade（WebSocket）は 502。
  - gRPC：クライアントは HTTP/2（TLS か h2c）で rproxy につなぐ。サービス・メソッドの一致は `Path(`/<package.Service>/<Method>`)`・`PathPrefix(`/<package.Service>/`)` で書く。
- **サービスの `tls`**（#236）：
  - そのサービスの `https://` の転送先には、ルールの `tls.upstream` の代わりにこれを使う（項目ごとに混ぜない）。平文の HTTP のルール（`tls` なし）でも使える。
  - `server_name`：SNI と、証明書で確かめる名前（既定は URL のホスト）。`ca_file`：転送先の証明書を確かめる CA（既定は Mozilla のルート）。`subject_alt_names`：指定すると、証明書の SAN の DNS 名か URI（`spiffe://...` など）のどれかがこの一覧にあることを確かめる（`server_name` での名前の確認の代わり。署名・期限は確かめる）。`cert_file`・`key_file`（・`chain_file`）：転送先へ出すクライアント証明書。`insecure_skip_verify`：確かめない（試験用）。`key_exchange`（v0.4.25、#439）：転送先へ出す鍵交換（`post_quantum` / `classic`。`tls.upstream` と同じ。省略は `global.tls_client.key_exchange`）。
  - ファイルはルールを作る・変えるときに読む（変わったファイルはルールの変更で読み直す。rproxy-gateway は中身のハッシュの名前にする）。`http://` の転送先だけのサービスに書いても使わない。
- **`tls.routes[]` の `targets`**（#234）：`remote_addr` / `remote_port` の代わりに `targets`（ルールの `targets` と同じ形、`weight`・`backup` も同じ）と `balance`（`round_robin`（既定）・`least_conn`・`failover`）。どちらか一方が要る（両方・どちらもなしは `400 tls_config`）。接続できない宛先は次の宛先へ移り、10 秒外す（ルールの `targets` と同じ）。`passthrough` の route、`sni` のルールの route のどちらでも使える。名前の再解決もルールの `targets` と同じ。ポート範囲のルールでは各宛先のポートも同じだけずれる。
- **`servers[]` の `status`**（#235）：`url` の代わりに `status`（100〜599）を書くと、その転送先に当たったリクエスト（`weight` の割合）に rproxy がその状態コードで答える（本文は `500 Internal Server Error` のような文）。ヘルスチェック・`outlier_detection`・`sticky` の対象にしない（`sticky` のクッキーも付けない）。`url` と `status` はどちらか一方（両方・どちらもなしは `400 invalid`）。`middlewares` は付けられない。
- **`tls.misdirected`**（v0.4.3、Gateway API の `GatewayHTTPSListenerDetectMisdirectedRequests`）：同じポートの名前の違う HTTPS のリスナーを 1 つのルールにまとめたとき、HTTP/2 の接続の使い回し（connection coalescing。証明書の SAN にある別の名前のリクエストを同じ接続で送る）で、ほかのリスナーの名前のリクエストが届くのを 421 Misdirected Request（RFC 9110 §15.5.20）で断る。
  - `groups`：名前のパターンのグループの一覧（`tls.routes` と同じ書き方：完全一致・`*.`（1 階層）・`**.`（何階層でも）。`*` はどの名前にも一致するグループ。同じパターンを 2 か所に書くと `400 tls_config`）。名前は最も近いパターンのグループに入る（完全一致 → `*.` → 長い `**.` → `*`）。
  - 接続の TLS のサーバ名（SNI）と、リクエストの `Host`（HTTP/2・HTTP/3 は `:authority`、ポートを除く）がどちらもグループに入り、違うグループなら 421（ルートもミドルウェアも通らない。アクセスログは `route: "(none)"`・`refused_by: "misdirected"`）。どちらかがどのグループにも入らないとき（`*` のグループがなく、ほかのリスナーの名前でもない）と SNI のない接続は確かめず、いつものとおり `http.routes` で選ぶ（一致しなければ `http.default`、既定 404）。HTTP/1.1・HTTP/3 も同じ。
  - `http` と `tls.mode: terminate` のルールだけ（ほかは `400 tls_config`）。省略すれば確かめない（v0.4.2 までと同じ）。

### ルールの組・状態・readiness（Kubernetes のコントローラ向け、#28）

Kubernetes のコントローラ（別のリポジトリ `max3584/rproxy-gateway`）は、この API だけで rproxy を動かす。正確な形は `docs/openapi.json`（`GET /openapi.json`）。

**ルールの組（ruleset）**：`PUT /rulesets/{name}` に「その組のルールの全体」を毎回まとめて送ると、rproxy が今のルールとの差を当てる（宣言的。途中で落ちても次の PUT で揃う）。

- 名前は `[a-z0-9]([a-z0-9._/-]{0,251}[a-z0-9])?`（例 `k8s/default/web-gateway`）。パスの `/` はそのまま書く（`PUT /rulesets/k8s/default/web-gateway`）。
- 本文は `{"generation": <整数>, "rules": [<POST /rules と同じルール>...]}`（ルールは 10,000 個まで、本文は 32 MiB まで）。本文を読んで解析する `PUT` は同時に 2 つまで（ほかは 30 秒まで順番を待ち、待てなければ `503 busy`）、本文は 60 秒以内に届かなければ `408 timeout`（v0.4.20、#358）。同じキーのルールを 2 つ書くと `400 invalid`。
- 順番：まず全部を確かめ、どれかが通らなければ**何も変えない**。
  0. 持ち主（セキュリティレビュー M3）：組はそれを作ったトークン（`owner`）のもので、ほかのトークンは `admin` でなければ `PUT` / `DELETE` できない（`403`。v0.4.23 から `code` は `not_owner`、前は `forbidden`）。トークンの `allow_rulesets`（名前の先頭の一覧）の外の名前も `403`。rproxy の再起動のあと先に組を作られないように、コントローラのトークンには `allow_rulesets: [k8s/]` のように付け、ほかの `rules:write` のトークンには付けない名前にする。`generation` は 2^53 - 1 まで（`400 invalid`。JSON のクライアントが正しく読める数）。
  1. `If-Match`（あれば）：今の etag と違う、または組がまだないと `412 precondition_failed`。`*` は「組があれば」。ETag ヘッダの引用符つきの値でも、本文の `etag` の値そのままでもよい（`W/`・カンマ区切りも受ける）。
  2. `generation`：覚えている値より小さいと `409 stale_generation`（同じ値はよい）。
  3. 各ルールの形（`POST /rules` と同じ検証。この版で動かせない設定は `unsupported`）と、本文の中のルール同士の重なり（`400 invalid`）。
  4. 組の外のルールとの取り合い：設定ファイルのルールと同じキーは `409 static`、ほかの組のルールは `409 owned`、`POST /rules` で作ったルールや待ち受けが重なるルールは `409 already_exists`、制御 API のアドレスは `409 reserved`。
  5. 作る・変える・消すルールの待ち受けポートがトークンの `allow_listen_ports` の内か（外なら `403`。変えるルールは、今の待ち受けの範囲も内であること：狭めて範囲の外の待ち受けを消せないように。セキュリティレビュー M2）、ACME の証明書を使うルールには `acme:write`。
  6. 作る・変えるルールの証明書・秘密のファイルが読めるか（`400 tls_config` / `invalid`）。
  - 断るときの本文は `{"code","error","errors":[{"index","rule","code","message"}]}`。`code` と `error`（`rules[i]: ...`）は最初の問題、`errors` はルールの問題のすべて（`index` は本文の `rules` の何番目か）。
- 当て方：組から外れたルールを先に止め（接続は切れる）、変わったルールは PATCH で接続を切らずに変えられる違い（宛先・`balance`・`health_check`・時間・TLS・`allow_from`・`extra_listen_addrs`・`http`・`labels` などの v0.4 の設定）ならその場で変え（`change: in_place`）、そうでなければ（ポートの範囲・`source_ip`・`http` の有無）待ち受けを作り直す（`recreate`）。新しいルールは作り、変わらず動いているルールには触らない（`none`）。`failed` のルールは変わっていなくても作り直す。
- bind・名前解決に失敗したルールはそのルールだけ `failed` に登録して（理由は `conditions`）、残りは当てる。応答は `200` で、ルールごとの結果を返す：`{"name","generation","etag","dry_run":false,"results":[{"rule":"tcp/0.0.0.0:443","action":"create|update|delete|none","change":"none|in_place|recreate","state":"running|failed","error"}]}`（本文の順、その後に消したルール。`delete` には `state` がない）。応答の `ETag` ヘッダは `etag` を `"` で囲んだもの。
- etag は `g<generation>-<ルールの正規化した JSON（キーの順）の SHA-256 の先頭 16 桁>`。ルールか `generation` が変わると変わり、状態（`running` / `failed`）では変わらない。
- `?dry_run=true`：同じ確かめをして、変えずに結果（`dry_run: true`、なるはずの `etag`、`update` には `diff`）を返す。`change` と `diff` の意味は上の「変更前の差分」と同じ。
- 組のルールは `GET /rules` にも出て `ruleset: "<名前>"` が付く（`origin` は `dynamic`）。個別の `PATCH` / `DELETE /rules/...` は `409 owned`（変えるなら組を PUT する）。`POST /rules` で同じキーは `409 already_exists`。
- `GET /rulesets/{name}`：`{"name","generation","etag","updated_at","updated_by","owner","rules":[<GET /rules と同じ表示>...]}`（キーの順、`ETag` ヘッダつき）。`updated_by` は最後に PUT したトークンの名前（トークンファイルがなければ空）。`GET /rulesets` は名前の順の一覧（`rules` は数）。
- `DELETE /rulesets/{name}?drain_secs=N`：組のルールを同時に止めて組を消す（`drain_secs` の間、各ルールの接続の終わりを待つ）。`If-Match` も使える。全部の接続が終わってから `204`。
- 組は rproxy のメモリにだけあり、DB にも設定ファイルにも書かない（v0.4.2 から、`persist: true` のトークンの組だけは `rproxy_rule_sets` に保存できる：下の「ルールの組の保存」）。rproxy を再起動したら、コントローラは `GET /readyz` が 200 になってから組を PUT し直す。組の変更は 1 つずつ順に行う（読むのは待たない）。
- ログ：`event = "ruleset.apply"`（`ruleset`・`generation`・`etag`・`created`・`updated`・`deleted`・`unchanged`・`failed`・`by`）、`ruleset.delete`（`ruleset`・`rules`）。個々のルールの `rule.create` / `rule.update` / `rule.delete` にも `ruleset` が付く。`audit` は `action: ruleset.put` / `ruleset.delete` と `ruleset`。

**ラベル**：ルールの `labels`。動きには使わず、`rule.create` / `rule.update` のログ（`labels: "k=v,k2=v2"`）と `/metrics` の `rproxy_rule_labels{rule="tcp/0.0.0.0:443",label_tenant="act"} 1` に出す（キーの英数字以外は `_`。同じ名前になるキーは名前の順で先のものだけ）。`PATCH` で付けると丸ごと置き換える（`{}` で外す、省けば今のまま）。

**状態（conditions）**：どのルールの表示にも（組でなくても）、次の 4 つがこの順で付く（Gateway API の status にそのまま写せる形）。`message` は `True` のとき空。

| type | `True` の reason | `False` の reason |
|---|---|---|
| `Accepted` | `Accepted` | `Unsupported`（この版・この環境で動かせない設定。起動時・再読み込みのルール） |
| `Programmed` | `Listening`（`state: running`） | `BindFailed`（ポートを開けない）、`Pending`（転送先の名前解決を待って再試行中）、`Failed`（その他） |
| `ResolvedRefs` | `ResolvedRefs` | `ResolveFailed`（名前解決できない転送先がある）、`CertificateExpired`（サーバ証明書が切れた）、`CertificateUnreadable`（証明書・鍵・CA を読めない）、`SecretUnreadable`（ミドルウェアの秘密のファイルを読めない） |
| `BackendsHealthy` | `Healthy` | `AllTargetsDown`（すべての宛先が down）、`ServiceDown`（サーバがすべて down の `http` のサービスがある。`message` に名前）。動いていないルールは `status: "Unknown"`・`NotProgrammed` |

- `last_transition` は `status` が最後に変わった Unix 秒（`reason`・`message` だけが変わっても動かない）。`Programmed` の `True` は `started_at` から。ほかの変化はルールを読んだとき（`GET /rules`・`GET /rulesets/{name}`・PUT の応答）に気づいた時刻。ルールを消す・作り直すと最初から。
- 今までの `state`・`error`・`all_targets_down`・`down_services` もそのまま（UI が使う）。

**readiness**：`GET /readyz`（認証なし、`/healthz` と同じ）。起動時の復元（設定ファイル・DB）が終わると `200 {"ready": true}`、その前と、終了の処理に入った後（#174 の引き継ぎでも、`RPROXY_SHUTDOWN_DELAY` の間も）は `503 {"ready": false, "reason": "starting" | "draining"}`。ルールの失敗は readiness に含めない（ルールの状態は `conditions`）。生きているかは今までどおり `/healthz`。

### L4 の制限と帯域（#165・#166）の動き

`features.limits`・`features.bandwidth` は true（形は上の表と docs/DESIGN-v0.4.md の 4・5）。

- `limits` は受け付けた直後（`allow_from`・`geoip`・`crowdsec` の後、TLS より前。`proxy_protocol` ではヘッダのクライアントで）に確かめる。超えたら TCP は何も送らずに閉じ、UDP はデータグラムを捨てる（新しいセッションは作らない）。`http` のルールでは TCP の接続と HTTP/3 の QUIC の接続に効く（HTTP/3 は v0.4.20 から。上の「HTTP/3」）。`max_connections` は TCP の接続・UDP のセッションの数（`per_source.max_connections` も同じ。udp のルールで `max_connections` がなければ、既定の上限 `RPROXY_UDP_MAX_SESSIONS`（既定 16384、0 でなし。#332）が効く：偽った送信元でも 1 つずつ転送先へのソケットを持つセッションを `udp_idle_secs` まで作れるので。名前を読んでいるセッションも数え、断ったものは `max_connections` と同じく数えて記録する）、`new_connections` は新しい接続・セッションの速さ、`packets` は UDP のデータグラムの速さ（送信元ごと）。
- 断った数は `stats.limited`、`/metrics` の `rproxy_rule_limited_total{protocol,listen,reason}`（`limits` か宛先の `max_connections`（v0.4.19）のあるルールと、UDP のセッションの既定の上限かプロセスのファイルの数の枠（`fd_budget`、v0.4.20）で断ったことのあるルール。ほかの指標と同じく `rule` の代わりに `protocol`・`listen` のラベル）。ログは `conn.limited`（`rule`・`client`・`reason`（`max_connections` / `source_connections` / `new_connections` / `packets`、v0.4.19 から宛先がすべていっぱいの `target_full`、v0.4.20 からプロセスのファイルの数の枠が埋まった `fd_budget`（「UDP の送信元の偽装への備え」の「プロセス全体の枠」））・`transport`（`tcp` / `udp` / `quic`（v0.4.20）、`target_full`・`fd_budget` は `http` も）。送信元ごとに続けて 20 行まで、その後は 1 秒に 1 行、`suppressed` は省いた行の数）。
- 送信元は `prefix_v4` / `prefix_v6` でまとめ、覚えるのは `max_sources` まで（16 に分けた表ごとに上限の 1/16。いっぱいになったら、接続の残っていない古いものから忘れる。接続の残っている送信元は忘れない（数え直しで制限をすり抜けられないように。セキュリティレビュー L8）。表がそういう送信元でいっぱいのあいだ、新しい送信元は `limits` では断り（`reason: source_connections`）、`bandwidth` では 1 つの共有のバケツを使う）。`max_sources` は 1,000,000 まで。
- `PATCH` で `limits` を変えると、次の接続・データグラムから効く。ルール全体の接続数は引き継ぎ、送信元ごとの数とバケツは `prefix_v4`・`prefix_v6`・`max_sources` が同じなら引き継ぐ。`{}` で外すと数えるのをやめる（あとで付け直したときは、そこから数える）。
- `bandwidth`：TCP（`http` のルールを含む）は読むのを待たせて絞る（捨てない）。L4 は上り（クライアントから読む）・下り（転送先から読む）、`http` のルールはクライアントからの読み込みとクライアントへの書き込み。待っている間は中継のバッファをプールに返す。UDP は超えたデータグラムを捨て、`stats.dropped` と `rproxy_rule_bandwidth_dropped_total{protocol,listen}` に数える。HTTP/3（v0.4.20 から）は本文を絞る（リクエストの本文は読むのを、応答の本文は送るのを待たせる。ヘッダは数えない）。
- 速さはトークンバケツ（`burst` が大きさ、既定は 100 ms 分）。ルール全体のバケツはルールの全接続、送信元ごとのバケツはその送信元の全接続で分ける。TCP は 4 KiB（`burst` が小さければその大きさ）たまるまで待ってから読む。データグラムや読んだ量が残りより大きければ借りにして、その分あとで待つ（長い目で見て速さを守る）。
- splice（#184）は帯域の上限のないルールでだけ使う。上限のあるルールの平文の TCP はユーザー空間のコピーで絞る。`PATCH` で上限を付けると、splice している接続も次の splice の前にユーザー空間のコピーに戻り、それからは上限を外しても splice に戻らない。
- `PATCH` で `bandwidth` を変えると、開いている接続にも次に読むところから効く（バケツは満杯から）。
- 上限を付けていないルールの転送は、読み込みごとに 1 回の不可分な読み出し（relaxed load）が増えるだけ。
- 集計（#166 5.2）：`stats.rx_bytes`・`tx_bytes`・`total_connections` は単調増加、`stats.counters_since` は数え始めた時刻（Unix 秒。ルールを作り直すと変わる、`PATCH` では変わらない）、`stats.limited` を足した。`/metrics` に `rproxy_process_start_time_seconds`。

### UDP の送信元の偽装への備え（v0.4.20、#354）

UDP の送信元は偽れるので、1 つのデータグラムで作れるもの（セッション・転送先へのソケット・DTLS の接続）が積み上がらないようにしている。設定の形は変わらない（既定の動きが変わる）。

- **確立していないセッション**：転送先から返事があり、かつクライアントが 2 つ以上データグラムを送ったセッションを「確立した」とみなす（偽った送信元は 1 つ送るだけで返事を受け取れない。DNS・ゲーム・QUIC の転送先がその 1 つに答えても確立しない）。確立していないセッションは、クライアントの最後のデータグラムから 5 秒で終わり（conntrack の unreplied と同じ考え。`udp_idle_secs` がそれより短ければそちら）、転送先からの通信では延びず、上限で終える対象になる。確立したら `udp_idle_secs`（どちらの向きの通信でも延びる）。1 つの問い合わせに 1 つ答える使い方（DNS など）はもともと 5 秒より短く終わる。一方、1 つ送った後は受けるだけのクライアント（購読してから流し続けてもらう、1 つの要求の後にサーバが送り続ける使い方）は、そのデータグラムから 5 秒で切れる（クライアントが何か送り続けるようにする）。また、平文の UDP にはクライアントがそのアドレスにいることの本当の確かめはない：偽った送信元が 2 つ送れば確立する（数で抑えるだけ。#366）。
- **上限で古いものから**：ルールのセッションが既定の上限（`RPROXY_UDP_MAX_SESSIONS`）に達したときは、新しいセッションが送信元ごとの `limits` に通った後で、そのルールの確立していないセッションを 1 つ終えて受ける（`conn.close` の `reason: evicted`）。確立したセッションは終えない。終えられるものがなければ今までどおり断る（`limits.max_connections` を付けたルールは、その上限で断る）。
  - 終えるものは送信元のプレフィックス（IPv4 /24・IPv6 /48）ごとに選ぶ（v0.4.21、#366）：新しいセッションのプレフィックス・確立していないセッションをいちばん多く持つプレフィックス（目安：最後にセッションを取ったときにいちばん多かったもので、その後に減っていることもある）・いちばん古いセッションのプレフィックスのうち、多く持つもののいちばん古いもの（同じ数なら新しいセッションのプレフィックス、次にいちばん古いもの）。1 つの網からの偽装は自分のものを押し出し、ほかの網の確立前のセッションは残る。多くの /24 に散らした偽装はこれでは防げない（どのプレフィックスも少なく見え、古いものから終える今までの形に近くなる）。プロセス全体の枠（下）で終えるときも同じ（どのルールのものも合わせて数える）。
  - 1 つのプレフィックスが持てる確立していないセッションは、ルールごとに既定の上限の 16 分の 1（既定 1024。`RPROXY_UDP_MAX_SESSIONS` が 0 ならプロセス全体の枠の 16 分の 1。少なくとも 64）まで。超えたら、ルールの上限に達していなくても、そのプレフィックスのいちばん古いものを終えて新しいものを受ける。
- **プロセス全体の枠**：UDP のセッション（転送先へのソケット 1 つ）は、プロセスのファイルの数の上限（`RLIMIT_NOFILE`。起動時にハードの上限まで上げる）から 1024（制御 API・DB・名前解決・ファイルの分）と待ち受けのソケットの上限 `RPROXY_MAX_LISTENERS`（「制御 API の上限」）を除いた枠の中で作る（v0.4.20、#370：2 つの上限を合わせても 1024 を残す。自動ならどちらも半分ずつ。起動の `start` の行の `session_budget`・`max_listeners`・`fd_reserve`、`/metrics` の `rproxy_session_budget_limit`（上限のない `RLIMIT_NOFILE` では 0）・`rproxy_session_budget_in_use`）。埋まったら、どのルールのものでも確立していないセッションを 1 つ（上と同じくプレフィックスごとに選ぶ）終えて受け（終わるまでのあいだ枠を超えるのは 512 まで）、なければ断る（`stats.limited`・`conn.limited` の `reason: fd_budget`）。
  - TCP・`http` の接続も同じ枠を使う（v0.4.20、#373）：受け付けた接続は、すぐに 2 つ（受けたソケットと転送先へのソケット）を取る。`http` のルールの接続はそのうち 1 つを返して 1 つを持ち、転送先への接続（`forward_auth`・`mirror`・エラーページも）は開くたびに 1 つを取って、そのソケットが閉じるまで持つ（使い回す接続・Upgrade した接続も）。平文の TCP の中継が splice で使うパイプも 1 本につき 2 つ取り、取れなければその向きはユーザー空間のコピーで運ぶ。HTTP/3 は QUIC の接続ごとには取らない（ルールの 1 つの UDP のソケットを共有する）。ヘルスチェックの接続も取らない（転送先ごとに 1 つで、枠が埋まっても転送先を down にしないため）。
  - 取れなければ、受け付けた接続は何も送らずにすぐ閉じる（`allow_from` などより前。ログの `client` は接続元のアドレス）。`http` の転送先への接続が取れなければ、そのリクエストは 503（ほかの転送先も試さない）で、クライアントの接続はそのまま。この 503 は転送先のせいではないので、`outlier_detection` と `circuit_breaker` には数えない。どちらも `stats.limited`・`/metrics` の `rproxy_rule_limited_total{reason="fd_budget"}` に数え、`conn.limited`（`reason: fd_budget`、`transport` は `tcp` / `udp` / `http`）を送信元ごとに間引いて出す。制御 API の接続はこの枠に入らない（埋まっても答える）。
  - 枠の数は上のとおり（ユニットの `LimitNOFILE=65536` では 32256）なので、TCP の中継なら同時に約 16000 本。ただし splice（平文の TCP の大きな転送）をしている中継は、向きごとのパイプでさらに 2 本（4 つ）まで持つので、大きな転送が多いと少なくなる。足りなければ `LimitNOFILE` を上げる。
- **DTLS の終端**：cookie のない ClientHello には状態を持たずに答え（HelloRetryRequest / HelloVerifyRequest）、正しい cookie が戻るまでセッションを作らない（dtls13。上の「DTLS の実装（`dtls_engine`）」）。セッションのないアドレスからの ClientHello でないデータグラムは捨てる。cookie が戻った後は、ハンドシェイクが終わるまで確立していないセッションとして上限で終える対象になる。DTLS の設定はルールの TLS と一緒に 1 回だけ組み立てる。v0.4.20〜v0.5.2 の `webrtc` の実装（webrtc-rs の `dtls` 0.17。状態を持たずに答えられない、#383）は、ClientHello ごとにセッションを作り、「名前を読む」セッションと同じ枠を使い、5 秒のうちにライブラリの HelloVerifyRequest の cookie を持つ ClientHello が戻らなければ終えていた。
- **DTLS の転送先が閉じたとき**：転送先への DTLS が閉じる・失敗すると、そのセッションを終える（`reason: backend closed`。前は読み出しの誤りを繰り返して CPU を使い続けた）。
- **QUIC の名前読み**：1 つのセッションで見る Initial は 16 まで（前は 64）、鍵は最初の Initial の接続 ID から 1 回だけ導き、違う接続 ID の Initial は読まない（RFC 9000 §12.2）。同じソケットからの別の名前の新しい接続を読む間に持つデータグラムは、数（16）に加えてバイト（64 KiB）でも上限がある。
- **セッションのキュー**：1 つのセッションに渡す前のデータグラムは、数（1024）に加えて、大きさでも上限がある（そのデータグラムと同じ大きさで 2 MiB 分より多く並んでいれば捨てる。1 つのキューは多くて約 9 MiB。前は 64 MiB まで）。
- **ICMP**：転送先からの ICMP port unreachable（`ECONNREFUSED`）は、読み出しだけでなく送信で返ってきたときも、その宛先の失敗として数える（`outlier_detection`）。
- **`extra_listen_addrs` を外したとき**：外したアドレスで開いていた UDP のセッションも終える（TCP の接続はそのまま）。
- **`proxy_protocol.from` が公開のアドレス**：`udp` のルールの `from` に私用・ループバック・リンクローカル・CGNAT（100.64.0.0/10）の外のアドレスが含まれると、作成・変更のときに `rule.proxy_protocol_public`（`warn`）を出す（断らない）。
- DPDK の道（`global.performance.dpdk`）のセッションも、既定の上限（`RPROXY_UDP_MAX_SESSIONS`）を数える。v0.4.21（#366）から、カーネルの道と同じく、確立していないセッションはクライアントの最後のデータグラムから 5 秒で終わり（転送先からの通信では延びない。セッションの表は 1 秒ごとに見るので、終わるのは 5〜6 秒）、上限ではプレフィックスごとに選んだ確立していないセッションを終えて新しいものを受ける（`reason: evicted`。新しいセッションがポートを取れてから終える：ポートがなくて断るセッションのために、ほかのセッションを終えない。終えたセッションはその場でデータグラムを通さなくなり、ポートは次に見つけた新しいセッションか 1 秒ごとの見回りで返る。それまでは `stats.udp_sessions` と既定の上限にも数える）。DPDK の道はプロセスのファイルの数の枠を使わない（ソケットを開かない）。
- DPDK の道の NAT のポート（送信元のアドレスごとに 32768〜60999）：アドレスのポートの半分が埋まったら、1 つのクライアントのプレフィックス（/24）が持てるのはその 16 分の 1（1764）まで。超えたら、そのプレフィックスの確立していないいちばん古いセッションのポートを新しいものに回し（`reason: evicted`）、なければ新しいセッションを断る（`stats.dropped`、送信元ごとに間引いた `conn.error` の `error: no free port`（ポートを取る前に断ったセッションは開いていないので `conn.close` は出ない。ポートがすべて埋まったとき（`nat_full`）・経路がないとき（`error: no route`）も同じ）、終わりの `dpdk.stop` の行の `nat_prefix_full`、`/metrics` の `rproxy_dpdk_nat_prefix_full_total`）。半分より少ないあいだは、1 つのプレフィックスがそれより多く持てる（大きな NAT の後ろのクライアント）。

### GeoIP（#168）

```yaml
global:
  geoip:
    country_db: /var/lib/GeoIP/GeoLite2-Country.mmdb   # Country か City の mmdb
    asn_db: /var/lib/GeoIP/GeoLite2-ASN.mmdb           # 任意
    check_interval: 1m     # ファイルが変わったか確かめる間隔（既定 1m、0s で確かめない）
    log_country: true      # conn.open・http.access に country（と asn）を足す（既定 false）
rules:
  - {protocol: tcp, listen_addr: 0.0.0.0, listen_port: 25565, remote_addr: 10.0.0.5, remote_port: 25565,
     geoip: {allow_countries: [JP], deny_asns: [64496], unknown: allow}}
```

- データベースは同梱しない。MaxMind の GeoLite2（アカウントを作って `geoipupdate` で取る）か、同じ項目（`country.iso_code`、なければ `registered_country.iso_code`、`autonomous_system_number`）を持つ mmdb を使う。ファイルはメモリに読み込み（mmap はしない）、`check_interval` ごとと SIGHUP で変わっていれば読み直す（`event: "geoip.reload"`）。読み直せない（書きかけ・壊れている・権限）ときは今のものを使い続ける（`event: "degraded"`、`part: "geoip"`。同じ問題は 1 回だけ）。起動時（と `--check-config`）は、ファイルがない・mmdb でないなら設定のエラーで起動しない。権限で読めないなら `degraded` を出して起動し、読めるまでそのデータベースの判定はすべて「分からない」になる。
- 判定：まず `deny_*` に当たれば拒否。`allow_*` のどれかが書いてあれば、どれかの `allow_*` に当たるものだけ通す（分かっている国か ASN が、そのリストに当たらなければ拒否。もう一方が分からなくても拒否する。セキュリティレビュー L18）。リストが要る国・ASN がどれも分からない（データベースにない・私用アドレス・データベースが読めない）ものは `unknown`（既定 `allow`）。**データベースが読めないときも `unknown` になる**ので、拒否に倒したいときは `unknown: deny` にする。データベースは 1 GiB まで（それより大きいファイルは読まない）。読むのは通常のファイルだけ（v0.4.22、#345。FIFO・デバイスは読まない）。設定ファイルのパスはシンボリックリンクをたどる（Kubernetes の ConfigMap・Secret のボリュームなど）。API で入れたパスは `RPROXY_API_GEOIP_DIR` のすぐ下の通常のファイルだけで、確かめた後もリンクをたどらずに開く（`O_NOFOLLOW`）。
- L4（ルールの `geoip`）：`allow_from` の後、`crowdsec` の前、受け付けた直後（TLS より前。`proxy_protocol` ではヘッダのクライアントで）に判定する。TCP は接続を閉じ、UDP はデータグラムを捨てる（開いているセッションのものも。セッションは作らない）。HTTP/3 は QUIC の接続を受ける前。`http` のルールでも使える（見るのは接続元の IP）。拒否は `stats.denied` に数え、`conn.denied`（`reason: "geoip"`、分かれば `country`・`asn`。UDP は `allow_from` と同じく送信元ごとに間引く）。
- L7（ミドルウェアの `geoip`）：`global.trusted_proxies` で決めたクライアントの IP で判定し、拒否は `403`（`ip_allow` と同じ）。`http.access` の `refused_by: "geoip"`・`middleware`、`country`・`asn`。
- `log_country: true` で、`conn.open`（TCP・UDP）と `http.access` に `country`（と `asn`）が付く（分からないときは付かない）。
- `global.geoip` は稼働中に変えられる（v0.4.22、#345）：設定ファイルの読み直しと、ファイルに書いていなければ `PATCH /config/global`（既定で Unix ソケットからだけ、ファイルは `RPROXY_API_GEOIP_DIR` の下だけ。上の「global の設定の API」）。データベースを開き直して入れ替え、新しい接続・リクエストから使う。ルールのリストが要るデータベースを外すのは `409 in_use`。データベースがなくて起動できなかったルール（DB・引き継ぎから戻したもの）は、`geoip` が入ったとき（PATCH・読み直し・照合が後から読んだとき）に動かし直す。
- 国のリストは `country_db`、ASN のリストは `asn_db` がないと `400 invalid`（設定ファイルは検証の誤り）。`PATCH` で `geoip` を付けると丸ごと置き換え、`{}` で外す（接続は切らない。次の接続・データグラムから）。
- CrowdSec と組み合わせるとき：国・ASN での粗い絞り込みは `geoip`、振る舞いでの ban は CrowdSec（L4 のルールの `crowdsec: true`、L7 の `crowdsec` ミドルウェア）。判定の順は `allow_from` → `geoip` → `crowdsec`。CrowdSec の側でも `crowdsecurity/geoip-enrich` で国を付けられるので、rproxy の `log_country` は SIEM などで rproxy のログだけを見るとき向け（docs/CROWDSEC.md）。

### 受け身のヘルスチェック（#170）

実際の通信で失敗が続いた宛先を、しばらく外す（outlier detection）。外した宛先は down と同じく選ばない（L4 は、すべての宛先が外れている・down のときは今までどおり順に試す）。外す時間が過ぎたら自然に戻る（`target.up`、`reason: "outlier"`）。`health_check` で up に戻った宛先はすぐ戻る。

**L4**（ルールの `outlier_detection`。宛先が 1 つでも使えるが、意味があるのは複数のとき）：

| 項目 | 既定 | 意味 |
|---|---|---|
| `consecutive_failures` | `1` | 続けて失敗した回数（1〜1000）。失敗は TCP の接続を断られた・時間切れ（`cause: connect`）、UDP の ICMP の到達不能（`refused`）、`short_lived` |
| `short_lived` | `0s`（数えない） | TCP で、転送先が先に閉じた（切った）接続のうち、つながってからこの時間（0s〜1m）より短いものも失敗に数える。そのとき接続の成功は接続が終わるときに数える。UDP には効かない |
| `ejection_time` | `10s` | 最初に外す時間（1s〜1h） |
| `max_ejection_time` | `ejection_time` | 外すたびに倍にし、ここで止める（戻ってからこの時間のあいだ外されなければ、`ejection_time` に戻る） |
| `max_ejected_percent` | `100` | 同時に外せる宛先の割合（0〜100。`0` で外さない） |

- 書かなければ v0.3 までと同じ（接続に 1 回失敗したら 10 秒外す）。`{}` も同じ。
- 外しているあいだにまた失敗した宛先（すべて外れていて試されたもの）は、外す時間を最初から数え直す（回数は増やさない）。
- `PATCH` で変えると次の接続から効き、宛先ごとの回数と外している状態はそのまま（宛先・`balance`・`health_check` も変えたときは最初から）。

**L7**（`http.services.<名前>.outlier_detection`。書いたサービスだけ）：

| 項目 | 既定 | 意味 |
|---|---|---|
| `consecutive_5xx` | `5` | 続けて 5xx を返した回数（0 で見ない）。下の gateway の失敗も数える |
| `consecutive_gateway_failures` | `3` | 502・503・504、接続できない、`timeouts.response` の時間切れが続いた回数（0 で見ない） |
| `failure_percent` | なし | `window` の中で失敗（5xx・gateway の失敗）の割合がこれ以上なら外す（1〜100） |
| `min_requests` | `20` | `failure_percent` を見る最小のリクエスト数 |
| `window` | `30s` | `failure_percent` を数える窓（区切りごとに数え直す） |
| `ejection_time` / `max_ejection_time` | `30s` / `5m` | L4 と同じ |
| `max_ejected_percent` | `50` | 同時に外せるサーバの割合。既定ではサーバが 1 つのサービスは外さない |

- `circuit_breaker`（ミドルウェア。サービス全体を止める）とは別で、サーバごとに外す。数えるのは転送先への 1 回ごとのリクエスト（`retry` の試し直しもそれぞれ数える。`errors`・`forward_auth` のページの取得も）。
- 外したサーバは `stats.http.services.<名前>` のサーバに `"ejected": true`（`up` は false。`outlier_detection` のあるサービスは `health_check` がなくても出る）、`/metrics` の `rproxy_http_server_up` も 0。すべてのサーバが外れていて（`max_ejected_percent: 100`）、ヘルスチェックで up のものがあれば、それを使う。
- ログは `target.down`（`reason: "outlier"`、`rule`、`service`、`server`、`cause`：越えたしきい値 `consecutive_5xx`・`consecutive_gateway_failures`・`failure_percent`、`ejection_secs`、`ejections`）/ `target.up`（`reason: "outlier"`）。
- `http` を変えると数え直し（`Router` を組み立て直すため）。

## v0.4.x で足した設定

v0.4.0 の後にパッチで足した設定（docs/DESIGN-v0.4.x.md。足すだけの形はパッチで出す：docs/RELEASING.md の「v0.4.0 の後」）。どれも省略でき、省略したときの動きは v0.4.0 と同じ。使えるかは `GET /capabilities` の `features` で分かる。

### SIGTERM での終わり方（v0.4.1、`features.graceful_shutdown`）

| 引数 / 環境変数 | 既定 | 意味 |
|---|---|---|
| `--shutdown-delay` / `RPROXY_SHUTDOWN_DELAY` | `0s` | SIGTERM の後、`/readyz` を 503 `draining` にしたまま、これだけ今までどおり受け付ける |
| `--shutdown-drain` / `RPROXY_SHUTDOWN_DRAIN` | `0s` | その後、待ち受けを閉じて、今の接続・セッションの終わりをこれだけ待つ。過ぎたら切る |

- 既定（両方 `0s`）は今までと同じで、SIGTERM ですぐ止める。値は `30s`・`2m`・秒の数で、それぞれ 1 時間まで（超えると起動を止める設定のエラー）。
- `delay` の間：転送は今のまま（新しい接続も受ける）。
- `drain` の間：TCP の待ち受けを閉じ（新しい接続は断られる）、今の接続は続く。`http` のルールは処理中のリクエストの応答に `Connection: close` を付けてから閉じ（HTTP/2 は GOAWAY）、アイドルの接続はすぐ閉じる。HTTP/3 は新しい QUIC の接続を受けない。UDP は新しいセッションを作らず（そのデータグラムは `stats.dropped`）、今のセッションは続く。
- `delay`・`drain` の間、制御 API の読むだけの要求（`GET`・`HEAD`。`/healthz`・`/readyz`・`/metrics` も）は答え、変更（`POST`・`PUT`・`PATCH`・`DELETE`、dry run も）は `503 shutting_down`。設定ファイルの変化は反映しない。再起動なしの更新（SIGUSR2・自動更新）も始めない。
- 2 回目の SIGTERM・SIGINT で残りを待たずに止める。
- 引き継ぎ（SIGUSR2）の後の古いプロセスの終わり方は今までどおり（`RPROXY_HANDOFF_DRAIN`）。
- ログ：`shutdown.start`（`delay_secs`・`drain_secs`）、`shutdown.drain`（`connections`）、`shutdown.now`（2 回目のシグナル）、`shutdown.done`（`cut`）。systemd での推奨値は README の「SIGTERM での終わり方」。

### 証明書の API（v0.4.2、#240、`features.cert_store`）

証明書と鍵を制御 API で渡して rproxy に保存し、ルールから名前で使う（cert-manager などの Secret を外から押し込む使い方）。鍵は DB に置かず、応答・ログに出さない。

| メソッドとパス | 本文 | 成功時 | 説明 |
|---|---|---|---|
| `PUT /certs/{name}` | `{"cert": "<PEM>", "key": "<PEM>", "chain": "<PEM>"?}` | 201（新しく）/ 200（差し替え） | 確かめて保存する：PEM が読める、鍵と合う証明書がある、期限内。チェーンは順番を問わず、サーバ証明書を先頭に並べ直して保存する（v0.4.24、上の「証明書のチェーンの順」。関係のない証明書は外して `warnings`、サーバ証明書の発行者がなく別の CA だけなら・64 を超えるなら `400 invalid`）。期限内（切れていれば `400 invalid`、`RPROXY_CERT_WARN_DAYS` 以内なら応答に `warnings`）。`If-Match`（`fingerprint_sha256`、`*` はあれば）が違えば `412 precondition_failed`。応答は下の 1 件の形と `ETag`。本文は 1 MiB まで（超えると 413） |
| `GET /certs` | | 200 | `[{"name","sans","not_before","not_after","fingerprint_sha256","issuer","used_by":["tcp/0.0.0.0:443",...],"updated_at","updated_by"}]`（トークンの `allow_certs` の内だけ）。鍵は返さない |
| `GET /certs/{name}` | | 200 | 上の 1 件（なければ `404 not_found`） |
| `DELETE /certs/{name}` | | 204 | 使うルール（設定ファイル・API・組）があれば `409 in_use`（本文に `used_by`）。`If-Match` も受ける |

- 名前：`[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?`（外は `400 invalid`）。
- スコープ：`certs:read`（`GET`）、`certs:write`（`PUT`・`DELETE`）。トークンの `allow_certs`（名前の先頭）の外は `403 forbidden`。
- 鍵が流れるので、TCP の制御 API では TLS か loopback からだけ受け付ける（Unix ソケットもよい）。ほかの平文の TCP からの `PUT` は `403 tls_required`。
- ルールからは `tls.certificates[]` に `{"cert": "<name>"}`（`cert_file`・`key_file`・`chain_file`・`acme` の代わり。どれか 1 つ）。API・設定ファイル・DB・組で同じ形。`tcp` の `terminate`（`http` のルールを含む）と `udp` の DTLS で使える。`client_auth`・転送先の証明書にはまだ使えない。使うには `rules:write` と、名前がトークンの `allow_certs` の内であること（外は `403`）。
  - 保存していない名前：API の作成・変更・組の PUT は `400 tls_config`（`certificate "<name>" is not in the certificate store`）。起動時・再読み込みのルールは `failed` になり、その名前が `PUT` されると動き出す。
  - 差し替え（同じ名前の `PUT`）：使っているルールは接続を切らずに新しい証明書になる（`RPROXY_CERT_CHECK_SECS` を待たない）。
- 保存先：`--cert-store` / `RPROXY_CERT_STORE`（既定 `/var/lib/rproxy/certs`）。`<name>/<指紋の先頭 16 桁>/tls.crt`（チェーンつき）・`tls.key` に書き、`<name>/current` のシンボリックリンクを付け替える。ディレクトリは 0700、ファイルは 0600 で rproxy-api のもの（`global.files.owner_check: strict` で使える）。`trusted_dirs` の下には置けない（起動を止める）。書けないときは `PUT` が `503 cert_store_unavailable`（`RPROXY_CERT_STORE` を指定していれば起動時に `degraded`、`part: "cert_store"`）。
- 監査：`event=audit`、`action: cert.put` / `cert.delete`、`cert`（名前）・`fingerprint_sha256` だけ。
- 引き継ぎ（#174）ではファイルなので何も渡さない。複数の rproxy にはノードごとに `PUT` する。rproxy-gateway は使わない（Secret のボリューム）。

### ルールの組の保存（v0.4.2、#241、`features.ruleset_persistence`）

- `persist: true` のトークン（上の「API で作ったルールの保存」と同じ印。`PUT` の本文には足さない）で `PUT /rulesets/{name}` した組を、テーブル `rproxy_rule_sets` に 1 行（組のルールを JSON で）保存する。一度保存した組は、どのトークンで変えても・消しても行を書き直す・消す。`persist` のないトークン（Kubernetes のコントローラなど）の組は今までどおりメモリだけ。
- 書くのは `PUT` の応答の前（`dry_run` は書かない）。行の `generation` がこの `PUT` より新しければ書き換えない。`DELETE` で行を消す。書けなければ（DB に届かない、テーブルがない、`max_allowed_packet` を超える）組は動かしたまま `persisted: false`、ログに `event = "degraded"`（`part: "db"`）。保存したら `ruleset.persist`（`action: save` / `delete`）。
- 表示：保存した組の `PUT` の応答・`GET /rulesets`・`GET /rulesets/{name}` に `persisted`（行が最新か）。保存しない組には付かない。
- 起動時：設定ファイル → UI の `forward_rules` → `rproxy_rules` の後に、自分の `node` の行を戻す（持ち主・`generation` も。`etag` は同じルールなら同じ値になる）。前に戻したルールとキー・待ち受けが重なるルールや、ファイルを読めないルールはその組から外して（`restore.conflict` / `restore.skip`）、残りを当てる（`ruleset.restore`）。`/readyz` は戻し終わってから ready。テーブルがなければ（migration 012 の前）何もしない。
- ノードの間では分けあわない（自分の `node` の行だけ）。複数の rproxy には呼ぶ側がそれぞれに `PUT` する。rproxy-gateway は使わない（正は Kubernetes にあり、再起動の後はコントローラが PUT し直す）。
- 大きさ：`PUT` の本文は 32 MiB までだが、MariaDB の `max_allowed_packet`（既定 16 MiB）を超える組は書けない（`persisted: false`）。
- テーブル（UI リポジトリの `db/migrations/012_rproxy_rule_sets.sql`）：

```sql
CREATE TABLE IF NOT EXISTS rproxy_rule_sets (
  node         VARCHAR(255) NOT NULL,   -- RPROXY_NODE_NAME (as in rproxy_rules)
  name         VARCHAR(253) NOT NULL,   -- the rule set's name
  generation   BIGINT UNSIGNED NOT NULL,
  etag         VARCHAR(64)  NOT NULL,
  owner        VARCHAR(255) NOT NULL,   -- the owning token's name
  rules        JSON         NOT NULL,   -- the set's rules, each in the shape of the body of POST /rules
  spec_version INT UNSIGNED NOT NULL DEFAULT 1,
  updated_by   VARCHAR(255) NOT NULL,
  updated_at   DATETIME(3)  NOT NULL,
  PRIMARY KEY (node, name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
GRANT SELECT, INSERT, UPDATE, DELETE ON rproxy.rproxy_rule_sets TO 'rproxy'@'%';
GRANT SELECT ON rproxy.rproxy_rule_sets TO 'rproxy_ui'@'%';
```

### global の設定の API（v0.4.19、#342、`features.global_api`）

`global` の項目のうち設定ファイル（と環境変数）に書いていないものを、制御 API で変える（UI の設定の画面向け）。固定の値はファイル、変わる値は API に分ける。

- **ファイル（と環境変数）に書いた項目はファイルが勝つ**：その項目は API で変えられない（`409 static`、`items` にファイル・環境変数のものになっている項目）。固定のルールと同じ考え方。`RPROXY_CONFIG` がディレクトリなら、`global` を書いたファイル（どれか 1 つ）の項目がファイルのもの。
- 項目と変え方：

| 項目 | 変え方 | Unix ソケットだけ | ファイル・環境変数 |
|---|---|---|---|
| `trusted_proxies` | `live`（新しいリクエストから） | ○（広げると、アドレスで守るルールを `X-Forwarded-For` で抜けられる） | `global.trusted_proxies` |
| `access_log` | `live`（次の行から。前のファイルは書き終えてから閉じる） | ○（ファイルを書く） | `global.access_log` |
| `crowdsec` | `live`（新しい bouncer が LAPI から最初に取れてから入れ替える。取れなければ今のまま） | ○（キーのファイルを読んで LAPI に送る） | `global.crowdsec` |
| `http.timeouts` | `live`（新しい接続から） | | `global.http.timeouts` |
| `udp_max_sessions` | `live`（新しいセッションから。今のセッションは切らない） | | `RPROXY_UDP_MAX_SESSIONS` |
| `cache_max_memory` | `live`（次に持つ答えから。下げても持っている答えは期限まで残る。v0.4.19、#349） | | `RPROXY_CACHE_MAX_MEMORY` |
| `acme` | `live`（新しい `Acme` を組み立ててから入れ替える。注文中の仕事はあきらめて TXT を消し、ルールは新しい `storage` の証明書を使う。v0.4.22、#345、`features.global_api_acme`） | ○（証明書を取り、ファイルを書き、DNS の API に秘密を送る） | `global.acme` |
| `geoip` | `live`（データベースを開き直してから入れ替える。新しい接続・リクエストから。古いものの見張りは止める。v0.4.22、#345、`features.global_api_geoip`） | ○（ルールの `geoip` のリストを誰が通るかを決める。ファイルを読む） | `global.geoip` |
| `performance` | `restart`（`workers`・`udp_shards`・CPU の固定・`busy_poll_usecs`・`splice`・`xdp`） | | `global.performance`、`RPROXY_WORKERS` など |
| `files` | `restart` | | `global.files`、`RPROXY_FILES_TRUSTED_DIRS` |
| `tls_client` | `restart`（v0.4.25、#439） | | `global.tls_client`、`RPROXY_TLS_CLIENT_KEY_EXCHANGE` |
| `control_api` | `restart`（制御 API の待ち受け） | | `RPROXY_API_ADDR`・`RPROXY_API_PORT`・`RPROXY_API_SOCKET` |

- `GET /config/global`（`admin`）：`{"items":{"trusted_proxies":{"value":[...],"source":"api","apply":"live","unix_only":true,"settable":true,"api_value":[...],"shadowed":false},...},"storage":"database","persisted":true,"loaded":true,"updated_by":"ui","updated_at":1790000000,"warnings":[]}`。`value` は今効いている値（`restart` の項目は起動したときの値。手で書いた値で秘密を含みうるので、`acme` は形だけ（文字列はすべて `***`。キー・数・真偽は残す）、ほかの `restart` の項目もヘッダの値・`body`・名前に `secret`・`token`・`key`・`password`・`credential`・`eab` を含むもの（ファイルの場所も）・URL の利用者とクエリを `***` にする。`api_value` も同じ。`crowdsec` の `lapi_url`・`appsec_url` は利用者・クエリ・`#` 以降を伏せる、#347）、`source` は `file` / `env` / `api` / `default`、`settable` は今 API で変えられるか（Unix ソケットだけの項目も true。`unix_only` を見る）、`api_value` は API の値（あるときだけ）、`shadowed` は API の値があるがファイル・環境変数が勝っていて効いていない、`error` は戻した API の値を効かせられなかった理由（効いていないが保存したまま）。`crowdsec` の `kept: true` は、ファイルから消えたがルールが使っているので残しているもの（`source` は `file`）。`geoip` の `kept: true` は、ルールのリストが要るデータベースをファイルが外したので前のものを残しているもの（同じく `source` は `file`、#345）。`loaded` は保存した値を読めたか（下の「保存」）。
- `PATCH /config/global`（`admin`）：本文は設定ファイルの `global` と同じ形（`{"trusted_proxies":["10.0.0.0/8"],"http":{"timeouts":{"idle":"5m"}},"udp_max_sessions":4096}`）。名前を挙げた項目だけを、項目ごと丸ごと置き換える（`http.timeouts` の中も丸ごと）。`null` で API の値を消す（既定に戻る）。`[]`・`{}` は値として入る（`trusted_proxies: []` は「信じる前段なし」を API で決めたもの、`http: {"timeouts": {}}` はすべて既定の値を API で決めたもの）。答えは `GET` と同じ形に `changes`（`[{"item","before","after","api_before","api_after"}]`）と `applied`（効いている値が変わった項目）。`?dry_run=true` は何も変えずに `{"dry_run":true,"changes":[...],"applied":[...]}`（ファイルを開かず、bouncer も動かさない。形・パス・ルールが使うかは確かめる）。
  - 断るとき：
    - `409 static`（ファイル・環境変数の項目）、`409 restart_only`（`restart` の項目）。どちらも `items`。
    - `400 invalid`：知らない項目、形や値の誤り、ない `access_log` のディレクトリ、書けないアクセスログ、読めない CrowdSec のキーのファイル、ない・mmdb でない GeoIP のデータベース。
    - `409 in_use`：ルール（設定ファイルのものを除く）の ACME の証明書が使う resolver をなくす・名前を許可の外にする・`acme` を消す、`http01_listen` がルールか制御 API の待ち受けと重なる（#345）、ルールが使っている `crowdsec` を消す、`appsec` を使うルールがあるのに `appsec_url` を外す、ルール（とミドルウェア）の `geoip` の国のリストがあるのに `country_db` を、ASN のリストがあるのに `asn_db` を外す（`geoip` を消すのも同じ、#345）。
    - `403 protected_file`：パスが証明書のストア・ACME の保存先・rproxy の秘密（トークンファイルなど）・`/proc` などを指す。アクセスログ・GeoIP のデータベースが下の場所の外。
    - `409 limit`：`acme.http01_listen` の待ち受けを足すと、ルールの待ち受けと合わせて `RPROXY_MAX_LISTENERS` を超える（#345、#358）。
    - `403 forbidden`：Unix ソケットだけの項目を TCP から（dry run も同じ。誤りの文は「Unix ソケット（`RPROXY_API_SOCKET`）からだけ」）。この守りは `POST /config/reload` などと同じ `RPROXY_API_RELOAD_UNIX_ONLY` で、`false` にすると TCP からも変えられる（勧めない）。`event=audit` に `outcome: forbidden`・`code: unix_only`。
    - `502 crowdsec_unavailable`：新しい LAPI が 10 秒のうちに答えない（今の bouncer のまま、何も変えない）。そのため `crowdsec` の PATCH は最大 10 秒かかり、その間ほかの `global` の変更（PATCH・設定ファイルの読み直し）は順番を待つ。
    - `503 not_loaded`：起動のときに保存した値を読めなかった（DB に届かない、行が読めない形）。書けば保存したものを消してしまうので、定期の照合が読めるまで断る（読めない形の行は直すまで）。
    - `503 upgrading` / `shutting_down`：引き継ぎ・終了の途中。
  - パス（`access_log`・`crowdsec.api_key_file`・`geoip.country_db`・`geoip.asn_db`・`acme` の各ファイル）は絶対パス。**API で入れる `acme`**（v0.4.22、#345）は秘密を持たない：アカウントの `key_file` は書けず（鍵は `storage` に作る）、`http` の DNS のプロバイダの資格情報（`Authorization` などのヘッダ、名前に `key`・`token`・`secret`・`auth` などを含むヘッダ・クエリ、それを含む本文、URL の利用者）は `secret_file` の `{secret}` からだけ（資格情報はヘッダか本文に `{secret}` で置く：ヘッダは `{secret}` か `<方式> {secret}`。URL（パスもクエリも）には `{secret}` を置けず、資格情報らしい名前のクエリは断る。直接書く・文字と混ぜると `400 invalid`）。名前で見る確かめで**完全ではない**ので、トークンは必ず `secret_file` に置いて `{secret}` で使う（表示では URL のパスも伏せる）。指せるファイル（EAB・`ca_file`・DNS のプロバイダの秘密・acme-dns の `credentials_file`・`helper.socket`）は `RPROXY_API_ACME_DIR` のすぐ下の、リンクでないものだけ（`credentials_file` はまだなくてもよい。書くのもそこ）、`storage` はそのディレクトリの下にあるディレクトリか既定（`/var/lib/rproxy/acme`。証明書のストア（`RPROXY_CERT_STORE`）とどちら向きにも重ならないこと）。設定しなければファイルは指せず、`storage` は既定だけ。ほかは `403 protected_file`。**`RPROXY_API_ACME_DIR` は ACME だけのディレクトリにし、ほかの秘密（環境変数のファイルなど）を置かない**（その下と既定の `storage` は、どの `acme` が効いていてもルールから指せない（#319）。API の `acme` はそのすぐ下のファイルを読んで DNS の API に送れる）。`storage` を変えると前の証明書と鍵を新しい場所に写してから入れ替える（docs/ACME.md）。前に効いていた `acme` の `storage` と秘密のファイルも、入れ替わった後もルールから指せない。これは引き継ぎ（`POST /admin/upgrade` など）では新しいプロセスに渡すが、**再起動では残らない**（再起動の後に守るのは、効いている `acme` のもの・既定の `storage`・`RPROXY_API_ACME_DIR` の下だけ。前の `storage` を `RPROXY_API_ACME_DIR` の下に置けば、再起動の後も守られる）。**API で入れる GeoIP のデータベース**（v0.4.22、#345）は `RPROXY_API_GEOIP_DIR` のすぐ下の通常のファイルだけ（設定しなければ API では入れられない。下のディレクトリ・`..`・シンボリックリンク・`.` で始まる名前・デバイスなどは不可。API が rproxy に読めるファイルを何でも読ませられないように）。`geoipupdate` の `DatabaseDirectory`（`/var/lib/GeoIP` など）を指す。開くのは PATCH のとき（1 GiB まで、通常のファイルだけ）で、`dry_run` はファイルがあることまで確かめる。**API で入れるアクセスログ**は `RPROXY_API_ACCESS_LOG_DIR` のすぐ下のファイルだけ（設定しなければ API では入れられない。下のディレクトリ・`..`・シンボリックリンク・`.` で始まる名前・拡張子が空の名前（`x.`）は不可）。日ごとに `<名前>.<日付>.<拡張子>` で書き、古いもの（同じ名前で始まり同じ拡張子で終わるファイル）を `RPROXY_LOG_KEEP` まで残して消すので、**そのディレクトリは rproxy のアクセスログだけのものにする**。消してしまうもの（`<名前>.<YYYY-MM-DD>.<拡張子>` の形でない、名前で始まり拡張子で終わるファイル）があるときと、rproxy 自身のログ（`RPROXY_LOG_FILE`）と名前が重なるときは断る。確かめるのは PATCH のときで、その後にディレクトリに置かれたものまでは守らない（ディレクトリは rproxy だけが書けるようにしておく）。
  - `event=audit`（`action: config.global`。dry run も `dry_run: true` で）と `config.global`（項目・効いた項目）に残る。
- 入れ替え：live の項目はまとめて 1 つの写しとして入れ替わり、1 つのリクエストは始まったときの写しを最後まで使う（いくつかの項目を変える PATCH の途中の組み合わせは見えない）。CrowdSec を使うルールの作成・変更と `crowdsec` の変更はルールの表の鍵の下で順に行うので、`crowdsec` を使うルールが `crowdsec` なしで動くことはない。`geoip`（#345）も同じで、リストが要るデータベースなしでルールが動くことはない。`geoip` は先にデータベースを開いて（数十 MB を読む）から入れ替え、古いデータベースの見張り（`check_interval`）を止める（古いものを使っている接続は判定を終えるまでそのまま）。
- 保存：DB（`RPROXY_DATABASE_URL`）があれば、応答の前にテーブル `rproxy_global` に自分の `node` の 1 行（API の値を JSON で）を書く（`persisted`）。書けなければ（DB に届かない、テーブルがない）値は効かせたまま `persisted: false`、`degraded`（`part: "db"`）、定期の照合（`RPROXY_PERSIST_CHECK_SECS`）が書き直す。行は項目ごとに読み、この版が知らない項目（後の版の `acme` など）や読めない値は効かせずにそのまま残して書き戻す（`spec_version` は `rproxy_global` だけの番号）。
  - 起動のときは `forward_rules`・`rproxy_rules` のルールより先に読んで効かせる（`restore.global`。ルールの `crowdsec` が要るため）。戻した値も API の値と同じく確かめ（守るファイル・アクセスログの場所）、断ったもの・作れないものは効かせず `GET` の `error`（`degraded`、`part: "global"`）。戻した `crowdsec`（起動のとき・引き継ぎ・定期の照合が後から読んだとき）は最初の取得を 2 秒まで待ち、取れなくても入れる（LAPI が答えなければ、起動はルールを戻す前に、照合もそれぞれ最大 2 秒遅れる。設定ファイルの `crowdsec` を起動のときに入れるのと同じく、取れるまでの判定はルールの `on_error`。L4 の `crowdsec` は通す）。
  - 読めなければ（DB に届かない、行が読めない形）`loaded: false` で、`PATCH` は `503 not_loaded`、行も書かない。定期の照合が読めたら効かせる。そのあいだ `crowdsec` がなくて起動できなかったルールは、`crowdsec` が効いたときに動かし直す（PATCH・読み直しで入ったときも同じ）。
  - DB がなければ値はこのプロセスの中だけ（`storage: "memory"`、再起動で消える）。行が正になることはない（書くのは rproxy だけ。照合は書き直すだけ）。
- 引き継ぎ（`/admin/upgrade`）では、API の値（知らない項目も）・書いた人・時刻・`persisted`・読めていないこと・残している `crowdsec`・`geoip`・`acme` を新しいプロセスに渡し、ルールより先に効かせる。v0.4.19 より前の版への引き継ぎ（戻すとき）では API の値は渡らない（その版は知らない。DB の行は残るので、v0.4.19 以後に戻せばまた読む）。
- 設定ファイルを読み直したとき：
  - API の値がある項目がファイルに現れたらファイルが勝つ：API の値は残すが効かず、`GET /config/global` に `shadowed: true` と `warnings`（`{"code":"config.global_shadowed","item","message"}`）、ログに `config.global_shadowed`（1 回）。ファイルからまた消えたら API の値が効く。
  - live の項目は、ルールを確かめてから入れ替える（ルールの誤りで読み直しを断るときは何も変えない）。live の項目の誤りも読み直しを断る。
  - 書けないアクセスログは主のログに出し（`degraded`）、設定ファイルを確かめるたびに試し直す。
  - 新しい `crowdsec` の LAPI が答えなければ今のものを残す（`config.global_kept`、`GET` の `error`。次の読み直しでまた試す）。読み直しが LAPI を待つあいだ、ほかの `global` の変更は順番を待つ（`config.reload` の行）。ルールが使う `crowdsec`（`appsec` を使うルールがあれば `appsec_url` も）をファイルから消したときは、使うルールがなくなるまで残す（`config.global_in_use`、`GET` の `kept`、ほかの項目の PATCH でも残り、引き継ぎでも渡す）。使うルールがなくなった後の読み直しで外す。
  - `acme`（v0.4.22、#345）：誤りのある `acme` は読み直しを断る。API のルールの ACME の証明書の resolver・名前をファイルがなくしたら、前の `acme` を丸ごと残す（`config.global_in_use`、`GET` の `kept`、引き継ぎでも渡す）。読み直しのたびにファイルのものを試す。開けない `http01_listen` は `degraded`（起動のときと同じ）。`GET /config/global` の `acme` の `value` は、ファイルのものは形だけ（文字列はすべて `***`、手で書いた秘密を含みうる）、API のものは秘密らしい名前・ヘッダ・本文・URL の利用者とクエリを伏せる。
  - `geoip`（v0.4.22、#345）：開けない・mmdb でないデータベースは読み直しを断る（何も変えない）。API のルールの `geoip` のリストが要るデータベースをファイルが外したら、前の `geoip` を丸ごと残す（`config.global_in_use`、`GET` の `kept`、ほかの項目の PATCH でも残り、引き継ぎでも渡す）。読み直しのたびにファイルのものを試し、要るルールがなくなっていれば入れ替える。設定ファイルのルールのリストはファイルの `geoip` で確かめる（今までどおり）。
- テーブル（UI リポジトリの `db/migrations/013_rproxy_global.sql`）：

```sql
CREATE TABLE IF NOT EXISTS rproxy_global (
  node         VARCHAR(255) NOT NULL,   -- RPROXY_NODE_NAME (as in rproxy_rules)
  spec         JSON         NOT NULL,   -- the values set through the API, in the shape of global
  spec_version INT UNSIGNED NOT NULL DEFAULT 1,
  updated_by   VARCHAR(255) NOT NULL,
  updated_at   DATETIME(3)  NOT NULL,
  PRIMARY KEY (node)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
GRANT SELECT, INSERT, UPDATE ON rproxy.rproxy_global TO 'rproxy'@'%';
```

  権限が要るのは rproxy のノードの DB ユーザーだけで、自分の行に `SELECT`・`INSERT`・`UPDATE`（複数の rproxy では UI の `db/node-view.mjs` が作るノードごとのビュー経由）。UI はこのテーブルを読まない（値は `GET` / `PATCH /config/global` で読み書きする）ので、UI の DB ユーザーには権限を与えない。

### まだホストにないアドレスで待ち受ける（v0.4.3、`features.listen_freebind`）

VIP のように、今は別のホストが持っていて後からこのホストに来るアドレスで待ち受ける（Kubernetes の fleet で、VIP ごとに別の Gateway が同じポートを使う形。rproxy-gateway の docs/DESIGN-v0.4.x.md 7.）。

- ルールに `"listen_freebind": true`。ソケットを `IP_FREEBIND`（IPv6 は `IPV6_FREEBIND`）で開くので、アドレスがインタフェースになくても bind でき、ルールは `running` になる。アドレスが足されたら、そのアドレスに来たものから届く（ルールを作り直さない）。外されても待ち受けはそのまま。
- Linux だけ（ほかでは `features.listen_freebind` が false で、使うと `400 unsupported`）。権限は要らない（`IP_TRANSPARENT` と違い `CAP_NET_ADMIN` は要らない）。`net.ipv4.ip_nonlocal_bind=1` のホストでは付けなくても bind できる。
- 付けないルールは今までどおり：ホストにないアドレスは bind に失敗し、`failed`（`bind_failed`）。打ち間違えたアドレスを黙って受け付けないように、自動では付けない。
- UDP：特定のアドレスで待ち受けるので、返信はそのアドレスから出る（`IP_PKTINFO` は要らない）。HTTP/3（`http.http3`）の QUIC のソケットも同じく開く。
- PATCH では変えられない（ソケットを開き直すため。違う値は `unsupported`、同じ値か省けば受け付ける）。組の PUT と設定ファイルの再読み込みでは作り直し（`change: recreate`）。
- 同じポートの 2 つのルール：特定のアドレスどうし（`192.0.2.10:443` と `192.0.2.11:443`）は並べられる（キーが `listen_addr` を含む）。`0.0.0.0` / `::` のルールはそのポートをすべてのアドレスで取るので、同じポートの特定のアドレスのルールとは並べられない（どちらを先に作っても後のものが `409 already_exists`。`SO_REUSEADDR` で「より狭いアドレスが勝つ」形にはしない：どちらに届くかがアドレスの有無で変わり、取り合いが見えなくなるため）。誤りの文に重なる相手のルールと、組のルールならその組の名前が出る（`tcp/0.0.0.0:443 overlaps with tcp/192.0.2.10:443 (rule set k8s/a/web): a rule on 0.0.0.0 / :: takes the port on every address; ...`）。
- 実経路は `scripts/test-freebind.sh`（名前空間。CI の transparent のジョブ）で確かめる。

### 宛先への接続の時間（v0.4.3、`features.connect_timeout`）

L4 の `tcp` のルールの `connect_timeout`（上の表）。止まったノードの宛先は SYN に答えないので、断られる（RST）のと違い、接続はほかに宛先があるときの 5 秒か、ないときの 30 秒（v0.4.20 から。前は OS の再送で Linux は約 2 分）まで待つ。`connect_timeout` でこれを短くすると、そのあいだに来た接続も早く次の宛先に移り、宛先は `outlier_detection` で外れる（既定は 1 回で 10 秒）。

- 宛先が 1 つ・複数のどちらでも効く（複数のときは 5 秒の代わり）。`tls.routes` の宛先も同じ。
- 短すぎると、混んだ宛先・遠い宛先を落ちたとみなす。同じクラスタの中なら `1s`〜`3s` を目安に（SYN の最初の再送が 1 秒後）。
- `http` のルールは今までどおりサービスの `timeouts.connect`（既定 5 秒）。
- UI の DB（`forward_rules`）から戻したルールも、`options` 列の `connect_timeout`（API と同じ文字列）を読む（v0.4.21、#379、UI #184、`features.db_connect_timeout`）。v0.4.20 までは読まず、`options` に書いた行は知らないキーとして戻らなかった。

### 中継の時間切れと keepalive（v0.4.20、#353、`features.tcp_idle_timeout`）

L4 の `tcp` のルールの中継（passthrough・`sni`・`terminate`・STARTTLS）には、何も運ばない接続の時間切れがある。前はなかったので、何も送らない接続・片側だけ閉じた接続・消えた相手（NAT の表から落ちた）の接続が、fd・`limits` の数・宛先の接続数をいつまでも持っていた。

- `idle_timeout`（上の表、既定 `1h`）：どちらの向きにも 1 バイトも運ばない（読めない・書けない）時間がこれを超えたら、両側をリセット（RST）して閉じる。途中で切ったものを完全に終わったように見せないため（データの完全性）。相手が読まないので書けないまま（転送先が止まっている）も、運べていないので同じく閉じる。運んでいるあいだは延びる（splice の道も同じ）。判定はおよそ `idle_timeout` の 1/8（最大 1 分）ごとで、その分遅れることがある。
- 片側が送り終えた（FIN、半分閉じ）後：残りの向きが `half_close_timeout`（既定 1 分。`idle_timeout` が短ければそれ）何も運ばなければ閉じる。運んでいれば続く（送り終えた後に長いダウンロードを受ける使い方はそのまま）。送り終えてから最初の返事まで長く待つもの（`nc -N`、要求を送って `shutdown(SHUT_WR)` してから答えを待つ RPC・バックアップの道具）は `half_close_timeout: "0s"`（`idle_timeout` だけになる）か長めの値にする。
- `0s`：その上限なし。v0.4.19 までと同じにするには `idle_timeout: "0s"` と `half_close_timeout: "0s"`。
- 時間を延ばすのは接続のバイト（アプリケーションのデータ）だけ。TCP の keepalive のプローブはカーネルの中で答えるので数えない：アプリケーションの ping を送らず `SO_KEEPALIVE` だけで生かしている接続（DB のコネクションプールなど）は、1 時間黙ると切れる。長く黙る接続（DB のプール・SSH・MQTT などで keepalive が 1 時間より長いもの）は、長めの値か `0s` にする。
- UI の DB（`forward_rules`）から戻したルールは、`options` 列の `idle_timeout` / `half_close_timeout`（API と同じ文字列、UI #181）を読む。なければ既定（`1h` / `1m`）。
- ログは `conn.close` の `reason` が `idle_timeout` / `half_close_timeout`（警告の `conn.error` ではない）。
- 両側のソケット（受け付けた接続・宛先への接続）に `SO_KEEPALIVE`（`http` のルールの受け付けた接続と、`http` のサービスの転送先への接続にも付く）。間隔はカーネルの設定（`net.ipv4.tcp_keepalive_time` など、既定は 2 時間後から 75 秒ごとに 9 回）で、`idle_timeout: 0s` の接続でも消えた相手に気づける。`TCP_USER_TIMEOUT` は付けない（keepalive と一緒だと最初の応答のないプローブで切れる。長くすると消えた相手への再送をカーネルの既定（`tcp_retries2`、約 15 分）より長く待つ。読まない相手は `idle_timeout` で閉じる）。
- `http` のルールは今までどおり `global.http.timeouts`（二重には掛けない）。
- TLS のハンドシェイクの同時の数には、プロセス全体の上限を設けない（#359 で決めた）：ハンドシェイクは 10 秒（`http` は `global.http.timeouts.tls_handshake`）で切れ、CPU はワーカーのスレッドの数までしか使わず、送信元ごとの数・速さはルールの `limits` で絞れる。全体の上限は、ほかのルールの正しい接続まで待たせることになる。

### PROXY protocol を受け取る（v0.4.13、#296、`features.proxy_protocol_in`）

前段（ロードバランサ・別の rproxy・Kubernetes の Gateway など）が PROXY protocol v1 / v2 のヘッダを付けて送ってくるとき、`tcp` のルールの `proxy_protocol` でヘッダを読み、そこに書かれたアドレスを本当のクライアントとして扱う。PROXY v2 で受けて PROXY v2 で送る（`source_ip: proxy_v2`）こともできる。

```json
{"protocol": "tcp", "listen_addr": "0.0.0.0", "listen_port": 25,
 "remote_addr": "10.0.0.25", "remote_port": 25, "source_ip": "proxy_v2",
 "proxy_protocol": {"from": ["10.2.0.0/16", "172.16.10.19/32"], "required": true}}
```

- 信じるのは `from` の接続元（TCP の相手のアドレス、すぐ前の段）が送るヘッダだけ。ヘッダの中のアドレスでは判定しない。`from` は空にできず、`0.0.0.0/0`・`::/0` も `invalid`（誰のヘッダでも信じる設定は作れない）。
- `from` の接続元からは、接続の最初にヘッダを読む（v1 か v2 かは先頭のバイトで見分ける）。`required: true`（既定）なら、ヘッダがなければ断る。`false` なら、ヘッダがなければ接続元のアドレスのまま。壊れた・長すぎる・届き終わらないヘッダはどちらでも断る。
- `from` の外からの接続：ヘッダは読まず、ふつうの接続として扱う。ただし、ヘッダらしきもの（v2 の署名 `\r\n\r\n\0\r\nQUIT\n` か `PROXY `）で始まる接続は断る（`from` に前段を書き漏らしたことに気づけるように。そのヘッダがデータとして転送先に届くこともない）。クライアントから先に送るルール（TLS の `sni`・`terminate`、`http`）では最初のバイトを待って確かめる。サーバから先に送ることのある平文の TCP と STARTTLS では待たず、受け付けたときと転送先につながったとき（平文の TCP）にもう届いているバイトだけを見る。
- 大きさの上限：v1 は 107 バイト（仕様の上限）、v2 は固定の 16 バイトの後が 4096 バイトまで（アドレスと TLV を合わせて。前段が付ける TLV はずっと小さい）。ヘッダは受け付けてから 5 秒以内に届き終わること（ゆっくり送る相手に接続を持たせ続けない。変えられない）。
- v2 の TLV（ALPN・SNI・TLS の情報など）は読み飛ばす（転送先へは rproxy 自身が見たものを書く）。v2 の `LOCAL`（前段のヘルスチェック）、v1 の `UNKNOWN`、v2 の `AF_UNSPEC`・`AF_UNIX` は接続元のアドレスのまま。TCP の接続に UDP（`DGRAM`）のヘッダが来たら断る。
- ヘッダのクライアントを使うところ：`allow_from`・`geoip`・`crowdsec`・`limits`（送信元ごと）・`bandwidth`（送信元ごと）、ログの `client`（`conn.open`・`conn.close`・`conn.error`・`conn.denied`・`conn.limited`・`http.access`）、`http` のルールの `X-Forwarded-For`・`X-Real-IP`（`global.trusted_proxies` で信じるかもこのアドレスで決める）、転送先への `source_ip`（`proxy_v1` / `proxy_v2` はヘッダのクライアントを書き、`transparent` はヘッダのクライアントを送信元にする。戻りの経路の前提は今までと同じ、docs/TRANSPARENT.md）。転送先へのヘッダの宛先のアドレスは、今までどおり rproxy が受けたアドレス。
- 前段（ヘッダを送ってきた接続元）のアドレスとポートは、ログの `proxy_peer` に残す（ヘッダのない接続では省く）。
- 断った接続は `stats.denied` に数え、`conn.denied` を `warn` で出す：`reason: proxy_protocol`（`from` の前段からのヘッダがない・壊れている・遅い。`client` は前段、`error` に理由）、`reason: proxy_protocol_untrusted`（`from` の外からのヘッダ。`version` に `v1` / `v2`）。
- `required: false` のルールに、サーバから先に送るプロトコル（SMTP・MySQL など）でヘッダなしの接続が来ると、ヘッダを待つ 5 秒の後に通す。前段が必ずヘッダを付けるなら `required: true` のままにする。
- HTTP/3（`http.http3`、UDP）にはヘッダがなく、QUIC の接続は接続元のアドレスで扱う。`udp` のルールのデータグラムごとのヘッダは下の「`udp` のルール」。
- PATCH で変えると次の接続から効く（接続は切らない）。組の PUT・設定ファイルの再読み込みでもその場で変わる（`change: in_place`）。

#### `udp` のルール（v0.4.16、#312、`features.proxy_protocol_in_udp`）

多段の構成（外側の rproxy → 内側の rproxy → 転送先）で、UDP でもクライアントのアドレスを最後まで保つ。外側の `source_ip: proxy_v2` はデータグラムごとに PROXY v2（DGRAM）のヘッダを前に付けて送る。内側の `udp` のルールの `proxy_protocol` がそれを読み、外してから転送先へ送る。

```json
{"protocol": "udp", "listen_addr": "0.0.0.0", "listen_port": 443,
 "remote_addr": "10.0.0.43", "remote_port": 443, "source_ip": "proxy_v2",
 "proxy_protocol": {"from": ["10.2.0.0/16"]}}
```

- `from`・`required` の意味は TCP と同じ。違うのは、ヘッダが接続の最初に 1 回ではなく、`from` の前段からのデータグラムの 1 つ 1 つの前に付くこと（rproxy 自身の `source_ip: proxy_v2` が送る形）。
- **`from` は外から偽れない網にいる前段だけにする**（#332）。UDP には接続（TCP のハンドシェイク）がないので、rproxy は前段をデータグラムの送信元の IP だけで信じる。`from` のアドレスを名乗ったデータグラムを外から届けられる網（送信元の偽装を止めていない網、インターネットに面したアドレス）では、だれでも好きなクライアントを名乗れる（`allow_from`・`geoip`・`crowdsec`・`limits`・ログ・転送先への `source_ip` がそのアドレスになる）。前段と rproxy の間は、外からのそのアドレスのパケットを捨てる私的な網（同じ L2・VPC の中、境界で送信元の検査（BCP 38）をする網）にする。`from` が私用・ループバック・リンクローカル・CGNAT の外のアドレスを含むと、作成・変更のときに `rule.proxy_protocol_public`（`warn`）を出す（v0.4.20、#354。断らない）。
- 受け付けるのは v2 の DGRAM（UDP over IPv4 / IPv6）だけ。v1（UDP の形がない）、STREAM（TCP）のヘッダ、壊れたヘッダ、データグラムの中で終わらないヘッダは捨てる。大きさの上限は TCP と同じ（固定の 16 バイトの後が 4096 バイトまで）。v2 の `LOCAL`・`AF_UNSPEC` は前段のアドレスのまま。TLV は読み飛ばす。
- `required: true`（既定）なら、`from` からのヘッダのないデータグラムは捨てる。`from` の外からヘッダ（v2 の署名か `PROXY `）で始まるデータグラムも捨てる。捨てた数は `stats.denied`、ログは `conn.denied`（`warn`、`reason: proxy_protocol` / `proxy_protocol_untrusted`、`client` は前段）。ログは送信元ごとに間引く（ほかの UDP の拒否と同じ。省いた数は次の行の `suppressed`）。
- セッションは（前段のアドレス・ポート, ヘッダのクライアント）ごと（ワイルドカードの待ち受けでは受けたアドレスごとにも分かれる）。返事は、データグラムが来た前段のアドレス・ポートへ、ヘッダを付けずに返す（外側の rproxy はセッションごとのソケットで受けて、クライアントへ返す）。同じ前段のポートからのヘッダが別のクライアントを書いてきたら、別のセッションになる（前のセッションは `udp_idle_secs` で終わる）。
- ヘッダのクライアントを使うところは TCP と同じ：`allow_from`・`geoip`・`crowdsec`・`limits`（送信元ごとのセッションとデータグラム）・`bandwidth`（送信元ごと）、ログの `client`（前段は `proxy_peer`）、転送先への `source_ip`（`proxy_v2` はヘッダのクライアントを書き、`transparent` はヘッダのクライアントを送信元にする）と `tls.routes[]` の `source_ip`（#297）。
- `tls.mode: sni`（DTLS・QUIC）は、ヘッダを外してから名前を読む。同じソケットからの別の名前の新しい QUIC の接続でセッションを作り直すのも同じ。`tls.mode: terminate`（DTLS の終端）も、ヘッダを外したデータグラムで DTLS を話す。
- `proxy_protocol` のないルールの道筋は変わらない（データグラムのまとまりごとに 1 回、値を読むだけ）。
- DPDK の道（`global.performance.dpdk`）はヘッダを読まない：DPDK のポートのアドレスで待ち受ける `udp` のルールに `proxy_protocol` を付けると、どの道でも断る：作成は `bind_failed`、PATCH（`dry_run` も）は同じ誤り、組の PUT と設定ファイルの再読み込みはその場で変えずに作り直すので、そのルールは同じ誤りで `failed` になる。
- `http` のルールの HTTP/3（quinn の UDP）は範囲の外で、今までどおりヘッダを読まない（QUIC の接続は接続元のアドレス）。
- PATCH で付ける・外すと、次のデータグラムのまとまりから効く（ルールは止めない、`change: in_place`）。

### `tls.routes[]` の `source_ip`（v0.4.13、#297、`features.route_source_ip`）

1 つのポートで、名前ごとに転送先へのクライアントのアドレスの渡し方を変える。例：`:443` の `http` のルールはそのまま L7 で扱い、Kubernetes へそのまま流す名前だけ PROXY v2 を付ける。

```json
{"protocol": "tcp", "listen_addr": "0.0.0.0", "listen_port": 443,
 "tls": {"mode": "terminate", "certificates": [{"cert_file": "/etc/rproxy/tls/www.pem", "key_file": "/etc/rproxy/tls/www.key"}],
  "routes": [{"server_names": ["**.tenant.example.com"], "passthrough": true,
   "remote_addr": "10.2.255.131", "remote_port": 443, "source_ip": "proxy_v2"}]},
 "http": {"routes": [{"name": "www", "match": "Host(`www.example.com`)", "service": "www"}],
  "services": {"www": {"servers": [{"url": "http://10.0.0.80:8080"}]}}}}
```

- route の `source_ip` は、ルールの `source_ip` より先に使う。省けばルールのもの（今までどおり）。一覧・`GET /rules` には書いたときだけ出る。
- 書ける route：TLS を終端せずに L4 で転送先へつなぐもの。`terminate` のルール（`http` のルールを含む）の `passthrough: true` の route と、`sni` のルール（`tcp`・`udp`）の route。rproxy が終端する route（`passthrough` でない `terminate` の route）に書くと `400 unsupported`（ルールの `source_ip` を使う）。
- 値：`proxy`（ヘッダなし）・`proxy_v1`・`proxy_v2`。`udp` の `sni` のルールの route では `proxy_v1` は `unsupported`（ルールと同じ。`proxy_v2` はデータグラムごとの DGRAM のヘッダ）。
- `transparent` は route ごとには選べない（`400 unsupported`）。`IP_TRANSPARENT` のソケット・ポリシールーティング・転送先からの戻りの経路の準備はルールの単位で、名前ごとに変えると戻りの経路が合わなくなるため。`transparent` のルールの route に `proxy`・`proxy_v1`・`proxy_v2` を書くと、その route の転送先へは rproxy のアドレスからつなぐ。
- `http` のルールそのものは `X-Forwarded-For` で渡す（ルールの `proxy_v1` / `proxy_v2` は今までどおり `invalid`）が、その passthrough の route には付けられる。
- ヘッダの中身はルールの `source_ip` と同じ：送信元はクライアント（`proxy_protocol` で受けた接続ではヘッダのクライアント）、宛先は rproxy が受けたアドレス。終端していないので PROXY v2 の TLS の TLV は付けない。
- PATCH（`tls` を送る）・組の PUT・設定ファイルの再読み込みで、接続を切らずに変わる（`change: in_place`、次の接続から）。ルールの `source_ip` は今までどおり変えられない（作り直し）。

### API のルールが指せるファイル（v0.4.17、#319、`features.protected_files`）

ルールのファイルの項目（`tls` と `http` のすべての `*_file`：証明書・鍵・チェーン・CA（`client_auth`・`upstream`・`routes[].upstream`・サービスの `tls`）、`basic_auth.users_file`、`oidc.client_secret_file`・`cookie_secret_file`・`ca_file`）を、API（`POST` / `PATCH /rules`・`PUT /rulesets/{name}`、`dry_run` も）からは次のように制限する。`rules:write` のトークンが、保存した証明書や ACME の鍵で TLS を終端したり、秘密を自分の用意した issuer に送らせたりできないように。

- 証明書のストア（`RPROXY_CERT_STORE`）と ACME の保存先（`global.acme.storage`）の下、設定とオプションの秘密のファイル（`global.crowdsec.api_key_file`、`global.acme` の DNS のプロバイダの `api_key_file`・`secret_file`・`tsig_secret_file`・`credentials_file`・EAB の `hmac_key_file`・アカウントの `key_file`、`RPROXY_TOKEN_FILE`、`RPROXY_TLS_KEY`、`RPROXY_DIFF_TOKEN_FILE`）は指せない：`403 protected_file`。トークンのスコープ（`acme:write`・`admin`）に関係なく断る。保存した証明書は `{"cert": "<name>"}`、ACME の証明書は `{"acme": ...}`（`acme:write`）で使う。
  - パスは書いたとおりと実際に行き着く先の両方で比べる：ファイルを開いて（読まずに、`O_PATH`）その fd の本当のパス（`/proc/self/fd`）と inode を見るので、シンボリックリンク・`..` では回り込めない（秘密のファイルはハードリンクも inode で見つける。ストア・ACME の保存先は、行き着く先のディレクトリのどれかがその（デバイス, inode）なら同じとみなすので、bind mount で別の場所に見せても断る）。まだないパス（後で保存される証明書）は、ある親のディレクトリまでたどって比べる。
  - カーネルのファイルシステム（`/proc`・`/sys`・`/dev` の下と、procfs・sysfs・devtmpfs などの上のファイル。`statfs` の種類で見る）も断る：`/proc/self/environ`（DB のパスワードなどの環境変数）・`/proc/self/fd/N`（開いているファイル）は rproxy のもので所有者の確かめを通ってしまうため。
  - 秘密のファイルはそのファイルだけ（同じディレクトリのほかのファイルは指せる。既定の `/etc/rproxy` にはトークンとルールのファイルが並ぶため）。
- `allow_certs` のあるトークン（保存した証明書の一部に絞ったトークン）は、ルールにファイルのパスを書けない：`403 file_not_allowed`。証明書は `allow_certs` の内の `{"cert": "<name>"}` で使う。
- OIDC の client secret のファイル（rproxy が issuer に送る）は、同じ `issuer`（末尾の `/` を除く）と `client_id` の client secret としてだけ使える。ほかのルール（設定ファイル・API・組）を含めて、cookie の秘密・別の issuer や client の client secret・`users_file`・鍵などにも使っていれば `409 secret_reuse`（同じ client を複数のルールで使うのはよい）。`PUT /rulesets` での断りも `/rules` と同じく `event: audit`（`outcome: forbidden`、`code`）に残る。誤りの文はこの変更のルールのことだけで、ほかのルールのキー・項目・パスは出さない。確かめは 1 つずつで、通った変更のファイルはその変更が終わるまでほかの確かめにも数える（同時の 2 つの変更が両方通ることはない。変更そのもの（名前解決など）は待たせ合わない）。
- 設定ファイルのルール（`origin: static`）は今までどおり（ホストの管理者のもの）。`--check-config` が同じものを警告にする（`... is under the certificate store ...; allowed in the settings file, but the same rule from the API is refused (403 protected_file)`、`409 secret_reuse`）。
- 前の版で API から作ったルール（DB・組の保存から戻すもの、DB との照合、引き継ぎ）は断らずに動かし、守るファイルを指していれば `rule.protected_file`（`warn`。ルールと項目だけで、パスは出さない）をログに出す。そのルールの API での変更（PATCH）は、PATCH で出来上がるルール全体で確かめるので、宛先だけの PATCH でも守るファイルを指したままなら `403 protected_file`（ファイルを置き換える PATCH は通る）。
- `oidc` のセッションの cookie は、cookie の名前に加えて `issuer` と `client_id` にも結びつける（AES-256-GCM の関連データ）。同じ cookie の秘密を使うほかの `oidc` のミドルウェアの cookie は通らない。この版に上げると、今のセッションは一度だけサインインし直しになる。

### 持ち主だけが直す・消す（v0.4.23、#401、`features.rule_owners`）

`admin` のスコープのトークンは何でもできる。`admin` でないトークン（サービスアカウント）はルールを作れ、**自分で作ったものだけ** を直す・消すことができる。ほかのトークンが作ったものには触れない。

- 対象：`PATCH` / `DELETE /rules/{protocol}/{listen_addr}/{listen_port}`（`dry_run` も）。持ち主はルールの表の鍵の中で確かめる（確かめた後にほかのトークンが同じキーに作ったルールを変えない）。持ち主でなければ `403 not_owner` で、何も変えない（監査ログは `outcome: "forbidden"`・`code: "not_owner"`）。rproxy の API に一時停止・再開の口はない（UI は一時停止を `DELETE`、再開を `POST` で行う）ので、それも同じ。
- 持ち主：`origin: "api"` は `created_by`、`dynamic` は作ったトークンを rproxy が覚える（引き継ぎで渡す）。`admin` が直しても持ち主は変わらない。読むこと（`GET`）は今までどおり。
- 作ったトークンの分からないルール（UI の `forward_rules` から戻したもの、前の版の `rproxy_rules` の行で `created_by` が空のもの。API で作った `dynamic` のルールは再起動で消え、引き継ぎでは持ち主ごと渡るので入らない）：`admin` と、トークンファイルで **`allow_restored: true`** のトークンだけが直す・消すことができる。直しても持ち主は分からないまま（ほかの `allow_restored` のトークンも直せる）。
- 重ねる分（`PUT` / `DELETE /rules/{key}/overlay`、`dry_run` も）：今の重ねる分の `created_by` のトークンと `admin` だけ。重ねる分がなければ、`rules:write` とポートのあるトークンならどれでも作れる（作ったトークンのものになる）。`If-Match` / `If-None-Match`（#399）は先に確かめるので、`If-None-Match: *` で作る取り合いに負けたトークンは `403` ではなく `412` を受け取る。
- 組（`PUT` / `DELETE /rulesets/{name}`）：前から持ち主だけ（セキュリティレビュー M3）。断るときの `code` も `not_owner` にそろえた。組のルールを個別に直す・消すのは、誰でも今までどおり `409 owned`。設定ファイルのルールは `409 static`。
- 持ち主はトークンの **名前**。同じ名前で `sha256` を入れ替えれば持ち主は変わらない。名前を変えると、前の名前で作ったものは `admin` だけが直せる（「トークン・証明書の入れ替え」）。1 行に 1 トークンの書き方のトークン（`token-1`…）とトークンファイルのないときは `admin` なので、何も変わらない。
- **UI（TCP-UDP-rproxy-ui）**：UI は 1 つのトークンで話し、利用者ごとの持ち主は UI が自分で確かめる。**UI のトークンは `admin` にする**：UI の「API のルール」の画面（ほかのトークンが API で作ったルールを UI の管理者が直す・消す）と、複数のノードの同期の送り直しは、ほかのトークンが作ったルールを UI のトークンで変えるので、`admin` でないと `403 not_owner` になる。それらを使わない構成では、`admin` の代わりに **`allow_restored: true`** でもよい：UI が動いている間に作ったルールは UI のトークンのもの、rproxy の再起動の後に `forward_rules` から戻したルールは作ったトークンが分からないので `allow_restored` で直せる（付けないと、再起動の後に UI からそのルールを直す・一時停止する・消すことが `403 not_owner`）。UI の README の手順（1 行に 1 トークンの書き方）は `admin` なので何も要らない。`allow_restored` は UI のトークンにだけ付け、サービスアカウントには付けない。
- rproxy-gateway のコントローラは組だけを使う（ルールの `PATCH` / `DELETE` も重ねる分も使わない）ので、変わらない。

### トークンのグループ（v0.5.5、`features.token_groups`）

トークンファイルのトークンに `group`（名前 1 つ、`[A-Za-z0-9._-]{1,64}`）を書くと、**同じグループのトークンが作ったルール・組・重ねる分も** 直す・消すことができる。複数のトークン（環境ごとのトークンなど）で同じ入口のルールを一緒に直すときに使う。`group` を書かないトークンは今までどおり（自分で作ったものだけ）。

```yaml
tokens:
  - {name: cloudserver-dev,  sha256: 2c26b46b..., scopes: [rules:read, rules:write], allow_listen_ports: "443", group: gate}
  - {name: cloudserver-prod, sha256: fcde2b2e..., scopes: [rules:read, rules:write], allow_listen_ports: "443", group: gate}
```

- 持ち主は今までどおり作ったトークン（`created_by`、組の `owner`）。グループは保存しない。直せるかは、そのリクエストを認めたときのトークンファイルで決める（リクエストの途中で読み直しても、そのリクエストの判断は変わらない）：`admin` ／ 持ち主が自分 ／ 持ち主のトークンが自分と同じ `group` ／ 作ったトークンの分からないルールは `allow_restored`。ルールの表の鍵の中の確かめ（「持ち主だけが直す・消す」）も同じトークンファイルの版で行う。
- グループで広がるのは **誰のものを直せるか** だけ。何をしてよいかは **直すトークン** の制限のまま：`scopes`、`allow_listen_ports`（変えるルールの今のポートも）、`allow_rulesets`、`allow_certs`、`allow_freebind`、`acme:write`。`max_rules`・`max_rulesets` は作ったトークンに数える（ほかのメンバーのルールを直しても数は動かない）。ほかのメンバーの組の `PUT` では、組のルールの数（組の持ち主のもの）を直すトークンと組の持ち主の両方の `max_rules` で確かめる（増やすときだけ）。グループ全体の上限はない。`persist` も広がらない：`admin` でないトークンがほかのメンバーの重ねる分・組を直しても、保存するかは今のまま（`persist: true` のメンバーが直しても保存されず、保存されたものは保存が続く）。
- メンバーはトークンファイルだけで決まる（読み直しはトークンと同じ：SIGHUP、`RPROXY_TOKENS_CHECK_SECS`）。API・DB で変える口はない。後からグループに入ったトークンが前に作ったものも、すぐにグループで直せる。抜ければ本人と `admin` だけに戻る。**トークンファイルから消したトークンが作ったものは、グループのメンバーも直せない**（`admin` だけ。今までどおり）。トークンの入れ替えは名前を変えずに `sha256` を替える。
- `admin` のトークンの `group` は効かない（`admin` は何でも直せ、`admin` が作ったものは `admin` だけのまま）。
- 鍵・秘密のファイル（下の「ほかの持ち主の鍵・秘密のファイル」）：同じグループのトークンのものは同じ持ち主として比べる。**グループに入れることは、鍵・秘密のファイルを分け合うことでもある**。前に作ったものを分けたくないトークンはグループに入れない。
- 断りは `403 not_owner` のまま。文は「ほかのトークン（このトークンのグループの外）のもの」で、相手の名前・グループは出さない（グループのないトークンへの組の断りは、今までどおり持ち主の名前を出す）。
- `rproxy-api --check`：`group` の形の誤りは誤り、`admin` のトークンの `group`（効かない）とメンバーが 1 つだけのグループは警告。
- 保存・引き継ぎ・DB の migration は要らない（グループはトークンファイルにだけある）。v0.5.4 以前に戻すときは先に `group` を外す（知らない項目のあるトークンファイルを丸ごと読まない）。
- 監査（`event: "audit"`）：直したトークンに `group` があれば `group`、直したものの持ち主が直したトークンと違えば `created_by`（持ち主）が付く。`token` は今までどおり実際に変えたトークン。

### ルールの `ETag` と `If-Match`（v0.5.5、`features.rule_etag`）

- ルールの表示（`GET /rules`・`GET /rules/{key}`・作成・変更の答え。組のルール・固定ルールも）に `etag`：ルールの本文の形（`POST /rules` の形、`rproxy_rules.spec` と同じ）を、キーの順の JSON にした SHA-256 の先頭 16 桁に `r-` を付けたもの（`"r-3f2a…"`）。状態・統計・持ち主・時刻は入れない（設定が同じなら同じ値）。保存も引き継ぎもしない。戻したときに検証で落ちたルールは保存されていた本文から。
- `GET /rules/{key}`・`POST /rules`・`PATCH /rules/{key}` の答えに `ETag` ヘッダ（`etag` を `"` で囲んだもの）。
- `PATCH` / `DELETE /rules/{key}`（`dry_run` も）の `If-Match`：**任意**。あれば今の `etag` と比べ、違えば `412 precondition_failed`（何も変えない）。本当の変更はルールの表の鍵の中で、持ち主の確かめの後にもう一度比べる（確かめてから変えるまでの間にほかのトークンが変えたものを上書きしない。`PATCH` を作った元のルールが鍵の中のルールと違うとき（A → B → A の間）も `412`）。`*` は「ルールがあれば」。ルールがなければ `If-Match` があるときは `412`（ないときは今までどおり `404`）。値は `ETag` ヘッダの引用符つきでも、本文の `etag` のままでもよく、`W/`・カンマ区切りも受ける（組と同じ）。
- 判断の順：`409 static` / `409 owned`（固定ルール・組のルールは `If-Match` があっても今までどおり）→ 持ち主（`403 not_owner`。持ち主でないトークンに `etag` が合うかを教えない）→ `412` → ポート・ファイル・上限。
- `If-None-Match` は `PATCH` / `DELETE /rules/{key}` では `400 invalid`（意味がない）。
- 同じ本文に戻った（A → B → A）ルールは同じ `etag` なので通る。
- 表示に `updated_by`・`updated_at`（最後に変えたトークンと Unix 秒）：`origin: "api"` のルール（`rproxy_rules` の列）と、API で作った `dynamic` のルール（`created_by`・`created_at` も。rproxy が覚え、引き継ぎで渡す）。UI の `forward_rules` から戻したルール（作ったトークンが分からない）・固定ルール・組のルールには出さない（組のルールは組の `updated_by`）。DB の migration は要らない（`rproxy_rules` には前から `updated_by`・`updated_at` がある）。
- `etag`・`updated_by`・`updated_at` は表示だけの項目で、ルールの形の差分（`dry_run` の `diff`）・組の `etag`・`rproxy_rules.spec` には入らない。

### ほかの持ち主の鍵・秘密のファイル（v0.4.18、#323、`features.file_owners`）

ルールの鍵・秘密のファイル（`tls` と `http` の `key_file`（証明書の鍵・サービスのクライアント証明書の鍵）・`client_secret_file`・`cookie_secret_file`・`users_file`）は、ほかの持ち主のルールが指していれば、API（`POST` / `PATCH /rules`・`PUT /rulesets/{name}`、`dry_run` も）からは指せない：`409 file_in_use`。ルールの組やポートに絞ったトークンが、別のチームのルールの鍵で自分のポートの TLS を終端して、そのサイトになりすませないように。証明書・チェーン・CA のファイルは公開のものなので共有してよい。

- 持ち主：API で作ったルールは作ったトークン（`origin: "api"` は `created_by`。`dynamic` は rproxy が覚える。`admin` が PATCH しても持ち主は変わらない。v0.4.23 からほかのトークンは直せない、「持ち主だけが直す・消す」）、組のルールは組の持ち主、設定ファイルのルール（`origin: static`）は設定ファイル、UI の `forward_rules` から戻したルール（作ったトークンが分からない）はどのトークンのものでもない。
- `admin` のスコープのトークン（トークンファイルがないときも）は断らない。同じトークンは自分のほかのルール・組と共有できる。v0.5.5 から、同じ `group` のトークンのものも同じ持ち主として共有できる（「トークンのグループ」）。
- 同じファイルかは inode で比べる（ハードリンク・シンボリックリンク・`..` でも同じ）。中身が同じでも写しは別のファイル。
- PATCH・組の PUT は、置き換えるルールが今指しているファイルを指したままにできる（新しく足すファイルだけを比べる。宛先だけの PATCH は通る）。
- 誤りの文はこの変更のルールの項目とパスだけで、相手のルール・持ち主・項目は出さない。
- 前の版で作られ、すでに持ち主の違うルールと同じファイルを指しているルール（DB・組の保存から戻すもの、DB との照合、引き継ぎ）は断らずに動かし、`rule.shared_file`（`warn`。`rule`・`field`・`other_rule`・`other_field`・`phase`、パスは出さない）を組み合わせごとに 1 回出す。
- 作ったトークンは引き継ぎ（SIGUSR2）で渡す。再起動の後、`origin: "dynamic"` のルール（`forward_rules` から戻る）は作ったトークンが分からないので、どのトークンのものでもない。
- UI は #155 からルールにファイルのパスを書かせないので、UI からの操作には関わらない。制御 API を直接使う複数のトークン（rproxy-gateway のコントローラ以外）の構成が対象。

### 戻すときに検証で落ちたルール（v0.4.18、#327、`features.invalid_restored`）

DB（`forward_rules`・`rproxy_rules`）から戻すルール（と引き継ぎで渡ったもの）が検証に通らないとき、起動は止めず、`GET /rules`・`GET /rules/{protocol}/{listen_addr}/{listen_port}` に `state: "failed"`・`error`（理由）で出す（前の版はログだけだった）。

- 本文は保存されていたまま（省いた項目は新しいルールの既定）。`origin` は `dynamic`（`forward_rules`）か `api`（`rproxy_rules`。`persisted`・`created_by`・`created_at` も）。`conditions` は `Accepted` が `False`（`reason: Invalid`）、`Programmed` が `Failed`。ログは `rule.failed`（`phase: restore`、照合では `reconcile`、`code`）。
- 待ち受けは開かず、ポートも持たないが、キーは持つ：同じキーの `POST`（組の PUT・設定ファイルのルールも）は `409 already_exists`。
- `DELETE` で消せる（`api` のものは `rproxy_rules` の行も消す。`forward_rules` は rproxy が書かないので、UI で直さなければ次の起動でまた出る）。
- `PATCH` で直せる：保存されていた本文に PATCH の項目を重ね（ある項目だけ。宛先は今までどおりまとめて置き換える）、新しいルールとして検証する。通らなければ `400` で何も変えない。通れば同じ `origin` で起動する（`api` は行を書き直す）。動いていないので `source_ip`・`listen_freebind`・`listen_port_end` も変えられる。起動できなければ（ポートが使用中など）ほかの PATCH と同じく `failed` のルールになる。`dry_run` も同じ（`action: update`、`change: recreate`）。
- 引き継ぎ（SIGUSR2）では保存されていたままの本文を渡し、新しいプロセスでもう一度検証する（新しい版で通れば動く）。
- 照合（`RPROXY_PERSIST_CHECK_SECS`）：`rproxy_rules` の行が変わればもう一度試し、行がなくなれば一覧から消す。
- `listen_addr` が IP アドレスでない行は API で指せないので、今までどおりログ（`rule.failed`）だけ。
- 鍵・秘密のファイルはそのルールの持ち主（`api` は `created_by`）のものとして数える（ほかのトークンは指せない、`409 file_in_use`。直す PATCH（そのルールを PATCH できるトークンならどれでも。動いているルールと同じ）は同じファイルを指したままにできる）。消すと持ち主も忘れる。
- 起動時・引き継ぎで戻すルールの組のルールと同じキーなら、組のルールを残し、このルールは一覧から外す（`restore.conflict`。照合でも行は `restore.conflict` のまま）。組がそのルールを入れなかったとき（この版で検証に通らない・ポートが重なるなど）は、このルールをそのまま残す。組の `PUT` でそのキーのルールを足すと、組の外のルールと同じく先に断る（`409`、`errors` の `already_exists`）。組が取ったキーの行の `created_by` も忘れる。
- `/metrics` の `rproxy_rules{state="failed"}` に数え、`rproxy_rule_up` は 0。

### 応答のキャッシュ（v0.4.19、#340、`features.middlewares` の `cache`）

ミドルウェア `cache` は GET の応答をメモリに `ttl` のあいだ持ち、その間の同じリクエストに転送先へ送らずに答える。多くのクライアントが同じ JSON を数秒おきに取りに来る構成（例：ワールドごとに 5 秒に 1 回取りに来て、元のデータは 1 秒ごとに新しくなる）で、転送先へのリクエストを減らすためのもの（`ttl: 1s` なら、1 秒ごとに最新を配りながら、転送先へはキーごとに 1 秒に 1 回）。

```yaml
http:
  routes:
    - name: state
      match: Host(`api.example.com`) && Path(`/state.json`)
      service: app
      middlewares: [gzip, micro]
  middlewares:
    gzip: {compress: {}}
    micro:
      cache:
        ttl: 1s                # 必須。100ms〜24h
        stale_on_error: 30s    # 既定 0s
        max_body: 1048576      # 既定 1 MiB（64 MiB まで）
        max_entries: 1024      # 既定 1024
        max_memory: 67108864   # 既定 64 MiB
        vary: [Accept-Language]
        status: [200]          # 既定 [200]
        header: X-Cache        # 既定 X-Cache。"" で付けない
```

- キー：ルート（同じミドルウェアを書いたルートでも、ルートごとに別の答え）、受けた方式とポート（`http:80`・`https:443` など）、ホスト（小文字・ポートなし）・パス・クエリ（前のミドルウェアが書き換えた後。転送先が受け取るもの）、`vary` に書いたリクエストのヘッダの値（`Accept-Encoding` は符号化の名前を小文字にして並べ替えて比べる）、`tls.client_auth` のあるルールではクライアント証明書（rproxy が転送先へ渡す `X-Client-Verify` と `X-Forwarded-Client-Cert` の中身。証明書のないクライアントも 1 つの値）。メソッドは GET だけを持ち、HEAD は GET の答えから本文なしで答える（HEAD だけでは持たない）。
- 同時のリクエストをまとめる：持っていない（期限が切れた）キーに最初に来たリクエストだけが転送先へ行き、その間に来た同じキーのリクエストはその答えを待って同じものを受け取る。
  - 最初のリクエストのクライアントが切れたら、待っていたもののうち 1 つが代わりに行く（3 回まで。その後はそれぞれ行く）。
  - 待つのは 10 秒まで。過ぎたら待っていたものもそれぞれ転送先へ行く（持たない）。
  - 答えが持てないもの（下）だったら、待っていたものはそれぞれ転送先へ行く。答えそのものが理由で持てない（`Cache-Control` の `private` など・`Set-Cookie`・`Vary: *`・大きさ・`text/event-stream`）ことが 3 回続いたら、その後の `ttl` のあいだそのキー（答えの `Vary` の値が同じリクエスト）は待たずに転送先へ行く（持てない答えの後ろに並ばないように）。`status` にない状態コードや、遅い・切れた本文はリクエストのせいでも起きる（転送先が断るヘッダを 1 人が送るなど）ので数えず、数え直しにする（1 人のクライアントがほかのクライアントのキャッシュを止められないように）。持っている新しい答えはいつも先に返す。
  - 転送先が 5xx を返し、古い答えもないときは、その誤りの答えを待っていたものにも返す（`MISS`。持たない。次のリクエストはまた転送先へ行く。`Set-Cookie` などのある誤りは返さず、それぞれ転送先へ）。
- 持つのはプロセスのメモリ（ノード間・引き継ぎで共有しない）。N 台なら転送先へはキーごとに最大 N 回 / `ttl`。ルールの `http` を変えると空から（`rate_limit` と同じ）。`max_entries` か `max_memory`（本文とヘッダ）を超えるときは古いものから捨てる。`ttl` と `stale_on_error` を過ぎたものも捨てる（`/metrics` の数にも入れない）。
- プロセス全体の上限（v0.4.19、#349、`features.cache_process_memory`）：すべての `cache` の持つ量（答えと、持てない答えの続いたキーの記録）の合計は `RPROXY_CACHE_MAX_MEMORY`（`--cache-max-memory`、既定 512 MiB = 536870912、`0` でなし）まで。`max_memory` はミドルウェアごとなので、ルールを何本も作っても 1 つのプロセスのメモリを使い切れないように。入らない答えは、ほかの `cache` の期限（`ttl` と `stale_on_error`）を過ぎた答えを捨て、次に同じ `cache` の古い答えから捨てて持つ。同じ `cache` の答えを全部捨てても入らないときは捨てずに持たない（答えは `MISS` で返す。ほかの `cache` の答えは消さない）。`PATCH /config/global` の `cache_max_memory` で稼働中に変えられる（環境変数・引数で与えたら環境変数が勝つ）。下げても持っている答えは期限まで残り、新しい答えは入るときだけ持つ。`/metrics` の `rproxy_http_cache_memory_bytes`（合計）・`rproxy_http_cache_memory_limit_bytes`（効いている上限。`0` はなし）。
  - 読んでいるあいだの答え（v0.4.20、#356）：持つために読み込んでいる応答の本文も、別の枠で `RPROXY_CACHE_MAX_MEMORY` まで数える（すべての `cache` で合わせて。持っている答えの量とは別なので、上限まで持っていても新しい答えで置き換えられる）。枠に入らなければその答えは持たず、読んだ分から続けてそのまま流す（`MISS`）。なので読み込みの多いあいだは、すべての `cache` で最大およそ上限の 2 倍のメモリを使う。
  - 同じキーの新しい答えが入らないときは、古い答えを残す（`stale_on_error` で返せるように）。
  - ほかの `cache` の期限内の答えは取らない：`ttl` の長い・大きい `cache` は期限まで上限を占められ、そのあいだほかの `cache` は持てないことがある。`rproxy_http_cache_memory_bytes` を見て、`ttl`・`max_memory` か上限を決める。
  - 上限はプロセスごと：再起動なしの更新（引き継ぎ）の間は、古いプロセスと新しいプロセスがそれぞれの上限まで持つ（合わせて最大 2 倍。古いプロセスの分は drain で終わると戻る）。
- 応答には `X-Cache`（`header`）：`HIT`（メモリから）・`MISS`（転送先から。持ったかどうかは問わない）・`STALE`（期限切れのものを、転送先が落ちたので）・`BYPASS`（キャッシュの対象でないリクエスト）。`HIT`・`STALE` には `Age`（持ってからの秒を転送先の `Age` に足す）、`MISS` は転送先の `Age` のまま。`header` にはホップごと・本文の形・キャッシュのヘッダ（`Connection`・`Transfer-Encoding`・`Content-Length`・`Age`・`Vary`・`Set-Cookie` など）は使えない。
- `stale_on_error`：期限が切れた後この時間のあいだは、転送先が 5xx を返した・つながらない（502）・時間切れ（504）のとき、持っていた答えを `STALE` で返す。落ちた後（先に行ったリクエストでも、待たずに 1 人で行ったリクエストでも）の `ttl` のあいだは転送先へ行かずにすぐ `STALE` で答え、その後は 1 つのリクエストが試し、そのあいだのほかのリクエストもすぐ `STALE` で答える（落ちている間、どのクライアントも転送先の時間切れを待たないように）。
- 転送先の `Cache-Control` の `max-age`・`s-maxage`・`Expires` は見ない（時間は `ttl` だけで決める）。クライアントの `Cache-Control`（`no-cache` など）も見ない（どのクライアントでも転送先に毎回送らせられないように）。
- 条件つきのリクエスト：転送先へ行くリクエストからは `If-None-Match`・`If-Modified-Since` を外して全体を取り、`If-None-Match` が持っている答えの `ETag` に合えば 304 で答える（`HIT` でも `MISS` でも。引用符の中の `,` も読む）。
- 本文を読む時間：持つために本文を読むのは 5 秒まで。それより長く続く本文（長いポーリング、ゆっくり流れるもの）は読んだ分から続けてそのまま流し、持たない。`text/event-stream` は持たない。
- 持たないもの（決めたこと）：
  - リクエスト：GET・HEAD 以外（`BYPASS`。POST などで持っているものは消さない：`ttl` が短い前提）、`Authorization`・`Cookie`・`Proxy-Authorization` のあるもの・`tls.client_auth` のあるルールでクライアント証明書を出したもの（`share_credentials: true` で持つ：転送先の答えがそれで変わらないときだけ。証明書は `share_credentials` でもキーに入るので、証明書の違うクライアントには渡らない。利用者ごとに分けたいなら `vary: [Authorization]` か `vary: [Cookie]` も）、`Range`・`Upgrade`・`Expect`（`100-continue` を送らせないように）・本文のあるもの（HTTP/2・HTTP/3 で `Content-Length` なしに DATA フレームを送るものも。ヘッダでほかの条件に合うときだけ、長さのないリクエストの本文があるかを 1 秒まで見る。空の DATA フレームで終わる HTTP/2 のストリームと、ヘッダで終わる HTTP/3 のストリームは本文なし）。
  - 応答：`status` にない状態コード（選べるのは 200・203・204・300・301・308・404・410）、`Set-Cookie`、`Cache-Control` の `no-store`・`private`・`no-cache`、`Vary: *`、`Content-Range`、`text/event-stream`、`max_body` より大きい本文（`Content-Length` で分かればすぐに、分からなければ読みながら。読んだ分から続けてそのまま送る）、5 秒で読み終わらない本文、トレーラー、途中で切れた本文（そのまま誤りとして送る）。
  - 応答の `Vary` の名前（と `Content-Encoding` のある応答の `Accept-Encoding`）は、答えたリクエストの値と一緒に持ち、値の違うリクエストには使わない（そのキーで持つのは 1 つ。よく違う値になるヘッダは `vary` に書いてキーを分ける）。
- 認証との組み合わせ（ルートの検証、`400 invalid`）：
  - `cache` より後ろに、通すかを決めるミドルウェア（`ip_allow`・`geoip`・`crowdsec`・`basic_auth`・`forward_auth`・`oidc`）を置けない（メモリから答えると通らないため）。前に置く。ルートのサービスの転送先ごとの `forward_auth`（`servers[].middlewares`）も同じ理由で断る。
  - `cache` より前に利用者を確かめるミドルウェア（`basic_auth`・`forward_auth`・`oidc`）があるときは `share_after_auth: true` が要る：転送先は利用者ごとに違う答えを返せる（`X-Forwarded-User` など）が、キャッシュは誰のものか区別しないので、通った利用者のだれにでも同じ答えを見せてよいときだけ。`oidc` はセッションの `Cookie` が付くので `share_credentials: true` も要る（ないとすべて `BYPASS`。`--check-config` が警告する）。
  - 認証のミドルウェアがクライアントへの応答に付けるもの（`oidc` の `Set-Cookie`、gRPC の `forward_auth` の `response_headers_to_add`）は、キャッシュが転送先の答えを持った後に、そのリクエストの応答にだけ付ける（持たない。ほかの利用者に渡らない）。
  - 1 つのルートに `cache` は 1 つ。`servers[].middlewares` には書けない。
  - 後ろの `rate_limit`・`in_flight` もメモリから答えたときは動かない（転送先を守るためのものなのでそれでよい）。前に置けばすべてのリクエストに効く。`mirror` はメモリから答えたリクエストを、前でも後ろでも写さない（転送先へ行くものだけ）。
- ほかのミドルウェアとの順：`compress` はキャッシュより前（外側）に置く（`[compress, cache]`）。メモリからの答えをそのクライアントの `Accept-Encoding` で圧縮するので、持つのは 1 つで済む。後ろに置くと、最初のクライアントの `Accept-Encoding` で圧縮したものを持ち（`Vary: Accept-Encoding`）、違う `Accept-Encoding` のクライアントでは持ち直しになる。`cors`・`headers` も前に置くと、メモリからの答えにもリクエストごとに働く。後ろの `cors`（と `headers` の `cors`）は、許したオリジンでもそうでなくても `Vary: Origin` を付ける（v0.4.19 から。オリジンごとに別の答えになる）。
- 統計：`stats.http` の `cache`（`hit`・`miss`・`stale`・`bypass` の合計）とルートごとの `cache`（ミドルウェアの名前ごと）。引き継ぎで数を渡す。`/metrics` の `rproxy_http_cache_total{protocol,listen,route,middleware,result}`（`result` は `hit`・`miss`・`stale`・`bypass`）と、持っている数・バイト `rproxy_http_cache_entries{protocol,listen,middleware}`・`rproxy_http_cache_bytes{protocol,listen,middleware}`。アクセスログの `cache`（`HIT` など。`cache` のあるルートだけ）。メモリから答えた 404 などは `refused_by` に入れない。
- 共有のキャッシュ（Redis など）は持たない。転送先への回数を全体で絞る必要が出たら別の issue。

### 宛先ごとの上限（v0.4.19、#341、`features.target_max_connections`）

宛先が受けられる量まで使い、いっぱいになったら別の宛先へ回す。

```json
{"protocol": "tcp", "listen_addr": "0.0.0.0", "listen_port": 5432, "balance": "failover",
 "targets": [{"addr": "10.0.0.11", "port": 5432, "max_connections": 200},
             {"addr": "10.0.0.12", "port": 5432, "max_connections": 200},
             {"addr": "10.0.0.13", "port": 5432, "backup": true}]}
```

- L4 の `targets[]`（`tls.routes[].targets[]` も）の `max_connections`：その宛先へ同時に張る TCP の接続・UDP のセッションの数の上限（1 以上）。`http` のサービスの `servers[].max_connections`：その転送先で同時に処理するリクエストの数の上限（応答の本文を送り終えるまで。WebSocket などの upgrade は接続が終わるまで。`retry` で次を待つ間は数えない。`status` の転送先には書けない）。省けば上限なし（今までと同じ）。
- 上限はルールの宛先（`targets[]` の 1 つ、route の宛先の 1 つ）・サービスの転送先ごと。同じアドレスの転送先をほかのルール・route・サービスでも使えば、それぞれが別々に数える（アドレスごとの合計ではない）。
- 上限に達した宛先は、`health_check` の down・`outlier_detection` で外した宛先と同じく飛ばす（`round_robin`・`least_conn`・`failover` のどれでも）。`failover` と組むと、上から順に上限まで詰めて次へ移る（spillover）。`backup` の宛先は、ほかの宛先がすべて down かいっぱいのときに使う。
- `sticky` の転送先がいっぱいなら、そのリクエストはほかの転送先へ送るが、クッキーは付け替えない（いっぱいだったのは一時のことなので、次のリクエストはまた元の転送先へ。元の転送先が down なら今までどおり付け替える）。
- 数えるのと確かめるのは 1 つの不可分な操作で、同時の接続でも上限を超えない。接続・セッション・リクエストがどう終わっても（正常に閉じる・接続の失敗・リセット・ルールの停止・UDP のセッションのアイドル・別の宛先への移動）空く。
- 断るとき：up の宛先がすべていっぱいなら（down の宛先があっても、それは試さずに。`http` と同じ）、あるいは up の宛先がなく、すべていっぱいなら、新しいものを断る。TCP は何も送らずに閉じる、UDP はデータグラムを捨てる（セッションを作らない。次のデータグラムでまた試す）、`http` は 503。up の宛先がないときに down の宛先を順に試すのは今までどおり（いっぱいでない宛先だけ）。
- 断った数は `stats.limited` と `/metrics` の `rproxy_rule_limited_total{protocol,listen,reason="target_full"}`、ログは `conn.limited`（`reason: target_full`、`transport` は `tcp` / `udp` / `http`。送信元ごとに間引く）。受け付けた時点ですべていっぱいなら（ふつうはそう）、TCP・UDP の `stats.total_connections` には数えない（TCP で、その確かめの後にいっぱいになったときと `tls.routes` の宛先のときは、接続として数える。数は減らさない）。CrowdSec の `max3584/rproxy-conn-limited` は `target_full` を数えない（クライアントのせいではない）。
- 状態：`stats.targets[]` に `max_connections`（あるときだけ）と `full`（いま上限か）。`connections` が上限に対して数える今の数。宛先が 1 つのルールでも、その宛先に `max_connections` があれば `stats.targets` を出す（ただし宛先が 1 つで `health_check` もないルールの up / down は今までどおり報告しない：`target.down` / `target.up` のログ・`all_targets_down`・`rproxy_rule_all_targets_down`・`rproxy_target_up` は出ない）。`tls.routes[]` の宛先（`targets` が 2 つ以上か `max_connections` のあるもの）は `stats.tls_routes`：`[{"server_names": ["a.example"], "targets": [...]}]`（`tls.routes` の順、`targets` の中身は `stats.targets[]` と同じ形）。`/metrics` に `rproxy_target_full{protocol,listen,target}`（`max_connections` のある宛先だけ。1 / 0）、`rproxy_target_connections` と `rproxy_target_full` には `route` のラベル（route の宛先は route の名前を `,` でつないだもの、ルールの宛先は空の `route=""`。v0.4.19 からルールの宛先の `rproxy_target_connections` にも付く）。`http` は `stats.http.services.<名前>[]` に `max_connections`・`in_flight`・`full`（`max_connections` のある転送先だけ。そのサービスは `health_check` がなくても出す）。
- PATCH で宛先を置き換えても、同じアドレス・ポートの宛先には開いている接続の数を引き継ぐ（前の宛先の接続も上限に数える。PATCH で一度外して次の PATCH で戻した宛先も、外していた間の接続が残っていれば数える。`tls.routes` は同じ名前の route どうしで、route の名前（`server_name` / `server_names`）を変えると引き継がない）。UDP のセッションは、自分の宛先が新しい宛先にも up で残っていれば移らない。`http` のルールの `http` を変えると、処理中のリクエストの数は最初からになる（`in_flight` と同じ）。
- 数はプロセスごと。引き継ぎ（SIGUSR2）の間は、古いプロセスが終えるまでの接続と新しいプロセスの接続を別々に数える（その間は 1 つの宛先に上限の 2 倍まで届きうる）。
- `forward_auth`・`mirror`・`errors` のページへの問い合わせは、いっぱいの転送先を選ばないが、数には入れない。
- DPDK の道（UDP）も同じく数えて飛ばす。
- 前の版に戻すとき：v0.4.18 以前は `max_connections` を知らないので、それを書いたルールは読めない（API で作ったルールの DB からの復元・設定ファイル・引き継ぎで誤りになる）。戻す前に外す。

### ログの間引きと長さ（v0.4.20、#357）

攻撃でログがあふれない・大きくなりすぎないようにする。設定はない。

- 間引く行：`conn.denied`（TCP・UDP・HTTP/3。v0.4.19 までは UDP だけ）・`conn.limited`・`conn.error`（TCP の ClientHello を読めない・ハンドシェイクの失敗・転送の失敗、UDP の転送先がない・転送先へのソケットを開けない・DTLS の転送先への失敗）・`tls.error`（DTLS）・`audit` の 401 / 403 / 429。送信元ごとに続けて 20 行まで、その後は 1 秒に 1 行。出した行の `suppressed` は、その送信元でその前に省いた行の数。省いた行は `debug` で `throttled: true` を付けて出す。`event` と項目は今までと同じ（CrowdSec のパーサー・シナリオはそのまま。送信元ごとの最初の 20 行は出るので、`max3584/rproxy-conn-denied`（10 行で溢れる）も今までどおり見つける）。
- 送信元：アドレスごと（CrowdSec のシナリオが IP ごとに数えるのと同じ。IPv4-mapped は IPv4 として）。IPv6 は、同じ /64 のアドレスを合わせても 1 つのアドレスの 5 倍（続けて 100 行、その後 1 秒に 5 行）まで（1 台が /64 の中のアドレスを使い分けてもあふれない）。
- 全体の上限：多くの送信元からいちどに来ても、TCP の行は全体で続けて 2,000 行・その後は 1 秒に 500 行、UDP の行（送信元を偽れる）は続けて 200 行・その後は 1 秒に 50 行、制御 API の `audit` は続けて 200 行・その後は 1 秒に 50 行まで。それぞれ別の枠なので、データの経路への攻撃で制御 API の監査の行は消えない（逆も）。HTTP/3 の `conn.denied` は `http` のルール（TCP）のものでも UDP の枠（QUIC の Initial の送信元は偽れる）。まだ覚えていない送信元の最初の行は、全体の上限とは別の 4 分の 1 の枠から出す（TCP は続けて 500 行・その後は 1 秒に 125 行、UDP・`audit` は 50 行・その後は 1 秒に 12.5 行。多くの行を出している送信元が新しい送信元の最初の行を消さない。偽った新しい送信元の大量の行も、覚えている送信元の行を消さない）。2 行目からは全体の上限（上の 2,000 行・500 行など）から出す。多くの新しい送信元がいちどに来ると、この枠を超えた送信元の最初の行は出ない。全体の上限で出せなかった行は、その送信元の 20 行の枠を使わない。
- 覚える送信元は表ごと（ルールごとの `conn.denied`・`conn.limited`、プロセスに 1 つの `conn.error` / `tls.error`・HTTP/3・`audit`）に 4,096 と /64 を 4,096 まで（表 1 つで数百 KB まで）。表は 1 秒に 1 回まで掃除し、落ち着いた送信元は忘れる。省いた行のある送信元も、60 秒来なければ忘れる。表がいっぱいのときに来た新しい送信元の行は、新しい送信元の枠だけで出す（新しい送信元の `conn.denied` が出なくなることはない）。忘れた送信元の数と省いた行の数、表がいっぱいで出せなかった行の数を、掃除のときに 1 行（`event: "log.suppressed"`、`throttle`（`tcp` / `udp` / `quic` / `audit`）・`sources`・`suppressed`・`overflow`）に出す（その表に次の行が来たときに出る。時計では出さない）。
- `accept.error`（TCP の待ち受けが接続を受けられない。`EMFILE` など）は待ち受けごとに 10 秒に 1 行（`suppressed`）。
- 長さ：クライアントが決める項目（`http.access` の `method`・`host`・`path`・`raw_path`・`query`・`user_agent`・`sni`、`conn.open`・`conn.close`・`conn.denied`・`conn.error`・`acme.answer` の `sni`）は 2,048 バイトで切り、後ろに `...[truncated]` を付ける。メインのログ・`global.access_log` とも。
- 書き出しを待つ行は 8,192 行まで（v0.4.19 までは 128,000 行）。書き込みが追いつかないときはそれを超えた行を捨てる（転送は止めない）。捨てた行の数は `/metrics` の `rproxy_log_dropped_total`。メインのログと `global.access_log` のファイルは別々に待つので、アクセスログを別のファイルにすれば、大量のリクエストの `http.access` で `audit` などのメインのログの行が捨てられることはない。
- 大きさでのローテーションはしない（日ごとのまま。使っている tracing-appender にない）。大きさで区切るなら標準出力に出して journald に任せるか、logrotate の `size` / `maxsize` を使う。上の間引きと長さの上限で、1 日のファイルの大きさは攻撃の量でなく上限で決まる。
- 省いた行の合計は `/metrics` の `rproxy_log_suppressed_total`。

### 制御 API の上限（v0.4.20、#358、`features.control_limits`）

`rules:write` のトークンが、プロセスの資源（ファイル記述子・メモリ）や `/metrics` を使い切ったり壊したりできないように。設定ファイルのルールと、DB・引き継ぎから戻すルールは数えるが断らない（上限はトークンの頼むものだけ）。どれも、増やさない変更（削除・数の変わらない変更）はいつでも通る（上限を下げた後に片付けられるように）。

- ルールの数：`RPROXY_MAX_RULES`（既定 10000、`0` でなし）。超える作成・組の `PUT` は `409 limit`。
- 待ち受けのソケットの数：`RPROXY_MAX_LISTENERS`（既定 `0` = 自動：ファイル記述子の上限から 1024 を除いた半分、256 以上なので、上限が 1024 のときも 256。上限が分からなければ 16384。ユニットの `LimitNOFILE=65536` では 32256）。接続とセッションの枠（「UDP の送信元の偽装への備え」の「プロセス全体の枠」）は、上限から 1024 とこの数を除いた残りなので、2 つを合わせても 1024 が残る（#370。`65536` では 32256 ずつ）。値を決めて合わせて上限 − 1024 を超える（ソケットの数が上限 − 1024 − 256 より大きい、上限が 1536 より小さい）と、枠は 256 になり、起動のときに `degraded`（`part: fd_budget`、超える数 `over`）の警告を出す。ルールのソケットは、アドレス（`extra_listen_addrs` も）× ポートの数、`http3` なら 2 倍。作成・組の `PUT`・ソケットの増える `PATCH`（アドレスを足す、`http3` を有効にする）が超えると `409 limit`。
- ルールの組の数：`RPROXY_MAX_RULESETS`（既定 1000、`0` でなし）。
- トークンごと：トークンファイルの `max_rules`（自分の作ったルールと自分の組のルール）・`max_rulesets`（自分の組）。省略で上限なし（プロセスの上限だけ）。超えると `409 limit`。
- `listen_freebind: true`（ホストにないアドレスを bind する）を頼めるのは、`admin`、トークンファイルで `allow_freebind: true` のトークン、組の `PUT` では `allow_rulesets` のあるトークンも（rproxy-gateway のトークンはこれで、`spec.addresses` のある Gateway に付ける。トークンを変えずに動き続ける。そのときはログに `token.freebind` を 1 回出すので、`allow_freebind: true` を書いておく）。`allow_rulesets` は名前の先頭なので、`[k]` のような短い先頭はほとんど絞らないまま freebind も許す（空の先頭は書けない）。ほかは `403 forbidden`。組の `PUT` で確かめるのは新しいルールと変わるルールだけ（組にすでにあって変わらないルールは見ない）。ポートの範囲の大きさはトークンで分けない（プロセスの `RPROXY_MAX_RANGE_PORTS` と待ち受けのソケットの上限）。
- ルート・ミドルウェア・サービスの名前：API に送るもの（`POST` / `PATCH /rules`・`PUT /rulesets`、dry run も）は 1〜512 バイトで、制御文字・空白・`"`・`\`・`` ` ``・`{`・`}` を含まない（`400 invalid`）。ほかの文字（日本語などの文字・数字・`/ : . _ - @ +` など）は使える。rproxy-gateway の名前（`grpc:<名前空間>/<ルート>/r0/b1/f2.3` など）は通り、Traefik の変換は通らない名前を `_` に置き換える（注記つき）。設定ファイルのルールと、DB・引き継ぎから戻すルール・組は確かめない（前から動いているものはそのまま動く）。ルートの名前を変えると、その数（`stats.http.routes`・`/metrics`）は 0 から数え直す。前からの名前で戻した組は動き続けるが、持ち主が次に組全体を `PUT` すると、その名前を直すまで `400` になる。`/metrics` のラベルの値は `\`・`"`・改行をエスケープする（どのラベルも）。
- ルールが指すファイルの大きさ：証明書・CA・鍵・秘密は 4 MiB まで、`basic_auth` の `users_file` は 16 MiB まで（開いたファイルの大きさを確かめ、読むのもそこまで）。超えると `400`（理由はログの `config.file`）。API の作成・変更でファイルを読むあいだ、tokio のワーカーはほかのタスクを渡してから読む。
- 制御 API の TCP の接続：待ち受けのアドレスごとに `RPROXY_API_MAX_CONNECTIONS`（既定 512、`0` でなし）まで、1 つの送信元（IPv6 は /64）からは `RPROXY_API_MAX_CONNECTIONS_PER_SOURCE`（既定 64、`0` でなし）まで。loopback（同じホストのヘルスチェック・UI、`/healthz`・`/readyz`）はどちらでも断らない。Kubernetes の kubelet の probe はノード・Pod の網から来るので loopback ではなく、上限に数える。外からの接続を 127.0.0.1 に中継するもの（同じホストのリバースプロキシなど）を前に置くと、その接続は上限を通り抜ける（送信元は前段で絞る）。超えた接続はすぐ閉じる（`api.connections_full` を 1 分に 1 回まで、`/metrics` の `rproxy_api_connections_refused_total`）。リクエストのヘッダは 30 秒以内に（HTTP/1.1 の keep-alive の次のリクエストを待つのも 30 秒まで）、HTTP/2 は 60 秒ごとに PING（20 秒で答えがなければ閉じる）。
- `DELETE` の `drain_secs` は 3600 秒まで（使った値はログの `rule.delete` の `drain_secs`）。
- DB（`rproxy_rules`）に届かないあいだに消したルール・組の行の削除は 10000 件まで覚える。超えたら、その DB に保存されたルール・組の `DELETE` は `503 busy`。DB が戻って書けたら通る。DB が戻らないまま消す必要があるときは `admin` のトークンで消す（上限を超えて覚える）。
- `http` の変更（`PATCH`・組）でなくなったルート・ミドルウェアの数（`stats.http.routes`・`/metrics`）は消す。`tls` を変えたら、使われなくなった証明書を捨てる（ACME にも知らせる）。
- 背景のタスク（設定ファイル・トークン・証明書の監視、ACME、GeoIP の読み直し、DB の係・ping・照合）は panic しても `degraded`（`part`）をログに出して、1 秒から倍々で 1 分まで待って動かし直す（5 分以上動いた後の panic は 1 秒から）。`/metrics` の `rproxy_task_restarts_total{part}`。DB の係で panic した仕事はその仕事だけが失敗し、DB の接続は開き直す。
- 引き継ぎ（#174）：引き継いだ古いプロセスがまだ drain しているあいだは、新しい引き継ぎを始めない（`409 upgrading`、SIGUSR2・自動更新も。古いプロセスの最後の数がこのプロセスに届くため）。待つのは長くても古いプロセスの drain（`RPROXY_HANDOFF_DRAIN`）と 60 秒まで。`GET /admin/update` の `parent_draining`。自動更新はこの断りでその版を悪い版にしない（次の確認でまた試す）。

### 固定ルールの待ち受けに重ねる分（v0.4.23、#397、`features.static_overlay`）

設定ファイルの固定ルール（`origin: static`）の待ち受けに、API・UI から http のルート・サービス・ミドルウェアと `tls.routes` の名前の宛先を **足す**（重ねる分、overlay）。固定ルールそのものはファイルのまま（`409 static` は変わらない）で、API は自分が足した分だけを変える・消す。

- `GET` / `PUT` / `DELETE /rules/{protocol}/{listen_addr}/{listen_port}/overlay`。`PUT` は重ねる分を丸ごと置き換える（UI は `GET` → 直す → `If-Match` に `GET` の `ETag` を付けた `PUT`。重ねる分が変わっていれば `412 precondition_failed`）。新しく作るときは `If-None-Match: *`（#399）：重ねる分がすでにあれば `412 precondition_failed`（読んでから作るまでに別の人が作ったものを上書きしない。ETag を並べれば、そのどれかの重ねる分があれば `412`）。`If-Match` と同じく、待ち受けの変更の順番の中で今の重ねる分と比べ、`dry_run` でも同じに確かめる。`If-Match` と `If-None-Match` を両方付けると `400 invalid`（RFC 9110 の順に比べると重ねる分では意味がなく、間違いのもとのため断る）。`?dry_run=true`（`PUT`・`DELETE`）は確かめて `{"dry_run":true,"action":"create|update|delete|none","rule","before","after","diff"}` を返す。スコープは `rules:read`（`GET`）・`rules:write`、トークンの `allow_listen_ports` はルールの範囲すべてを含むこと。監査は `action: overlay.put` / `overlay.delete`。
- 本文：

```json
{
  "http": {
    "routes": [{"name": "wiki", "match": "Host(`wiki.example.com`)", "service": "wiki", "middlewares": ["sso"]}],
    "services": {"wiki": {"servers": [{"url": "http://10.0.0.5:8080"}]}},
    "middlewares": {}
  },
  "tls": {"routes": [{"server_name": "git.example.com", "remote_addr": "10.0.0.6", "remote_port": 443}]}
}
```

- **http**：固定ルールに `http` があるときだけ。`routes`・`services`・`middlewares` だけを足せる（`pre_routing`・`default`・`http3`・`raw_path`・`strict_path` はファイルのもの）。重ねる分のルートは **ファイルのルートのどれにも当たらないリクエストだけ** を見る（`priority` をどれだけ高くしてもファイルのルートのリクエストは取れない。ファイルのルートの認証を避けられない）。重ねる分の中の順は今までどおり（`priority`、書いた順）。どちらにも当たらなければファイルの `default`。重ねる分のルート・ミドルウェアはファイルの `services`・`middlewares` を名前で使える（重ねる分のルートはファイルのサービスにファイルのルートのミドルウェアを通らずに届く。たどり着くファイルのサービス・ミドルウェアの秘密のファイル（クライアントの鍵・`oidc` の秘密・`users_file`）は設定ファイルのものなので、`admin` でないトークンは `409 file_in_use`）。ファイルの `pre_routing` は重ねる分のルートにも掛かる。重ねる分の `oidc` のコールバック・ログアウトのパスは、ファイルのルートに当たるリクエストでは答えない。重ねる分の認証のミドルウェアだけが付ける身元のヘッダは、ファイルのルートに当たらなかったリクエスト（重ねる分のルート・`default`）からだけ消す。
- **`tls.routes`**：`tls.mode: sni`（tcp・udp）か、`client_auth` のない `terminate` の固定ルールだけ（`http` のある `terminate` のルールは v0.5.5 から、すべて `passthrough: true` のときだけ。下の「http のルールに重ねる passthrough」）。**ファイルの `tls.routes` に当たらない名前だけ** が重ねる分の route を見る（ファイルの `*.example.com` の下の名前はファイルのもの。ファイルのパターンがすべてを受ける名前・パターンは使われないので `409 overlay_conflict`）。重ねる分の route は `upstream` を持てない（ルールの `upstream` を使う）。`*`（どの名前にも当たる）は `400 invalid`。`unmatched: reject` のルールでは、重ねる分の名前は受け付ける。
- **http のルールに重ねる passthrough**（v0.5.5、`features.overlay_http_passthrough`）：`http` のある `terminate` の固定ルール（443 の入口など）の重ねる分に、**すべて `passthrough: true`** の `tls.routes` を足せる。その名前の TLS の接続は rproxy で終端せず、ClientHello ごと route の宛先に流す（http のルート・ミドルウェア・アクセスログを通らない。ルールの `allow_from`・`geoip`・`limits`・`bandwidth` は効く）。利用者の独自ドメインを、証明書ごと利用者の転送先に渡す使い方（GUIDE の例）。
  - passthrough でない route が 1 つでもあれば `400 tls_config`（`only passthrough tls.routes can be added to an http rule`）。`client_auth` のルールは今までどおり断る（passthrough はクライアント証明書の確かめも飛ばす）。
  - **ファイルの名前はファイルのまま**：ファイルの `tls.routes`、`http.routes` の `match` にある `Host(...)` の名前（式のどこにあっても。`Header(`Host`, …)`・`HeaderRegexp(`Host`, …)` も）、ルールの証明書の名前（ファイル・保存した証明書の SAN、ACME の `domains`）。重ねる分のその名前、それらの下にすべて入るパターンは `409 overlay_conflict`（読み直しでファイルが足したら `shadowed`）。重ねる分のワイルドカードがファイルの名前を一部含むとき（`**.example.com` とファイルの `Host(`admin.example.com`)`）は、ワイルドカードを残し、ファイルの名前はファイルの http のルートが認証ごと答える（`shadowed` に `reason: the settings file serves some such names` を出す。外れてはいないので `PUT` は通る）。証明書が更新・差し替えで名前を増やしたときも、接続ごとに今の証明書の名前で決める。
  - ファイルに `HostRegexp` があれば、名前を並べられないので、重ねる分のワイルドカード（`*.`・`**.`）と、その正規表現に当たる名前は `409 overlay_conflict`（`the settings file matches hosts by regexp`）。
  - 取れるのは、`Host` のないルート（パスだけ）と `http.default` だけが答える名前（ファイルが名指ししていない名前）。
  - 重ねる分の中で、自分の `http.routes` の `Host` の名前を passthrough がすべて取るなら（passthrough が先なので http のルートに届かない）`409 overlay_conflict`。
  - 重ねる分に passthrough があると、ルールのどの TCP の接続も先に ClientHello を読んでから終端する（設定ファイルに passthrough を書いたときと同じ）。
  - **HTTP/3**：`http3: true` のルールは、passthrough の名前の QUIC の接続をハンドシェイクの後に閉じる（`0x0100`、`passthrough name`。passthrough は TCP だけ）。その名前で QUIC を試すクライアントは閉じられて TCP に戻る（遅れる。ブラウザはその `Alt-Svc` を壊れたものとして覚える）。rproxy の `Alt-Svc` は rproxy が答える http の応答にだけ付く。passthrough の転送先が同じポートの `Alt-Svc: h3` を付けないこと、DNS の HTTPS レコードにその名前の `alpn=h3` を書かないこと。
  - 古い版（v0.5.4 以前）に戻すと、保存した passthrough の重ねる分は `not_applied`（`shape`）でファイルの分だけで動く（消えない）。
- 名前：ファイルにある名前（ルート・サービス・ミドルウェア、`tls.routes` は同じパターン）は `PUT` で `409 overlay_conflict`。後からファイルが同じ名前を足したら（読み直し）、ファイルが勝ち、重ねる分のその項目（と、それを使う重ねる分のルート・ミドルウェア）は外れて `shadowed` に出る（`rule.overlay` の warn）。
- 効かないとき：読み直しで固定ルールが消えた（`reason: no_static_rule`）、`http` がなくなった・`tls.mode` が変わった（`shape`）、合わせると検証が通らない（`invalid`）、組み立てに失敗した（`failed`）ときは、重ねる分を **消さずに残し**、ルールはファイルの分だけで動く。`GET …/overlay` の `state: not_applied`・`reason`・`error`、ルールの表示の `overlay`、`/metrics` の `rproxy_rule_overlay{protocol,listen,state}`。ファイルが戻れば（読み直し・再起動）また効く。
- `GET …/overlay`：本文の形に `rule`・`state`（`applied` / `not_applied`）・`reason`・`error`・`shadowed`（`[{"kind","name","reason"}]`）・`etag`・`created_by`・`created_at`・`updated_by`・`updated_at`・`persisted`（DB があるとき）。ルールの表示（`GET /rules`）は今までどおりファイルの形で、`overlay`（`{"state","reason"?,"routes","tls_routes","shadowed"?}`）が付く。重ねる分のルートの数は `stats.http.routes` に名前で出る。
- 重ねる分を変えると、ルールの `http` のルーターを作り直す（今の接続はそのまま）。設定の変わらないサービス・ミドルウェア（ファイルのものも）は前のものをそのまま使うので、`rate_limit`・`cache`・`in_flight`・ヘルスチェックなどの状態は続く（重ねる分の変更でファイルの `rate_limit` をやり直させることはできない）。変わったものと、サービスに送るミドルウェア（`mirror`・`errors`・`service` の `forward_auth`）・転送先ごとのミドルウェアのあるサービスは空から。読み直しと重ねる分の変更は順番に動く。
- 送り元を言うヘッダ（`X-Forwarded-For`・`X-Real-IP`・`Forwarded`・`X-Forwarded-Proto` / `-Host` / `-Port` / `-Prefix` / `-Server`・`X-Forwarded-Client-Cert`・`X-Client-Verify`）は身元のヘッダにならない（v0.4.23 から、どのルールでもクライアントの値を消さない）。`basic_auth` の `user_header`・`forward_auth` の `response_headers` にこれらを書くと、API のルール・組・重ねる分は `400 invalid`、設定ファイルは `--check-config` の警告。
- ファイル：重ねる分が指すファイル（サービスの `tls`、`basic_auth` の `users_file`、`oidc` の秘密）は API のルールと同じく確かめる（`403 protected_file`・`file_not_allowed`、`409 file_in_use`・`secret_reuse`）。持ち主は最初に作ったトークン（`created_by`）。直す・外すことができるのは持ち主と `admin` だけ（v0.4.23、#401。ほかは `403 not_owner`。`admin` が直すと `updated_by` が変わり、持ち主は変わらない）。重ねる分がなければ、`rules:write` とポートのあるトークンならどれでも作れる。
- 範囲外：API のルール（`PATCH` で直す）と組のルール（組の `PUT` で直す）には重ねられない（`409 not_static`）。ルールのないキーは `404`。
- 保存：トークンの `persist` に従う（API のルールと同じ）。`persist: true` のトークンが作った重ねる分は、DB（`RPROXY_DATABASE_URL`）があれば応答の前に `rproxy_rule_overlays` に書き（消すときは行を消す）、一度書いたものはどのトークンの変更・削除でも書く。`persist: false` のトークンのものと DB がないときはメモリだけ（再起動で消える。再起動なしの更新では状態で渡す）で、`persisted` は出ない。書けなければ `persisted: false`・`degraded`（`part: "db"`）、定期の照合が書き直す（行を正にはしない）。起動では設定ファイルのルールの後に戻す（`restore.overlays`）。テーブルがなければ戻すものはなく、書き込みは `degraded`。
- テーブル（UI リポジトリの `db/migrations/014_rproxy_rule_overlays.sql`）：

```sql
CREATE TABLE IF NOT EXISTS rproxy_rule_overlays (
  node         VARCHAR(255) NOT NULL,   -- RPROXY_NODE_NAME (as in rproxy_rules)
  protocol     VARCHAR(8)   NOT NULL,   -- the static rule's key
  listen_addr  VARCHAR(45)  NOT NULL,
  listen_port  INT UNSIGNED NOT NULL,
  spec         JSON         NOT NULL,   -- the body of PUT /rules/{key}/overlay
  spec_version INT UNSIGNED NOT NULL DEFAULT 1,
  created_by   VARCHAR(255) NOT NULL,
  created_at   DATETIME(3)  NOT NULL,
  updated_by   VARCHAR(255) NOT NULL,
  updated_at   DATETIME(3)  NOT NULL,
  PRIMARY KEY (node, protocol, listen_addr, listen_port)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
GRANT SELECT, INSERT, UPDATE, DELETE ON rproxy.rproxy_rule_overlays TO 'rproxy'@'%';
```

## エンドポイント

| メソッドとパス | 本文 | 成功時 | 説明 |
|---|---|---|---|
| `GET /healthz` | | 200 `ok` | 認証不要 |
| `GET /capabilities` | | 200 | `{"version":"0.4.0","source_ip":[...],"transparent":true,"transparent_ipv6":true,"tls_modes":["passthrough","sni","terminate"],"dtls":true,"starttls":["smtp","imap","pop3"],"max_range_ports":20000,"features":{"http":true,"http3":true,"acme":true,"tls_options":true,"middlewares":["redirect_scheme","redirect_regex","ip_allow","headers","strip_prefix","add_prefix","replace_path","replace_path_regex","respond","rate_limit","in_flight","crowdsec","compress","buffering","retry","circuit_breaker","errors","basic_auth","forward_auth","oidc","geoip","cors","mirror","replace_host"],"services":["health_check","sticky","balance","outlier_detection","protocol","tls"],"http_options":["headers_add","redirect_status","route_timeouts","server_middlewares","server_status","retry_status","misdirected"],"server_middleware_kinds":["headers","replace_host","strip_prefix","add_prefix","replace_path","replace_path_regex","cors","redirect_scheme","redirect_regex","mirror","forward_auth"],"forward_auth":["service","grpc","client_request","allow_status","forward_body","all_response_headers"],"tls_route_targets":true,"client_auth_modes":["none","optional","required","optional_no_verify"],"rulesets":true,"labels":true,"conditions":true,"readyz":true,"limits":true,"bandwidth":true,"geoip":true,"outlier_detection":true,"dry_run":true,"persistence":true,"client_cert_auth":true,"token_expiry":true,"api_lockout":true,"handoff":true,"self_update":true,"performance":["workers","udp_shards","cpu_affinity","busy_poll_usecs","splice","xdp"],"graceful_shutdown":true,"cert_store":true,"ruleset_persistence":true},"build":{"version":"0.4.0","sha256":"…"}}`。`version` はこの rproxy-api のリリースの版（`Cargo.toml` の `version`。v0.3.18 から。それより古い版では含まれない。UI が組み合わせを確かめるのに使う）。`features` はこの版で動かせる v0.3・v0.4 の設定（上の「v0.3 の設定」「v0.4 の設定」。v0.4.0 ではすべて true、`performance` はすべての項目の名前）。`source_ip` の `transparent` は `IP_TRANSPARENT` が使えるときだけ含まれる。`transparent_ipv6` は IPv6 の待ち受けで transparent を使えるか（`IPV6_TRANSPARENT`）。`build` は動いているバイナリ `{"version","sha256"}`（v0.4、#174。`sha256` は起動の直後だけ `null`）。`performance` はカーネルでの転送（#260）の機能ごとの実際の状態 `{"xdp": {"requested": "off", "active": false, "mode": null, "reason": null}}`（起動時の試験の結果。上の「performance」） |
| `GET /openapi.json` | | 200 | この API の OpenAPI 3.0 の定義（`docs/openapi.json` と同じ）。どのトークンでも読める |
| `GET /config` | | 200 | 設定ファイル（`RPROXY_CONFIG`）の状態（上の「設定ファイル」）。`global.crowdsec` があれば `crowdsec` に LAPI との接続の状態（v0.3.20）：`{"connected":true,"synced":true,"last_success":1790000000,"last_error":null,"last_error_at":null,"failures":0,"decisions":12}`。`connected` は最後の取得が成功したか、`synced` は一度でも取得できたか、`failures` は続けて失敗した回数、時刻は Unix 秒。`rules:read` |
| `POST /config/reload` | | 200 | 設定ファイルをその場で読み直して反映し、結果を返す：`{"added","removed","changed","unchanged","failed","restart_needed":[...],"files":[...],"rules","warnings":[{"rule","message"}]}`（`?dry_run=true` の答えには、効いている値が変わる `global` の項目の `global_changes` も）。誤りがあれば何も変えずに `400 {"code":"invalid","error","errors":[...],"warnings":[...]}`（`errors` は `--check-config` と同じ検証の結果）。設定ファイルがなければ `409 no_config`。`admin` のスコープが要る（トークンファイルを使っていなければ、ほかのエンドポイントと同じく誰でも使える）。既定では Unix ソケット（`RPROXY_API_SOCKET`）から来たリクエストだけを受け付け、TCP からは `403`（`RPROXY_API_RELOAD_UNIX_ONLY=false` で TCP も受け付ける）。ファイルの変化の検知・SIGHUP と同じ処理で、同時には動かない。`event=audit`（`action: config.reload`）に残る |
| `GET /interfaces` | | 200 | 待ち受けに使えるアドレス：`{"interfaces":[{"name":"ens18","addr":"172.16.5.1","family":"ipv4","loopback":false,"link_local":false}, ...],"reserved":[{"protocol":"tcp","addr":"127.0.0.1","port":8080,"purpose":"control API"}]}`。動作中のインターフェースだけを返す。`reserved` は rproxy 自身が使うアドレスで、ルールには使えない（`purpose` は `control API` か、効いている `global.acme.http01_listen` の `acme http01_listen`、#345） |
| `GET /rules` | | 200 | ルールの配列 |
| `GET /rules/{protocol}/{listen_addr}/{listen_port}` | | 200 | ルール 1 件（v0.5.5 から `ETag` ヘッダ。上の「ルールの `ETag` と `If-Match`」） |
| `POST /rules` | ルール | 201 | 転送を開始する。名前解決と bind まで済ませてから応答する |
| `PATCH /rules/{protocol}/{listen_addr}/{listen_port}` | `{"remote_addr","remote_port"` または `"targets"`, `"balance"?,"health_check"?,"udp_idle_secs"?,"tls"?,"starttls"?,"starttls_required"?,"allow_from"?,"proxy_protocol"?,"crowdsec"?,"extra_listen_addrs"?,"http"?}` | 200 | 転送先を変える。`extra_listen_addrs` を付けると追加の待ち受けアドレスを丸ごと置き換える（`[]` ですべて外す。省けば今のまま）：足したアドレスだけを開き、外したアドレスだけを閉じる（ほかのアドレスと、外したアドレスで開いている TCP の接続はそのまま。UDP のセッションは終える、#354）。`::` で待ち受けるルールで、追加のアドレスの有無（dual-stack と IPv6 だけ）が変わる変更は `unsupported`（作り直す）。転送先（`remote_addr` / `remote_port` か `targets`、`balance`、`health_check`）は毎回まとめて置き換える：省いた `balance` は `round_robin`、省いた `health_check` はなし。宛先 1 つに戻すときは `remote_addr` / `remote_port` を送る（`"targets": []` は付けてもよい）。`crowdsec` を付けると、判定での切断を有効・無効にする（次の接続から）。新しい接続から即時に反映する。`tls` を付けると TLS の設定を丸ごと置き換える（`starttls` も一緒に指定する。省略すると STARTTLS なし）。`http` を付けると L7 の設定を丸ごと置き換える（次のリクエストから。`http` のないルールに付けるのは `unsupported`。上の「v0.3 の設定」）。`source_ip` とポート範囲は変更できない：`source_ip`・`listen_port_end` を今と違う値で送ると `unsupported`（同じ値なら受け付ける。変えるときは作り直す）。v0.5.5 から `If-Match`（任意。合わなければ `412 precondition_failed`）、答えに `ETag` |
| `DELETE /rules/{protocol}/{listen_addr}/{listen_port}?drain_secs=N` | | 204 | 転送を停止する。既存の接続は即座に切断する。`drain_secs` を付けた場合は、その秒数だけ既存の接続の終了を待ってから切断する（v0.4.20 から 3600 秒まで。長い値は 3600 秒に切り詰める。組の `DELETE` も同じ）。v0.5.5 から `If-Match`（任意。合わなければ `412 precondition_failed`） |
| `GET` / `PUT` / `DELETE /rules/{protocol}/{listen_addr}/{listen_port}/overlay` | 重ねる分（`PUT`） | 200 / 201 / 204 | v0.4.23（#397）：固定ルールの待ち受けに API で足す分（上の「固定ルールの待ち受けに重ねる分」）。`?dry_run=true`、`ETag` / `If-Match`、作るときは `If-None-Match: *`（#399） |
| `GET /acme` | | 200 | ACME の状態（docs/ACME.md）：`{"accounts":[{"name","directory","contact","eab","allowed_names","registered"}],"dns_providers":[{"name","type","zones","allowed_names"}],"resolvers":[{"name","account","challenge","dns_provider"}],"certificates":[{"resolver","domains","state","not_after","renew_at","next_attempt","error","ari"}],"rate_limit":{"orders","period_secs","used"},"helper"}`。秘密も秘密のファイルの場所も出さない。`rules:read`。`global.acme` がなければ `404` |
| `POST /acme/renew` | `{"resolver","domains"}` | 202 | その証明書を今すぐ更新する（`rate_limit` の内で。結果は `GET /acme`）。`acme:write`。`POST /config/reload` と同じく既定では Unix ソケットからだけ（`RPROXY_API_RELOAD_UNIX_ONLY`）。どのルールも使っていなければ `404`。`event=audit`（`action: acme.renew`） |
| `POST /acme/revoke` | `{"resolver","domains","reason"?}` | 200 | 取った証明書を CA で失効させ、すぐに新しい証明書を注文する。スコープと Unix ソケットは `POST /acme/renew` と同じ。`event=audit`（`action: acme.revoke`）。docs/ACME.md |
| `POST /acme/accounts/{name}/register` | | 200 | アカウントを CA に作る（鍵があればそのアカウントを探す）。スコープと Unix ソケットは `POST /acme/renew` と同じ |
| `POST /acme/accounts/{name}/deactivate` | | 200 | アカウントを CA で無効にし、鍵を `<key_file>.deactivated` に退ける（次の注文で新しいアカウントを作る）。スコープと Unix ソケットは `POST /acme/renew` と同じ |
| `GET /readyz` | | 200 / 503 | v0.4（#28）：認証不要の readiness。`200 {"ready":true}` / `503 {"ready":false,"reason":"starting"\|"draining"}`（上の「ルールの組・状態・readiness」） |
| `GET /rulesets` | | 200 | v0.4（#28）：ルールの組の一覧 `[{"name","generation","etag","rules","updated_at","updated_by"}]`。`rules:read` |
| `GET /rulesets/{name}` | | 200 | v0.4（#28）：`{"name","generation","etag","updated_at","updated_by","owner","rules":[...]}`（`ETag` ヘッダも）。名前の `/` はそのまま書ける。`rules:read` |
| `PUT /rulesets/{name}?dry_run=true` | `{"generation","rules":[<ルール>...]}` | 200 | v0.4（#28）：その組のルールを本文のとおりにする（作る・変える・消す）。`If-Match` が今の etag と違えば `412 precondition_failed`、古い `generation` は `409 stale_generation`、組に属さないルールと同じキーは `409 already_exists` / `static`。どれかのルールの形が不正なら何も変えない（`400`、`rules[i]: ...`）。応答 `{"name","generation","etag","dry_run","results":[{"rule","action","change","state","error"}]}`。`rules:write`、各ルールは `allow_listen_ports` の内。組のルールを個別に `PATCH` / `DELETE` すると `409 owned`。詳しくは上の「ルールの組・状態・readiness」 |
| `DELETE /rulesets/{name}?drain_secs=N` | | 204 | v0.4（#28）：その組のルールをすべて同時に止めて組を消す（`If-Match` も使える）。`rules:write` |
| `GET /config/global` | | 200 | v0.4.19（#342）：`global` の項目ごとの今の値・出どころ（`file` / `env` / `api` / `default`）・変え方（`live` / `restart`）（上の「global の設定の API」）。`admin` |
| `PATCH /config/global` | `global` の形の JSON（`null` で消す） | 200 | v0.4.19（#342）：ファイル・環境変数にない項目の API の値を変える。`live` の項目は新しいリクエスト・接続・セッションから。`dry_run`。`409 static` / `restart_only` / `in_use`、`403 protected_file`、`502 crowdsec_unavailable`、`503 not_loaded`。`admin`、`trusted_proxies`・`access_log`・`crowdsec`・`geoip`・`acme` は既定で Unix ソケットからだけ |
| `POST /config/plan` | 設定ファイルの形の JSON | 200 | v0.4（#169）：本文の設定を今動いているものと比べて差分を返す（何も変えない。`--check-config --diff` が使う）。`admin`、既定では Unix ソケットからだけ |
| `POST /admin/upgrade` | | 202 | v0.4（#174）：ディスクの上の今のバイナリに引き継ぐ（SIGUSR2 と同じ。docs/UPGRADE.md）。`{"status":"started"}` を返し、引き継ぎは後ろで進む（結果はログの `handoff.*` と `/metrics` の `rproxy_handoffs_total`）。すでに動いていれば `409 upgrading`。`admin`、既定では Unix ソケットからだけ |
| `GET /admin/update` | | 200 | v0.4（#174）：自動更新の状態 `{"mode","current":{"version","sha256"},"available":{"version","sha256"}\|null,"last_check","error","bad_versions"}`。`admin` |
| `POST /admin/update` | | 202 | v0.4（#174）：今すぐ新しいパッチを確かめ（`{"status":"checking"}`。結果は `GET /admin/update`）、`RPROXY_UPDATE=auto` なら入れ替える。`RPROXY_UPDATE=off` なら `400 unsupported`。`admin`、既定では Unix ソケットからだけ |
| `GET /certs` | | 200 | v0.4.2（#240）：保存した証明書（`certs:read`、`allow_certs` の内だけ）。上の「証明書の API」 |
| `GET` / `PUT` / `DELETE /certs/{name}` | `{"cert","key","chain"?}` | 200 / 201 / 204 | v0.4.2（#240）：1 件を読む（`certs:read`）・保存する・消す（`certs:write`。`PUT` は TLS か loopback か Unix ソケットから）。上の「証明書の API」 |
| `GET /metrics` | | 200 | Prometheus 形式。ルールの数は `rproxy_rules{state}`（`running` / `failed`）、ルールごと（ラベル `protocol`・`listen`）に `rproxy_rule_up`（動いていれば 1）・`rproxy_connections`（開いている TCP の接続・UDP のセッション）・`rproxy_connections_total`・`rproxy_bytes_total{direction}`（`rx` はクライアントから転送先、`tx` はその逆）・`rproxy_tls_failures_total`（TLS / DTLS のハンドシェイクと STARTTLS のやり取りの失敗）・`rproxy_udp_dropped_total`（UDP のルールだけ）。`http` のルールのリクエストは `rproxy_http_requests_total`・`rproxy_http_request_duration_seconds`・`rproxy_http_limited_total`、転送先のヘルスチェックは `rproxy_http_server_up`・`rproxy_http_service_down`（上の「v0.3 の設定」）、宛先の全滅は `rproxy_rule_all_targets_down`、CrowdSec の LAPI は `rproxy_crowdsec_connected`、間引いたログの行は `rproxy_log_suppressed_total`、書き込みが追いつかず捨てたログの行は `rproxy_log_dropped_total`（v0.4.20）、制御 API のトークンの期限は `rproxy_token_expiry_timestamp_seconds`、一時停止は `rproxy_api_lockouts_total`・`rproxy_api_locked_sources`（上の「制御 API の守り」）、ルールのラベルは `rproxy_rule_labels`（上の「ルールの組・状態・readiness」）、L4 の制限・帯域は `rproxy_rule_limited_total`・`rproxy_rule_bandwidth_dropped_total`、プロセスの開始時刻は `rproxy_process_start_time_seconds`（上の「v0.4 の設定」）。動いているバイナリは `rproxy_build_info{version,sha256}`、引き継ぎは `rproxy_handoffs_total{outcome}`（#174。`rproxy_process_start_time_seconds` は引き継ぎでも変わらない） |

IPv6 の `listen_addr` をパスに入れるときは URL エンコードする。

## エラー

失敗時は次の形で返す。

```json
{"error": "address already in use (os error 98)", "code": "bind_failed"}
```

| `code` | HTTP | 意味 |
|---|---|---|
| `unauthorized` | 401 | トークンがない、一致しない、期限切れ、またはトークンに結びついたクライアント証明書がない |
| `forbidden` | 403 | トークンのスコープ、または `allow_listen_ports` の外 |
| `invalid` | 400 | 本文やパスが不正 |
| `tls_config` | 400 | TLS の設定の組み合わせが不正、または証明書・鍵・CA のファイルを読めない |
| `unsupported` | 400 | この環境では使えない指定（`transparent` など）、または変更できない項目 |
| `not_found` | 404 | ルールがない |
| `already_exists` | 409 | 同じキーのルールが既にある |
| `static` | 409 | 固定ルールは API から変更・削除できない |
| `reserved` | 409 | rproxy 自身の制御 API のアドレスとポートに重なる（`0.0.0.0` / `::` とポート範囲も含めて判定する） |
| `bind_failed` | 409 | 待ち受けポートを開けない |
| `resolve_failed` | 502 | 転送先の名前解決に失敗し、キャッシュもない |
| `owned` | 409 | v0.4：ルールが組（`ruleset`）に属するので個別には変えられない |
| `precondition_failed` | 412 | v0.4：`If-Match` の etag が今の組と違う（重ねる分は v0.4.23：`If-Match` が合わない、`If-None-Match` に当たる。ルールは v0.5.5：`PATCH` / `DELETE` の `If-Match` が今の `etag` と合わない、ルールがない） |
| `stale_generation` | 409 | v0.4：組の `generation` が今より古い |
| `locked_out` | 429 | v0.4：認証の失敗が続いたので、この送信元を一時的に止めている（`Retry-After`） |
| `upgrading` | 503 / 409 | v0.4（#174）：再起動なしの更新の途中なので変更を受け付けない（503。少し待って送り直す。v0.4.15 から、引き継ぎが始まる前に受け付けて順番を待っていた変更も何も変えずに 503）／すでに更新が動いている（`POST /admin/upgrade` の 409） |
| `shutting_down` | 503 | v0.4.1：SIGTERM の後の終わり方（`RPROXY_SHUTDOWN_DELAY` / `_DRAIN`）の途中なので変更を受け付けない（ほかの rproxy に送る） |
| `tls_required` | 403 | v0.4.2：鍵を含む `PUT /certs` を平文の TCP（loopback 以外）で送った |
| `in_use` | 409 | v0.4.2：保存した証明書をルールが使っている（`used_by`） |
| `cert_store_unavailable` | 503 | v0.4.2：証明書の保存先に書けない |
| `protected_file` | 403 | v0.4.17（#319）：API のルールが、証明書のストア・ACME の保存先の下か、設定・オプションの秘密のファイルを指している |
| `file_not_allowed` | 403 | v0.4.17（#319）：`allow_certs` のあるトークンがルールにファイルのパスを書いた |
| `not_owner` | 403 | v0.4.23（#401）：`admin` でないトークンが、ほかのトークン（v0.5.5 から、自分のグループの外）の作ったルール・重ねる分・組、または作ったトークンの分からないルール（`allow_restored` のないとき）を直す・消そうとした |
| `secret_reuse` | 409 | v0.4.17（#319）：OIDC の client secret のファイルを、同じ issuer・client の client secret のほかにも使っている |
| `file_in_use` | 409 | v0.4.18（#323）：ほかの持ち主（ほかのトークン・ほかのトークンの組・設定ファイル・作ったトークンの分からない戻したルール）のルールが指す鍵・秘密のファイルを、`admin` でないトークンが指した |
| `not_static` | 409 | v0.4.23（#397）：重ねる分は固定ルールにだけ（API のルール・組のルールは範囲外） |
| `overlay_conflict` | 409 | v0.4.23（#397）：重ねる分が設定ファイルにある名前（ルート・サービス・ミドルウェア・`tls.routes` の名前）を使った。v0.5.5：http のルールの passthrough では、ファイルの `Host`・証明書の名前・`HostRegexp` が当たる名前、重ねる分の自分の `Host` も |
| `limit` | 409 | v0.4.20（#358）：プロセスの上限（`RPROXY_MAX_RULES`・`RPROXY_MAX_LISTENERS`・`RPROXY_MAX_RULESETS`）かトークンの `max_rules`・`max_rulesets` を超える |
| `busy` | 503 | v0.4.20（#358）：ほかの組の `PUT` の本文を読んでいる／DB に書けていない削除が多すぎる。少し待って送り直す |
| `too_large` | 413 | v0.4.20（#358）：組の `PUT` の本文が 32 MiB を超える |
| `timeout` | 408 | v0.4.20（#358）：組の `PUT` の本文が 60 秒以内に届かなかった |
| `internal` | 500 | その他 |

## API・設定ファイル・UI（DB）の関係

rproxy のルールには 4 つの出どころがある。どれも `GET /rules` に出る。

| 出どころ | `origin` | 正はどこか | 変え方 |
|---|---|---|---|
| 設定ファイル（`RPROXY_CONFIG`） | `static` | ファイル | ファイルを書き換える（自動で反映）。API からは `409 static` |
| UI（TCP-UDP-rproxy-ui） | `dynamic` | UI の DB（`forward_rules`） | UI から。UI は DB に書いてから rproxy の API を呼ぶ。rproxy は起動時に DB から復元する |
| API を直接呼ぶ（CI・スクリプト） | `dynamic` | rproxy のメモリだけ | API から。DB には書かれないので、rproxy を再起動すると消える |
| `persist: true` のトークンで API を呼ぶ（v0.4、#144） | `api` | rproxy のテーブル `rproxy_rules` | API から。rproxy が作成・変更・削除のたびに `rproxy_rules` に書き、起動時に復元する（上の「API で作ったルールの保存」） |
| ルールの組（Kubernetes のコントローラ、v0.4） | `dynamic`（`ruleset` つき） | コントローラ（rproxy はメモリだけ） | `PUT /rulesets/{name}`。個別の `PATCH` / `DELETE` は `409 owned`。再起動したらコントローラが PUT し直す |
| `persist: true` のトークンのルールの組（v0.4.2、#241） | `dynamic`（`ruleset` つき） | rproxy の `rproxy_rule_sets`（組ごとに 1 行） | `PUT` / `DELETE /rulesets/{name}`。起動時に `rproxy_rules` の後に戻す |

- 長く残すルールは、設定ファイルか UI（DB）、または `persist: true` のトークン（v0.4）で作る。保存しないトークンで API を直接呼んで作ったルールは一時的なもの（CI のプレビュー環境など）として扱う。
- UI は DB にないルールを編集しない。API で作ったルールは UI の一覧に出ず、DB にあるが rproxy にないルールは UI で「未登録」（missing）になる。
- API を直接使うときは、スコープと `allow_listen_ports` で UI のルールと範囲を分けたトークンを使う（「基本」の認証）。

## 起動時の復元

`--database-url mysql://user:pass@host:port/db` を指定すると、起動時に `forward_rules` テーブルの全ルールを読み込んで開始する。DB ユーザーには `SELECT` 権限だけを与えればよい。失敗したルールは `failed` として登録し、残りのルールは開始する（検証に通らない行も、v0.4.18 から `failed` として出す。#327）。名前解決に失敗して `failed` になったルールは、再解決に成功した時点で自動的に開始する。

v0.4（#144）からは、続けて rproxy のテーブル `rproxy_rules` の自分の `node` の行も復元する（`origin: "api"`。同じキーは `forward_rules` の行が先。上の「API で作ったルールの保存」）。このテーブルには `SELECT`・`INSERT`・`UPDATE`・`DELETE` が要る。
`forward_rules` のノードでの振り分けは UI 側でする（`target` 列、UI PR #103。ノードごとの DB のビューがその rproxy の行だけを見せる）ので、rproxy は `forward_rules` を絞り込まない。`rproxy_rules` は rproxy が自分の `node` の行だけを読む。

テーブル定義は UI リポジトリの `db/` で管理する。rproxy が読む列は `protocol`、`src_addr`、`src_port`、`src_port_end`、`dist_addr`、`dist_port`、`source_ip`、`udp_idle_secs`、`options`。`options.targets`（複数の宛先）があれば `dist_addr` / `dist_port` は使わない。`options.enabled` が `false` の行（UI で一時停止したルール）は起動時に作らない（ログ `restore.paused` に数）。
`options` は JSON で `{"tls": <TLS>, "starttls": "smtp" | "imap" | "pop3" | null, "starttls_required": bool, "allow_from": [<CIDR>, ...], "http": <L7>, "crowdsec": bool}`（`allow_from`・`http`・`crowdsec` は省略できる）。古いテーブルにこれらの列がなければ、既定値で読み込む。v0.4 の `labels`・`limits`・`bandwidth`・`geoip`・`outlier_detection` と `proxy_protocol`（v0.4.13）、`idle_timeout`・`half_close_timeout`（v0.4.20）、`connect_timeout`（v0.4.21、`features.db_connect_timeout`。それより前の rproxy はこのキーのある行を戻さない）も API と同じ形で読む（省略できる。上の「v0.4 の設定」）。
