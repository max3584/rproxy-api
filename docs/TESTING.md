English: [TESTING.md](en/TESTING.md)

# テスト一覧（rproxy-api）

| 実行方法 | 対象 | CI のジョブ |
|---|---|---|
| `cargo test` | 単体テスト（`src/`）と結合テスト（`tests/`） | `test` |
| `RPROXY_TEST_DATABASE_URL=mysql://... cargo test --test db_restore --test persist` | MariaDB からの復元（`forward_rules`）と、API で作ったルールの保存・再起動をまたぐ復元（`rproxy_rules`、#144）。変数がなければその部分はスキップ | `test`（同じコンテナで Alpine の MariaDB を動かす） |
| `RPROXY_TEST_PEBBLE=… RPROXY_TEST_PDNS=… RPROXY_TEST_PDNS_SCHEMA=… RPROXY_TEST_SQLITE3=… cargo test --test acme` | ACME（docs/ACME.md）：Pebble（ACME の試験用の CA）と PowerDNS を起動して、HTTP-01・TLS-ALPN-01・DNS-01（PowerDNS の API・RFC 2136（PowerDNS の DNS UPDATE、TSIG の HMAC-SHA256 と SHA512）・acme-dns（小さな偽物）・CNAME の委任・汎用の REST）で実際に証明書を取る。変数がなければその部分はスキップ（API の守りの試験はいつも動く）。`RPROXY_TEST_REQUIRE_ACME=1` でスキップを失敗にする | `test`（同じコンテナで Alpine の `pebble`・`pdns`・`pdns-backend-sqlite3`・`pdns-doc`・`sqlite`。`RPROXY_TEST_REQUIRE_ACME=1`） |
| `cargo test --test self_update` | 自動更新（#174）：署名つきのリリースのミラー（HTTPS）から取って確かめ、引き継ぎで入れ替える・起動役（`launch`）・ロールバック。minisign の道具で作った署名を確かめる試験は、`minisign` がなければスキップ（`RPROXY_TEST_REQUIRE_MINISIGN=1` でスキップを失敗にする） | `test`（Alpine の `minisign`。`RPROXY_TEST_REQUIRE_MINISIGN=1`） |
| `RPROXY_TEST_CRASH_ROUNDS=50 cargo test --test crash` | 異常終了（SIGKILL）の試験の繰り返しを増やす（下の「異常終了」。既定は各 3 回、MariaDB の試験は `RPROXY_TEST_DATABASE_URL` があるときだけ） | Crash ワークフロー（手動だけ） |
| `scripts/test-transparent.sh` | `source_ip` の実経路（ネットワーク名前空間。root 不要） | `transparent` |
| `scripts/test-freebind.sh` | `listen_freebind` の実経路：まだないアドレス（VIP）で待ち受け、後から足すと届く。同じポートの 2 つの VIP（ネットワーク名前空間。root 不要） | `transparent` |
| `cargo bench --bench '*'` | 性能のベンチマーク（`benches/`、criterion）。`cargo test` では各ベンチマークを 1 回だけ動かして壊れていないことを確かめる | `test`（1 回だけ）、`Benchmarks`（比較） |
| `cargo +nightly fuzz run <ターゲット>` | 自前のパーサーのファジング（下の「ファジング」） | Fuzz ワークフローの `fuzz` |
| `cd bpf/xdp-redirect && cargo build --locked --release --target bpfel-unknown-none -Z build-std=core` | コミットしてある BPF のオブジェクト（`src/net/offload/bpf_obj/xdp_redirect.bpf.o`）がソースから同じバイトで作り直せるか（固定した nightly と bpf-linker で作り、`cmp` で比べる。手順は `bpf/README.md`） | BPF object ワークフローの `bpf object (reproducible)`（`bpf.yml`） |
| `scripts/load/run.sh` | 大きな通信を流し続ける負荷・soak のテスト（転送効率。下の「負荷・soak のテスト」） | Load ワークフロー（手動だけ） |

## CI の実行環境

GitHub のランナーは Ubuntu の VM だけなので、ジョブは Alpine のコンテナ（`container: alpine:3.25`。musl で、リリースのバイナリ・.deb と同じ libc）の中で動かす（#191）。パッケージは apk で入れ、Rust は rustup の stable（fuzz は nightly、BPF のオブジェクトは `bpf/rust-toolchain.toml` で固定した nightly）。

| ワークフロー / ジョブ | 環境 |
|---|---|
| CI の `test`・`package`・`config-page`、Pages (config)、Benchmarks、Integrity、Soak、Fuzz、Dependencies（cargo-deny）、BPF object（`bpf.yml`。bpf-linker は公式のリリースの musl の静的リンクのバイナリで、LLVM を中に持つ）、Milestone、Interop の `build`・`mail`・`media` | `alpine:3.25` |
| CI の `transparent` | `alpine:3.25`（特権つき。名前空間・veth・nft / iptables） |
| Load | `alpine:3.25`（特権つき。名前空間・veth・tc netem。`sch_netem` はホストの `/lib/modules` から読む） |
| Interop の `crowdsec` | `crowdsecurity/crowdsec`（CrowdSec の公式のイメージ。Alpine。Alpine のパッケージに CrowdSec がない）、特権つき |
| Cross build・Release の `build` | `alpine:3.25`。musl の x86_64 はそのまま、ほかは cargo-zigbuild（zig）でクロスビルドし、gnu は glibc 2.17 向けにリンクする（`scripts/build-release.sh`） |
| CI の `check-32bit`（`32-bit check (armv7-unknown-linux-gnueabihf)`、#462） | `alpine:3.25`。Cross build と同じ cargo-zigbuild で armv7 の gnu（glibc 2.17）を `cargo check` だけ。`src/`・`crates/`・`Cargo.toml`・`Cargo.lock` を変える PR と push で（32 ビットでだけ型の合わない変更、armv7 の glibc の `rlim_t` が u32 など。Cross build は `Cargo.toml` などを変える PR だけなので）、ほかは何もせずに通る |
| Release の `apt`・Cross build の `apt (dry run)` | `debian:13-slim`（apt リポジトリを作る apt-ftparchive が Debian の道具） |
| CI の `deb`・`install` | ランナーの VM（Ubuntu）で直接。.deb のインストール・apt リポジトリからの更新・purge と、install.sh（systemd が前提）を確かめるので、systemd が PID 1 で動いている必要がある（コンテナではできない）。Rust はビルドせず、`package` ジョブ（Alpine）が作った musl のバイナリと .deb を確かめる。`deb` は署名した apt リポジトリを作るために apt-utils（apt-ftparchive）を入れる（ubuntu-26.04 のイメージにはない） |
| DPDK（`dpdk.yml`、#261） | ランナーの VM（Ubuntu）で直接。DPDK は Ubuntu のパッケージ（`libdpdk-dev`）から入れ、ヒュージページと `net_tap`（TAP のデバイス）にホストのカーネルと sudo が要る。下の「DPDK のデータプレーン」 |
| CodeQL（`codeql.yml`）・Scorecard（`scorecard.yml`） | ランナーの VM（Ubuntu）で直接。CodeQL の CLI は glibc 向けで Alpine（musl）では動かず、Scorecard のアクションは結果を公開する（`publish_results`）とき `container:`・トップレベルの `env` のない素のジョブしか受け付けない。どちらも Rust をビルドしない（CodeQL の Rust は `build-mode: none`）。結果は Security の code scanning に、Scorecard の点は README のバッジに出る |

ファジングは sanitizer なしで動かす（Rust の AddressSanitizer は glibc のターゲットにしかない。下の「ファジング」）。

ワークフローの決まり（OpenSSF Scorecard）：`uses:` はコミットの SHA で固定して版をコメントに書き（`actions/checkout@<SHA> # v7.0.1`。Renovate が SHA とコメントを一緒に上げる。`dtolnay/rust-toolchain` はブランチ `stable`・`nightly` の SHA）、権限はトップレベルを `contents: read` にして、書くものはジョブごとに足す。push しないジョブの `actions/checkout` は `persist-credentials: false`（gh-pages に push する Release の `apt` と Pages (config) だけ残す）。`run:` の中に `${{ inputs.* }}`・`${{ github.event.* }}` を書かず、`env:` から読む。

設定ジェネレータ（`site/config`、#406）の出力は CI の `config page (site/config)`（`scripts/check-config-page.sh <rproxy-api のバイナリ>`）が確かめる。4 つのレシピの既定の入力といくつかの入力の組を、日本語と英語で：ルールと `global` を `docs/openapi.json` に照らし（ない項目は誤り）、ガイドへのリンクの見出しがあるか、設定ファイルの YAML と `curl` の JSON（設定ファイルにして）を `package` のバイナリの `--check-config` に、Gateway API の YAML を kubeconform（`-strict`。Gateway API の standard・cert-manager・rproxy の CRD のスキーマ）と `rproxy-gateway render`（すべて `Accepted`・`ResolvedRefs`、RproxyPolicy・RproxyMiddleware の中身がルールに出ること、そのルールも `--check-config`）に通す。設定ファイルのルールと render のルールを項目ごとに比べ（違うものは Gateway API で書けないと出力の注記（`gen.js` の `note` の id）が言っているものだけ）、ページの YAML が PyYAML で生成の元と同じデータに読めることも確かめる。道具と CRD・rproxy-gateway のイメージ・GUIDE は版を固定し SHA-256 で確かめる（rproxy-gateway の main の見出しとは、毎週の Config page links（`config-page-links.yml`）が照らす）。`site/`・`src/`・`docs/openapi.json`・GUIDE・検査そのものが変わったときだけ動く。手元では PyYAML のある python3 と node・openssl・curl があれば同じコマンドで動く（`RPROXY_GATEWAY=<バイナリ>` で手元の rproxy-gateway を使う）。

時々落ちる試験を探す・直ったことを確かめるときは、手元で何十回も回さず、手動の Repeat ワークフローで 1 つの試験を続けて回す（`gh workflow run repeat.yml -f test=udp_sni -f times=100`、`--ref <ブランチ>`・`-f filter=<試験の名前>` も）。最初に落ちた回で止まり、その出力と、それまでに通った回数を出す。`-f mariadb=true` で CI の試験と同じく MariaDB を用意する（Pebble・PowerDNS は用意しないので、それが要る試験は自分で飛ばす）。

結合テストは loopback 上で実際にソケットを開く。制御 API、転送先のエコーサーバ、クライアントがすべて本物で、名前解決だけを差し替えている（`tests/common/mod.rs`）。

SIEM・CrowdSec が読むログの行は、テストのプロセスの中で本物と同じ JSON の形で集めて確かめる（`tests/common/logs.rs`。`logs::capture()` のあと `logs::wait_for` で、ルールやパスで自分の行を選ぶ）：UDP・TCP の `conn.denied` と間引き（`tests/access.rs`。`Throttle` の掃除・60 秒で忘れる・アドレスごとと IPv6 の /64 の上限・制御 API と HTTP/3 の枠・新しい送信元の枠・表がいっぱいのときの数と、長い項目を切るのは `src/logging.rs` と `src/l7/access.rs` の単体テスト、v0.4.20）、L4 の `crowdsec` の `conn.denied`・`http.access` の `refused_by`（`tests/crowdsec.rs`）、制御 API の 401 / 403 と変更の `audit`（`tests/api.rs`）、`token.expiring` / `token.expired`（`tests/api_hardening.rs`）、`http.access` の `refused_by`・`user`・`auth_error`（`tests/http.rs`・`tests/http_auth.rs`）。

## 揺れない結合テストの書き方（#440）

時々落ちる試験の多くは書き方の型が原因だった（#429）。`tests/common` の道具を使い、次の型を書かない。

| したいこと | 使うもの | 書かないこと |
|---|---|---|
| つながらない（拒まれる）宛先 | `let dead = refused_port();` で `dead.addr()`・`dead.port()`。bind して listen しないソケットを持ち続けるので、接続はすぐに拒まれ、ほかの試験も外向きの接続もそのポートを取れない。あとでその宛先が戻る試験は `dead.listen()` で同じソケットを待ち受けにする（ポートが空く瞬間がない） | `TcpListener::bind("127.0.0.1:0")` で取ったポートを放して使う（すぐに別の試験が取り、「死んだ」宛先が答える）。`refused_port().addr()` のように守りをその場で捨てる |
| 待ち受けに使うポート | `free_port()`・`free_udp_port()`・`free_tcp_block(n)`（一時ポートの範囲の外から、テストのバイナリの中で 1 度だけ配る）。あとで同じポートで待ち受け直す転送先もこれで取る | ポート 0 で bind して放した一時ポートを使う・その番号で bind し直す |
| ログの行（同じプロセス） | `logs::capture()` のあと `logs::wait_for(何を, 選ぶ)`、何行かを数えるときは `logs::wait_for_count(何を, 最低の数, 選ぶ)`（上限はそのあとで確かめる） | 操作のすぐあとに `logs::lines` で確かめる。行は別のタスクが書くことがあり、カウンタは行より先に上がる |
| ログの行（別のプロセス） | `logs::wait_for_log(何を, 待つ長さ, \|\| rp.log(), \|log\| log.contains(…))`。本物のバイナリはログを裏のスレッドで書くので、API が答えた時点では行がまだないことがある | 操作のすぐあとに `rp.log().contains(…)` で確かめる |
| ルールの状態 | `wait_for(&h, パス, 条件)` | 一度 `h.get` して確かめる |
| そのほかの条件 | `poll_until(何を, 待つ長さ, \|\| async { 条件 })` | `sleep` してから確かめる（遅い機械では短すぎ、速い機械では長すぎる） |

「起きないこと」（ログに行がない・接続が来ない）は待って確かめられないので、決まった時間のあとに確かめてよい。期限（TTL・アイドル・ロックアウト）が過ぎるのを待つ `sleep` も、長くなるほど確かになる向きなので残してよい。

## 単体テスト（`src/`）

| ファイル | テスト | 確かめること |
|---|---|---|
| `core/rule.rs` | `protocol_is_case_insensitive` | `"TCP"` も受け付け、`source_ip` の既定は `proxy` |
| | `defaults_udp_idle` | UDP の無通信破棄の既定は 30 秒 |
| | `rejects_hostname_listen_and_zero_ports` | 待ち受けアドレスはホスト名不可、ポート 0 は不可 |
| | `proxy_protocol_is_tcp_only` | UDP で `proxy_v2` は `unsupported` |
| | `transparent_needs_capability_and_ipv4` | 権限がない、または IPv6 のときは `transparent` を拒否 |
| | `ipv6_remote_is_bracketed` | IPv6 の転送先は `[::1]:80` の形になる |
| `core/resolve.rs` | `keeps_cached_answer_while_dns_is_down` | 名前解決に失敗している間も、前回の結果を使い続ける |
| | `empty_answer_is_an_error` | 空の応答は `resolve_failed` |
| `control/auth.rs` | `rotates_tokens` | 複数トークンの同時有効、読み直し、不正なファイルでは現状維持 |
| | `refresh_reads_changed_files` | #253：変わったファイル（その場の書き換え・Secret のボリュームのようなシンボリックリンクの差し替え）だけを読み直す。誤りのある版は今のトークンのままで 1 回だけ試す。SIGHUP の後は同じ版を読まない。一時停止の状態は残る |
| | `disabled_allows_all` | トークンファイルなしなら認証なし |
| `net/source.rs` | `v1_header` / `v2_header_ipv4` / `v2_header_ipv6_length` | PROXY protocol ヘッダのバイト列 |
| | `port_ranges` | 範囲の検証（逆順、上限超え、転送先のポートが 65535 を超える） |
| `tls/config.rs` | `wildcard_matches_one_label` | `*.example.com` は 1 階層だけに一致する |
| | `validation_rules` | 証明書なしの terminate、UDP の sni、terminate なしの STARTTLS、CA なしの mTLS を拒否 |
| | `missing_files_are_reported` | 読めない証明書ファイルは、パスを含めて `tls_config` で返す |
| `tls/chain.rs` | `ordered_input_is_unchanged` / `any_order_comes_out_leaf_first` / `duplicates_are_merged_and_strangers_dropped` / `a_same_named_intermediate_with_another_key_follows_the_path` / `the_key_picks_the_leaf` / `the_renewed_leaf_wins_over_the_old_one` / `a_missing_issuer_with_strangers_is_an_error` / `too_many_certificates_are_refused` / `warnings_list_a_few_names_and_escape_control_characters` / `cross_signed_two_path_chains` / `a_self_issued_certificate_is_not_a_root` / `a_1024_bit_rsa_intermediate` | v0.4.24：送るチェーンの並べ直し。名前の順で正しいものはそのまま（同じ名前の別の鍵の中間 CA・ルートつきも）、順不同は鍵の証明書（なければ CA でないもの）から発行者をたどる、重複は 1 つ・関係のないものは外す、同じ名前の別の版は経路の後に送る、同じ鍵の証明書は今有効で期限の遅いもの（古いものは `superseded`）、発行者がなく関係のないものだけなら誤り、64 を超えたら誤り、警告は 8 つまで・制御文字のエスケープ、ISRG のようなクロス署名の 2 つの経路（順・順不同）、自己発行で自己署名でない証明書、署名を確かめられない 1024 ビットの RSA の中間 CA（`tests/fixtures/chain/`、順・順不同） |
| `tls/mod.rs` | `the_provider_keeps_the_suite_names_and_puts_ml_kem_first` / `rustls_has_one_provider_built_in` / `key_exchange_lists_and_precedence` | 暗号スイートの名前が ring のときと同じ、鍵交換は X25519MLKEM768（TLS 1.3 だけ）→ X25519 → P-256 → P-384（#439）。rustls は aws-lc-rs だけで組まれ、プロセスの既定を使うライブラリも panic しない（v0.5.2 までは webrtc-rs の `dtls` が rustls の `ring` の機能も入れていた） |
| `tls/dtls13.rs` | `a_range_shares_the_pool_budget` / `acceptors_share_the_cookie_seed` / `failed_handshakes_get_a_hint` | 失敗したハンドシェイクのログの `hint`（相手の alert・証明書の鍵の種類・keyUsage。v0.5.3）。dtls13 の終端（#442）：断片に分かれた ClientHello を待つ記憶は 1 ポート 2 MiB、範囲のルールはポートで分け合い 1 ポート 128 KiB 以上（dtls13 の検証に通る）。受け付け役は 1 つのプロセスの cookie の種から作れる |
| `tls/sni.rs` | `reads_server_name` / `needs_the_whole_record` / `handles_a_hello_split_across_records` / `rejects_plain_text` | rustls が作る ClientHello からサーバ名を読む。途中までのデータ、複数レコードに分かれた ClientHello、TLS でないデータ |
| `l4/starttls.rs` | `smtp_ehlo_then_starttls` / `imap_capability_and_starttls` / `pop3_capa_and_stls` / `quit_closes` | 各プロトコルの STARTTLS 前のやり取り。TLS 前のメール送信・ログインは拒否する |
| | `smtp_optional_tls_hands_over_plain_commands` | `starttls_required: false` では、平文のコマンドを転送先へ引き継ぐ |
| | `data_before_the_handshake_is_refused` | STARTTLS の直後に紛れ込ませたコマンドを受け付けない |
| | `ehlo_reply_loses_starttls` | TLS 後の EHLO の応答から `STARTTLS` を取り除く |
| | `ehlo_reply_with_non_utf8_bytes_does_not_panic` | メールサーバの EHLO の応答に UTF-8 でないバイトや多バイト文字があっても panic しない（ファジングで見つかった入力、#162） |
| `net/source.rs` | `v2_header_carries_tls_tlvs` | PROXY v2 の TLV（AUTHORITY、SSL、CN）と長さ |
| `net/proxy_in.rs` | `reads_back_what_rproxy_writes` / `every_prefix_asks_for_more` / `other_protocols_are_not_headers` | 受け取る PROXY ヘッダ（#296）：rproxy が書く v1 / v2（TLV つき）を読み戻せる、途中までなら続きを待つ、ほかのプロトコルはヘッダとみなさない |
| | `v1_unknown_and_bad_lines` / `v2_local_unspec_and_limits` | v1 の `UNKNOWN`・壊れた行・107 バイトの上限、v2 の `LOCAL`・`AF_UNSPEC`・`AF_UNIX`・`DGRAM`・4096 バイトの上限（届く前に断る） |
| | `read_consumes_just_the_header` / `read_without_a_header` / `read_gives_up_on_a_slow_header` / `untrusted_headers_are_seen` | 細切れのヘッダを待ちヘッダの分だけ読む、`required` のあるなし、時間切れ、`from` の外からのヘッダを見つける（待つ・待たない） |
| | `validation` | `from` は必須で空・`/0` は `invalid`、`udp` は `unsupported`、`required` の既定は true |
| `core/registry.rs` | `a_panicking_listener_marks_only_its_rule_failed` | listener が panic すると、そのルールだけが `failed` になる |
| | `a_stale_supervisor_does_not_touch_a_recreated_rule` | 古い世代の監視タスクは、作り直したルールに触らない |
| `core/ruleset.rs` | `etags_follow_the_rules_and_the_generation` | etag はルールの順に依らず、ルールか世代が変わると変わる。`If-Match` の書き方（引用符・`W/`・リスト・`*`） |
| | `last_transition_moves_only_when_the_status_changes` | `last_transition` は `status` が変わったときだけ動く（`reason` だけでは動かない）。消すと最初から |
| | `conditions_from_the_view` | 状態・誤りの `code` から 4 つの `conditions` の status と reason |
| | `label_metrics_lines` | `rproxy_rule_labels` の行（名前の置き換え、同じ名前になるキー、値のエスケープ） |
| | `readiness_states` | `starting` → ready → `draining`（ready に戻らない） |
| `config/persist.rs` | `reconcile_leaves_rules_whose_row_is_not_up_to_date` | 引き継ぎで `persisted: false` のまま受け取ったルール（行がない・古い）と、消せなかった行：照合は消さない・行に戻さない・作らず、DB が戻ったら書き直す。その後は行が正 |
| | `reconcile_does_not_hold_up_changes_while_it_writes_again` | 照合が書き直している（遅い書き込み）間も、API の変更はすぐに `changing` を取れる |
| | `reconcile_counts_an_invalid_row_once` | ルールにならない行は毎回 `created` に数えず、行が直ったら作る |
| | `a_late_removal_spares_a_newer_rule_with_the_key` | 古いルールの遅れた行の削除は、同じキーの新しい `api` のルールの行と `persisted` を消さない |
| | `a_write_on_its_way_is_not_undone` | 書き込みの途中（書きかけとして覚えている）のルールを照合が消さない |
| | `a_write_that_went_through_ends_a_busy_episode` | 書き込みが通るとロックを持つとみなし、`busy_since` を戻す（後の `persist.duplicate_node` が早まらない） |
| | `release_does_not_wait_for_ever` | 止めていない（引き継ぎでは必ず止めている、#305）ストアの `release` は途中の変更を上限まで待ってからロックを放す |
| | `pending_writes_read_back` | 引き継ぎで渡す書けていないもの（`Pending`）が読み戻せる。古いプロセスからの空のものも読める |
| | `the_startup_refuses_only_a_holder_shown_live` | 起動時にロックの持ち主を見た結果の次の手（`after_looks`、#307）：1 回目に `LIVE_IDLE` より長く何もしていなければ続ける、間に ping した持ち主（復元の途中でも）は断る、ずっと何もしていなければ続ける。MySQL で長い書き込みが間に終わった（文の途中 → 短く何もしていない）ときは断らずに `DUPLICATE_LOOK_AGAIN` 待ってもう 1 回見て、何もしていなければ続け・ping していれば断り、まだ決められなければ断らない |
| `config/persist/queue.rs` | `a_holder_is_live_when_it_ran_statements_in_between` | ロックの持ち主を 2 回見て、その間に文を送った（`TIME` が戻った、文が始まった）・ほかの接続になった・見えないときは生きている、ずっと何もしていない・1 つの文のままなら生きていない |
| | `a_statement_that_ended_in_between_is_no_proof_of_life` | 1 回目は文の途中、2 回目は短く何もしていない（MySQL で落ちたホストの長い書き込みが終わった、#307）：生きているとはみなさず `Unsure`（`LIVE_IDLE` 以上何もしていなければ生きていない）。3 回目で何もしていなければ生きていない、ping していれば生きている |
| `control/upgrade/update.rs` | `cached_releases_are_verified_again` | （ほかに）引き継ぎをしなかった版の試しは `end_trial` で取り下げ、悪い版にはしない。ほかの版の試しには触らない |

## 結合テスト：制御 API（`tests/api.rs`）

| テスト | 確かめること |
|---|---|
| `tcp_lifecycle_stops_immediately_and_port_is_reusable` | 追加 → 転送 → 停止が 1 秒以内、既存の接続も切れ、同じポートで再追加できる |
| `update_retargets_new_tcp_connections_at_once` | 変更は新しい接続から即時に反映され、既存の接続は元の転送先のまま |
| `errors_use_the_api_format` | 重複 409、bind 失敗 409（何も残らない）、不正な入力 400、UDP での `proxy_v2` 400、名前解決失敗 502、404 |
| `bearer_token_is_required_when_configured` | トークンなしは 401、`/healthz` は認証不要 |
| `udp_sessions_follow_updates_and_port_is_reusable` | UDP の既存セッションも新しい転送先に切り替わり、停止後すぐに同じポートを再利用できる |
| `udp_sessions_expire_after_idle_timeout` | `udp_idle_secs` でセッションが破棄される |
| `proxy_protocol_v2_header_carries_the_client` | 転送先が受け取る v2 ヘッダに、クライアントのアドレスとポートが入る |
| `drain_waits_for_connections_to_finish` | `drain_secs` の間は既存の接続が使え、閉じたら停止が完了する |
| `restore_retries_rules_whose_target_does_not_resolve_yet` | 復元時に名前解決できなかったルールは `failed` になり、解決できたら自動で開始する |
| `dns_outage_keeps_forwarding_to_cached_address` | DNS 障害中もキャッシュした転送先に転送できる |
| `metrics_and_capabilities` | `/metrics` の値（接続数・バイト数）と `/capabilities` |

## 結合テスト：転送の動作（`tests/dataplane.rs`）

| テスト | 確かめること |
|---|---|
| `large_transfer_keeps_every_byte` | 16 MiB の往復でデータが壊れない |
| `many_concurrent_connections` | 200 本の同時接続がすべて正しく応答する |
| `half_close_lets_the_backend_answer_after_client_eof` | クライアントが送信だけを閉じても、転送先の応答を受け取れる |
| `backend_closing_first_reaches_the_client` | 転送先から切断すると、クライアントにも EOF が届く |
| `backend_down_closes_the_client_and_recovers` | 転送先が落ちていてもクライアントは待たされずに切断され、ルールは `running` のまま。転送先が復帰すると転送が再開する |
| `falls_back_to_the_next_resolved_address` | 名前解決で複数のアドレスが返り、先頭につながらないときは次のアドレスを使う |
| `udp_clients_do_not_see_each_others_replies` | UDP クライアント 20 個の応答が混ざらない |
| `udp_large_datagram_is_forwarded_whole` / `udp_datagram_near_64k_is_forwarded_whole` | 大きなデータグラム（最大 60,000 バイト）が分割されずに届く |
| `ipv6_listen_and_target` | IPv6 での待ち受けと転送。URL エンコードした IPv6 のキーで削除できる |
| `proxy_protocol_v1_header_carries_the_client` | 転送先が受け取る v1 ヘッダの文字列 |
| `concurrent_creates_of_the_same_rule_yield_one_winner` | 同じルールを 10 本同時に追加しても、成功するのは 1 本だけ |
| `a_silent_api_client_does_not_block_others` | 何も送らない接続があっても、ほかのリクエストは待たされない（元の実装の不具合の再発防止） |
| `small_writes_are_not_delayed_by_nagle` | 2 回に分けた小さな書き込みの往復が、どちら向きでも遅延 ACK（約 40 ms）を待たない（両側の TCP_NODELAY、#176） |

## 結合テスト：ポート範囲と TLS（`tests/tls.rs`）

テスト用の CA とサーバ証明書・クライアント証明書は、実行のたびに作る（`tests/common/pki.rs`）。

| テスト | 確かめること |
|---|---|
| `tcp_port_range_maps_one_to_one` / `udp_port_range_maps_one_to_one` | 範囲の各ポートが、転送先の対応するポートへ届く。削除すると全ポートが閉じる |
| `overlapping_ranges_are_rejected` | 範囲が重なるルールは作れない（プロトコルが違えばよい） |
| `sni_routes_without_decrypting` | SNI で転送先を選ぶ（ワイルドカードを含む）。転送先の証明書でクライアントと転送先の間の TLS が成立する（rproxy は復号しない）。平文は切断する |
| `terminate_sends_plain_text_and_tls_details_in_proxy_v2` | 転送先には平文が届き、PROXY v2 の TLV に SNI と ALPN が入る |
| `mtls_required_checks_client_certificates` | 正しい CA のクライアント証明書だけを受け付け、失敗は `rproxy_tls_failures_total` に数える |
| `terminate_can_re_encrypt_towards_the_backend` | 転送先へ TLS で再暗号化する。転送先の証明書の名前が違えば失敗する |
| `certificates_are_chosen_by_sni` | 複数の証明書から SNI で選ぶ |
| `bad_tls_settings_are_reported` | 読めないファイル、証明書なしの terminate、未知の mode、UDP の sni を拒否し、何も残らない |
| `reload_picks_up_renewed_certificates_and_patch_changes_tls` | 証明書ファイルを差し替えて再読込すると新しい証明書が使われる。PATCH で passthrough に戻せる |
| `terminate_does_not_stall_under_backpressure` | クライアントの送信バッファを小さくして、終端したルールで 1 MiB の往復を 16 回。どの回も全部のバイトが壊れずに返る（#187） |
| `optional_no_verify_lets_any_client_certificate_in` | `client_auth.mode: optional_no_verify`（#238）：正しい CA・別の CA・証明書なしのどのクライアントも通る（`ca_file` ありとなし）。`optional` に `ca_file` がなければ `tls_config`。`features.client_auth_modes` |
| `a_tls_route_spreads_over_several_targets` | `tls.routes` の `targets`（#234）：重みどおりに配り、つながらない宛先は飛ばす。`balance: failover`。`remote_addr` と `targets` の両方・どちらもなし・`targets` なしの `balance` は `tls_config` |
| `files_others_may_write_or_read_are_refused` | ルールの鍵がほかの人に読める・証明書がグループに書けると `400 tls_config`（理由つき）、0644 の証明書と 0640 の鍵は使える（`global.files.owner_check`） |
| `post_quantum_key_exchange_is_negotiated_and_classical_clients_still_connect` | 耐量子の鍵交換（#439）：rproxy の並び（X25519MLKEM768 → X25519 → P-256 → P-384）のクライアントは X25519MLKEM768 になる（rustls の `negotiated_key_exchange_group`、HelloRetryRequest なし）。ML-KEM のないクライアント（X25519・P-256・P-384 だけ）と TLS 1.2 は従来の鍵交換でつながり、ML-KEM を後ろに並べたクライアントにはクライアントの順で X25519。`tls.options` の `cipher_suites`・`min_version` で絞っても鍵交換は同じ |
| `upstream_key_exchange_decides_what_the_backend_is_offered` | `tls.upstream`・`tls.routes[].upstream` の `key_exchange`（#439）：`classic` は転送先への ClientHello（`supported_groups`・`key_share`）から X25519MLKEM768 を外して X25519・P-256・P-384、省略・`post_quantum` は X25519MLKEM768 が先。route の値が route の名前に効く。誤った値は `400` |
| `a_p521_key_loads_for_tcp_tls_but_not_for_dtls` | ECDSA P-521 の `key_file`（#439、`tests/fixtures/p521/`）は TCP の TLS で使え（v0.4.24 は `tls_config`）、DTLS では `tls_config` |

## 結合テスト：多段の CA（`tests/chain.rs`）

中間 CA が 1 段（3 層）と 2 段（4 層）の両方で確かめる。クライアントが信頼するのはルートだけ。

| テスト | 確かめること |
|---|---|
| `server_certificates_need_their_intermediates` | `chain_file` がないとクライアントは検証できず、あれば検証できる |
| `a_full_chain_in_cert_file_still_works` | `cert_file` にチェーンを連結した従来の指定でも動く |
| `certificates_in_any_order_are_served_leaf_first` | v0.4.24：中間 CA が先・サーバ証明書が真ん中・`chain_file` にサーバ証明書・`chain_file` にだけサーバ証明書・重複・別の PKI のルート・ルートつきで順不同、のどれでも、ハンドシェイクで送るチェーンが「サーバ証明書 → 中間 CA 2 → 中間 CA 1（→ ルート）」 |
| `ordered_chains_are_served_as_written` | すでに正しい順のファイル（ルートつきも）は書いたとおりに送る |
| `a_key_that_belongs_to_no_certificate_is_rejected` | 順番にかかわらず、別の証明書の鍵は `tls_config` の `does not belong to` で拒否する |
| `a_wrong_ca_or_too_many_certificates_are_refused` | サーバ証明書の発行者がなく別の CA だけの `chain_file` は `tls_config`（`does not hold the issuer`）、サーバ証明書だけは通る。重複を除いて 64 は通り、65 は `tls_config`（`at most 64`） |
| `dtls_serves_a_shuffled_chain` | DTLS の終端でも順不同のファイルからルートまで検証できるチェーンを送る |
| `mtls_with_multi_tier_client_certificates` | `ca_file` がルートだけでも、中間 CA を送るクライアントは通る。証明書だけを送るクライアントは、`client_auth.chain_file` があれば通り、なければ通らない。別の PKI の証明書は通らない |
| `dtls_mtls_with_multi_tier_client_certificates` | DTLS でも同じ規則。検証できないクライアントは、ハンドシェイクのあと何も転送せずに切る |

## 結合テスト：アクセス制御と固定ルール（`tests/access.rs`）

| テスト | 確かめること |
|---|---|
| `allow_from_limits_tcp_clients_and_can_change_live` | 範囲外の TCP クライアントは切断され（接続数には数えず `denied` に数える）、PATCH で範囲を変えるとすぐ反映される。不正な CIDR は `invalid` |
| `allow_from_limits_udp_clients` | 範囲外の UDP の送信元にはセッションを作らない |
| `unmatched_names_are_rejected_when_asked` | `terminate` で、証明書には含まれていてもどの `routes` にも一致しない名前は、ハンドシェイクを完了せずに切る（TLS の失敗には数えない）。`unmatched: default` なら通る。`routes` なしの `reject` は `tls_config` |
| `sni_rules_reject_unmatched_names_before_forwarding` | `sni` でも、一致しない名前は転送せずに切る |
| `static_rules_are_protected_from_the_api` | 固定ルールは `origin: static` で動き、PATCH / DELETE は `409 static`、同じキーの追加は `already_exists`。`shutdown` では止まる |
| `a_broken_static_file_starts_nothing` | 不正なルールや重なりがあれば、1 件も開始せずにエラーを返す |

## 結合テスト：STARTTLS（`tests/starttls.rs`）

| テスト | 確かめること |
|---|---|
| `smtp_starttls_is_terminated_by_rproxy` | 平文の EHLO → STARTTLS → TLS 上の EHLO（応答から STARTTLS が消える）→ MAIL。平文のコマンドは転送先に届かない |
| `smtp_without_tls_is_allowed_when_not_required` | `starttls_required: false` では平文のまま通り、EHLO が転送先へ引き継がれる |
| `imap_starttls_is_terminated_by_rproxy` | TLS 前の LOGIN は拒否し、パスワードは TLS 上でだけ流れる |
| `pop3_stls_is_terminated_by_rproxy` | TLS 前の USER は拒否し、STLS のあとは転送先に届く |
| `starttls_needs_terminate` | `tls.mode: terminate` なしの `starttls` は `tls_config` |

## 結合テスト：DTLS（`tests/dtls.rs`）

DTLS の実装は v0.5.3 から dtls13 だけ（#442。webrtc-rs の `dtls` と `vendor/dtls` は外した）。DTLS を終端する試験は `tls.dtls_engine` を省略したもの（既定の `dtls13`）と、非推奨の値 `webrtc`（読めて dtls13 で動く）の両方で同じことを確かめる（`ENGINES`。`dtls13_` で始まるものは省略だけ）。転送先への DTLS（`upstream.tls`）の試験は `tls.upstream.dtls_engine` の省略（v0.5.3 から既定の `dtls13`）・`dtls13`・`webrtc`（非推奨）の 3 つと組み合わせて回す（`UPSTREAM_ENGINES`。`dtls_can_be_re_encrypted_towards_the_backend`・`a_closing_dtls_backend_ends_the_session`・`a_dtls_session_waiting_for_its_backend_ends_at_a_stop`。時間のかかる `dtls13_bounds_what_waits_for_the_backend`・`dtls13_answers_the_client_while_the_backend_connects` は省略だけ）。クライアントは dtls13 自身のもの（`tests/common/dtls.rs` の `Client`：DTLS 1.3 と 1.2、チェーンを CA と名前で確かめる、示す署名の方式・版・データグラムの前に付けるバイト列（PROXY ヘッダ）を選べる。`into_channels` で送りと受けを同時に）と dimpl（DTLS 1.3 と 1.2、sans-I/O を UDP のソケットで動かす `Dimpl`）。DTLS の転送先は dtls13 の `echo_server`（`tests/common/dtls.rs`、状態を持たない cookie）と rproxy 自身の終端。v0.5.2 までの webrtc-rs のクライアント・サーバの試験はこれらに移し、webrtc-rs の実装だけの動き（1 つの ClientHello ごとのセッションと 5 秒の cookie の待ち、#354）の試験 `dtls_sessions_start_with_a_client_hello_and_need_a_second` は外した（dtls13 の同じ守りは `dtls13_keeps_nothing_before_the_cookie`）。`tests/chain.rs`・`integrity.rs`・`proxy_protocol_udp.rs`・`udp_source.rs`・`tls.rs`・`hostile.rs` の DTLS の終端の試験も省略と `webrtc` の両方で動かす。

| テスト | 確かめること |
|---|---|
| `dtls_is_terminated_and_forwarded_as_plain_udp` | DTLS を終端し、転送先には平文の UDP を送る。クライアントごとに別のセッションになる |
| `dtls_client_certificates_can_be_required` | クライアント証明書を必須にできる |
| `dtls_can_be_re_encrypted_towards_the_backend` | 転送先へ DTLS で再暗号化する |
| `dtls_needs_a_pkcs8_key` | PKCS#8 でない鍵は `tls_config` |
| `dtls_terminates_with_p256_p384_and_ed25519_keys` | P-256・P-384・Ed25519 の鍵（CA と中間 CA も同じ種類）で終端し、クライアントがチェーンを確かめて転送できる（#432） |
| `an_rsa_key_is_refused_for_dtls_but_serves_tls_over_tcp` | RSA の鍵の DTLS のルールは作るときに `tls_config` で断り、同じ証明書と鍵の TCP の TLS のルールは動く（#433。鍵は `tests/fixtures/dtls-rsa/`） |
| `dtls_with_a_p384_key_signs_with_ecdsa_secp384r1_sha384` | P-384 の鍵では `ecdsa_secp384r1_sha384` で署名する：それだけを示すクライアントは通り、`ecdsa_secp256r1_sha256` だけのクライアントは通らない（サーバが鍵に合う方式を見つけられない）。CA を信じないクライアントはチェーンで断る（#432） |
| `a_closing_dtls_backend_ends_the_session` | 転送先への DTLS が閉じたらセッションを終える（#354。前は読み出しの誤りで回り続けた） |
| `a_dtls_session_waiting_for_its_backend_ends_at_a_stop` | 答えない DTLS の転送先へのハンドシェイクを待つセッションは、ルールを止めたらすぐ close_notify で終わる（v0.5.1：webrtc-rs の実装は転送先のハンドシェイクを最大 10 秒待ってから終えていた） |
| `dtls_engine_is_a_switch_of_udp_terminate_rules` | `tls.dtls_engine` は udp の `terminate` だけ（tcp・`sni`・知らない値は 400）、書いたときだけ表示に出る、`features.dtls_engines`（`["dtls13"]`）・`features.dtls_engine_default`（`dtls13`）・`features.dtls_engines_deprecated`（`["webrtc"]`、v0.5.3）。省略したルールは dtls13（DTLS 1.3 だけのクライアントが通り、`conn.open` の `dtls_engine` が `dtls13`）。`PATCH` で稼働中に `webrtc` にすると、表示は `webrtc` のまま、`rule.deprecated`（`field`・`value`・`runs`）の警告が出て、dtls13 で動く（DTLS 1.3 のクライアントも通る）。`dtls13` と書いても同じ |
| `dtls13_negotiates_dtls_1_3_and_1_2` | `dtls13` は DTLS 1.3 だけ・両方・1.2 だけのクライアント（dimpl）に、それぞれ 1.3・1.3・1.2 で答え、`conn.open` の `dtls_version`・`dtls_group` がそれを言う。チェーンを確かめる dtls13 のクライアントにも、両方なら 1.3 と X25519MLKEM768、1.2 だけなら 1.2 |
| `dtls13_keeps_nothing_before_the_cookie` | #383：cookie のない ClientHello（1.2 と 1.3、200 の送信元）には HelloVerifyRequest / HelloRetryRequest（ClientHello の 3 倍まで）で答え、セッションも `limits.max_connections: 1` の枠も使わない。その直後に本物のクライアントが通る。セッションのないアドレスからの ClientHello でないデータグラムは捨てる |
| `dtls13_a_new_association_replaces_the_session_only_with_a_cookie` | RFC 9147 §5.11：セッションのあるアドレスからの別の ClientHello は cookie を求められ、cookie のないものではセッションは消えない。同じソケットで再起動したクライアントは cookie を通ってセッションを入れ替える |
| `dtls13_sessions_end_when_idle_and_many_clients_are_served` | `udp_idle_secs` で終わり（`reason: idle`）、クライアントに close_notify が届く。40 のクライアント（1.3 と 1.2）が同時にそれぞれのセッションを持つ |
| `tests/dtls13_admission.rs` の `a_refused_client_costs_no_build` | dtls13 は受け入れの後に接続を組み立てる（#442、dtls13 #19）：枠 1 のルールに cookie つきの同じ ClientHello を 300 回送ると `stats.limited` は 300 増え、組み立て（鍵交換・署名）は 0 回、答えも返らない。枠が空けば同じ ClientHello で組み立てて最初の flight を返す（数えるのは `tls::dtls13::connections_built`。プロセスごとの数なので試験のバイナリを分けている） |
| `dtls13_answers_the_client_while_the_backend_connects` | 転送先への DTLS が 6 秒かかる間も、rproxy の最初の flight 6（ChangeCipherSpec）を失った DTLS 1.2 のクライアントの flight 5 の送り直しに答えてハンドシェイクが終わり、その間に送ったデータはつながってから届く（間に落とす・遅らせる UDP の中継 `relay`） |
| `upstream_dtls_engine_chooses_the_dtls_towards_the_backend` | v0.5.2：`tls.upstream.dtls_engine` は udp の `terminate` で `upstream.tls` のときだけ（tcp・`tls.routes[].upstream`・`upstream.tls` なし・知らない値は 400）、書いたときだけ表示に出る、`features.dtls_upstream_engines`（`["dtls13"]`）・`features.dtls_upstream_engine_default`（v0.5.3 から `dtls13`。v0.5.2 は `webrtc`）。転送先が rproxy の dtls13 の終端なら DTLS 1.3 と X25519MLKEM768（`conn.open` の `upstream_dtls_engine`・`upstream_dtls_version`・`upstream_dtls_group`）、`key_exchange: classic` で X25519、省略でも dtls13 で 1.3、`PATCH` で `webrtc`（非推奨）と書くと表示はそのまま、`rule.deprecated` の警告、dtls13 で動く。平文の転送先は空 |
| `dtls13_towards_the_backend_checks_its_certificate` | v0.5.2：dtls13 のクライアントは転送先のチェーンを `ca_file` で、名前を `server_name` で確かめる：別の CA・別の名前・`server_name` なし（転送先のアドレス）は通らない（セッションを数えない）、`insecure_skip_verify` は通る |
| `dtls13_towards_the_backend_presents_a_client_certificate` | v0.5.2：`cert_file`・`key_file` を、クライアント証明書を求める転送先（rproxy の `client_auth: required`）に出す。P-256・P-384・Ed25519（転送先の鍵も同じ種類）。なければ通らない |
| `dtls13_towards_the_backend_carries_large_datagrams` | v0.5.2：ハンドシェイクの MTU より大きなデータグラム（12,000 バイトまで）が dtls13 の転送先へ 1 レコードで行き、戻る |
| `tests/dtls13_pending.rs` の `dtls13_gives_back_pending_client_hellos_without_another_hello` | 断片の ClientHello の最初の断片（8 つの送信元）は受け付け役が持ち、ClientHello がもう来なくても、時間（新しい断片がないまま 5 秒）を過ぎたら受信のループのタイマーが捨てる（v0.5.1。前は次の ClientHello まで記憶が残った。数は試験のための `tls::dtls13::pending_hellos`） |

## 結合テスト：データの完全性（`tests/integrity.rs`、#134）

何十 MiB の擬似乱数のデータ（1 MiB のブロックから、流れの番号とチャンクの番号で決まる位置を切り出したもの。並べ替え・重複・ずれがあればハッシュが変わる）を流し、SHA-256 を比べる。大きさは `RPROXY_TEST_INTEGRITY_MB`（既定 32。`.github/workflows/integrity.yml` が毎週 512 で動かす）。

| テスト | 確かめること |
|---|---|
| `tcp_streams_arrive_unchanged_on_every_path` | TCP の passthrough・`proxy_v2`・terminate・`upstream.tls` で、4 本の接続が同時に両方向へ流したデータが変わらずに届く |
| `a_reset_is_passed_on_as_a_reset_and_a_close_as_a_close` | 転送先のリセットはクライアントに、クライアントのリセットは転送先にリセットとして届く（正常な終わりに見えない）。片方の FIN は半分閉じとして伝わる。TLS を終端しても、転送先のリセットで TLS はきれいに終わらない |
| `udp_datagrams_arrive_unchanged_once_and_in_order` | 番号つきのデータグラム（1 バイト〜65,507 バイト）が 4 つのクライアントから、変わらずに 1 回ずつ順番どおり返る。`stats.dropped` は 0 |
| `dtls_records_arrive_unchanged_once_and_in_order` | DTLS を終端したルールでも同じ |
| `http_bodies_arrive_unchanged_on_every_protocol` | HTTP/1.1・HTTP/2・HTTP/3 のダウンロード（`Content-Length` と chunked）とアップロード（長さつきと chunked）が、4 本同時でも変わらない |
| `middlewares_keep_bodies_intact` | `compress`（gzip・br・zstd を展開すると元に戻る）、`buffering`、`retry`（1 台目が止まっていても。アップロードは冪等な PUT）で変わらない |
| `reused_backend_connections_never_mix_bodies` | 1 本の HTTP/2 の接続で 48 件を同時に、続けて 16 件を順に送り、転送先への接続を使い回しても、どの応答・リクエストも自分の本文だけを持つ |
| `websocket_streams_arrive_unchanged` | WebSocket（Upgrade）の両方向の流れが変わらない |
| `a_response_cut_off_by_the_backend_never_looks_complete` | 転送先が応答の途中で切れると、HTTP/1.1・HTTP/2・HTTP/3 のクライアントには誤り（途中で終わった）として見える（`Content-Length`・chunked・`compress` を通したもの） |
| `a_request_cut_off_by_the_client_never_reaches_the_backend_as_complete` | クライアントが本文の途中で切れる（HTTP/1.1 の `Content-Length` と chunked の切断、HTTP/2 の RST_STREAM、HTTP/3 のリセット）と、転送先には完全なリクエストとして届かない |
| `http2_backends_and_mirrors_keep_bodies_intact` | h2c の転送先（`protocol: h2c`、#233）とのダウンロード・アップロード、`mirror`（#232）を通したアップロードが、HTTP/1.1・HTTP/2・HTTP/3 のクライアントで変わらない |
| `http2_backend_cut_offs_and_route_timeouts_never_look_complete` | h2c の転送先が応答の途中で切れたとき、ルートの `timeouts.request` / `backend_request`（#227）が応答の本文の途中で過ぎたとき、どのクライアントにも誤りとして見える |

## 結合テスト：TCP のリレー（`tests/relay.rs`、#185）

`l4::relay` は向きごとのバッファを、送るデータがあるあいだだけスレッドごとのプールから借りる。貸しているバッファの数（`l4::relay::buffers_in_use`）はプロセス全体の値なので、テストは 1 つの関数にまとめている。

| テスト | 確かめること |
|---|---|
| `relay_buffers_and_half_closes` | データが通り終わった接続（平文 50 本、TLS の終端 20 本）はバッファを持たない（そのあとも使える）。転送先が読まず詰まっている接続はバッファを持ち、終わったら返す。転送先が先に FIN を送っても（平文・TLS の終端）、クライアントが先に終えても（TLS の終端）、半分閉じとして伝わり、残りの向きのデータが全部届く |

## 結合テスト：L4 の制限と帯域（`tests/limits.rs`、#165・#166）

| テスト | 確かめること |
|---|---|
| `capabilities_say_limits_and_bandwidth_run` | `features.limits`・`features.bandwidth` が true |
| `tcp_connections_are_limited_per_source_and_per_rule` | 送信元ごと・ルール全体の同時接続数を超えた TCP の接続は何も送らずに閉じる（`stats.limited`、`rproxy_rule_limited_total` の `reason`）。閉じた接続の分は空く。`PATCH` で上限を変えても開いている接続は数えたまま、`{}` で外れる。`stats.counters_since`・`rproxy_process_start_time_seconds` |
| `tcp_new_connections_are_a_rate` | 新しい接続の速さ（`new_connections`） |
| `http_rules_limit_their_connections` | `http` のルールでは TCP の接続に効く |
| `udp_sessions_and_datagrams_are_limited` | UDP のセッションの数と、送信元ごとのデータグラムの速さ（`packets`）。超えたデータグラムは捨て、セッションを作らない |
| `tcp_bandwidth_waits_and_applies_to_open_connections` | 下りの上限を `PATCH` で付けると、splice で大きな転送をしている接続も絞られ（1 MB/s）、バイトは欠けない。外すと速さが戻る |
| `tcp_upload_per_source_waits` | 送信元ごとの上りの上限で、クライアントの書き込みが待たされる |
| `http_rules_are_shaped` | `http` のルールの応答が下りの上限で絞られる |
| `udp_bandwidth_drops_over_the_rate` | UDP の下りの上限を超えたデータグラムを捨て、`stats.dropped`・`rproxy_rule_bandwidth_dropped_total` に数える（上りはそのまま） |

## 結合テスト：PROXY protocol を受け取る（`tests/proxy_protocol.rs`、#296）

接続はすべて 127.0.0.1 から来るので、`from: ["127.0.0.1/32"]` で試験が前段になり、ほかの範囲なら `from` の外の接続になる。

| テスト | 確かめること |
|---|---|
| `the_shape_validation_and_capabilities` | `features.proxy_protocol_in`、一覧の形（`required` も出す）、PATCH での置き換え・そのまま・`{}` で外す、空の `from`・`from` なし・`/0`・壊れたアドレスは `invalid`、`udp` でも作れる（#312） |
| `allow_from_judges_the_client_in_the_header` | `allow_from` はヘッダのクライアントで判定する（v1・v2）。ヘッダは転送先に流れない |
| `required_refuses_a_connection_without_a_header` | `required`（既定）ではヘッダのない接続を断り、`false` なら接続元のアドレスで通す。壊れたヘッダはどちらでも断る |
| `a_header_from_outside_from_is_refused` | `from` の外からのヘッダ（v1・v2）は断り（`conn.denied` の `reason: proxy_protocol_untrusted`）、ヘッダのない接続はそのまま通す。TLS の `sni` のルールでは遅れて届くヘッダも待って見つける |
| `proxy_v2_out_carries_the_client_of_the_header` | `source_ip: proxy_v2` はヘッダのクライアントを転送先に書く（v1 で受けて v2 で送る）。`conn.open` の `client` と `proxy_peer`。`LOCAL` は接続元のアドレス |
| `per_source_limits_count_the_client_of_the_header` | 送信元ごとの `limits` はヘッダのクライアントごとに数える（同じ前段の後ろの別のクライアントは通る） |
| `http_rules_forward_the_client_of_the_header` | `http` のルールの `X-Forwarded-For`・`X-Real-IP` と `http.access` の `client` がヘッダのクライアント、`proxy_peer` が前段 |

## 結合テスト：UDP で PROXY protocol を受け取る（`tests/proxy_protocol_udp.rs`、#312）

データグラムはすべて 127.0.0.1 から来るので、`from: ["127.0.0.1/32"]` で試験（か外側の rproxy のルール）が前段になる。変えた直後に 1 回だけ読まず、返事と数を待つ。

| テスト | 確かめること |
|---|---|
| `the_shape_validation_and_patch_in_place` | `features.proxy_protocol_in_udp`。PATCH で付けると同じソケットの次のデータグラムからヘッダを読んで外し（ルールは `running` のまま）、`required` でヘッダのないものを捨て、`{}` で外すとヘッダはまたデータ。空の `from`・`from` なし・`/0`・壊れたアドレスは `invalid`（作成・PATCH） |
| `two_hops_keep_the_client` | 外側の rproxy（`source_ip: proxy_v2`）→ 内側の rproxy（`proxy_protocol`・`source_ip: proxy_v2`）→ ヘッダを読む転送先：転送先は元のクライアントを見て、返事はヘッダなしで 2 段を通ってクライアントに届く。クライアントごとのセッション、内側の `conn.open` の `client` と `proxy_peer` |
| `allow_from_required_and_bad_headers` | `allow_from` はヘッダのクライアントで判定、`required` でヘッダのないものを捨てる（`reason: proxy_protocol`）。`required: false` でもヘッダなしは通り、v1・STREAM・途中で切れたヘッダは捨てる（`stats.denied`） |
| `a_header_from_outside_from_is_dropped` | `from` の外からのヘッダ（v1・v2）は捨て（`reason: proxy_protocol_untrusted`、`client` は前段）、ヘッダのないものは通す |
| `per_source_limits_count_the_client_of_the_header` | 送信元ごとの `limits` はヘッダのクライアントで数える。同じ前段のソケットで別のクライアントのヘッダは別のセッション |
| `sni_reads_the_name_past_the_header` | 外側の rproxy の後ろの `tls.mode: sni` のルールが、ヘッダを外して QUIC の名前を読む（本物の quinn）。同じソケットから別の名前の接続で作り直す。route の `source_ip: proxy_v2` はヘッダのクライアントと内側のアドレスを書く |
| `dtls_is_terminated_past_the_header` | `tls.mode: terminate`（DTLS）のルールで、データグラムごとにヘッダを付けるクライアントとのハンドシェイクとデータが通り、返事にはヘッダがなく、転送先（`source_ip: proxy_v2`）と `conn.open` の `client` はヘッダのクライアント、`proxy_peer` は前段 |

## 結合テスト：route ごとの `source_ip`（`tests/route_source_ip.rs`、#297）

転送先は受けたバイトを覚えるだけのソケットで、PROXY ヘッダの有無と中身、その後に ClientHello（QUIC は Initial）が続くことを見る。

| テスト | 確かめること |
|---|---|
| `a_passthrough_route_of_an_http_rule_sends_proxy_v2_and_l7_does_not` | 1 つのポートの `http` のルールで、`source_ip: proxy_v2` の passthrough の route の転送先にはクライアントのアドレスの v2 ヘッダが付き、L7 のサービスへの HTTP には付かない |
| `a_passthrough_route_passes_on_the_client_of_an_incoming_proxy_header` | `proxy_protocol`（#296）で受けた接続では、route の `proxy_v1` のヘッダがヘッダのクライアントを書く |
| `routes_of_an_sni_rule_override_the_rules_source_ip` | `sni` のルール（ルールは `proxy_v2`）で、route の `proxy`（ヘッダなし）・`proxy_v1`、書かない route と一致しない名前はルールのもの。PATCH で route の値を変えるのは `in_place`（dry run）で、次の接続から効く |
| `a_udp_sni_route_sends_proxy_v2_datagrams` | `udp` の `sni`（QUIC）で、`proxy_v2` の route のデータグラムにだけ DGRAM のヘッダが付く |
| `route_source_ip_is_validated_and_advertised` | `features.route_source_ip`。終端する route・route の `transparent`・`udp` の route の `proxy_v1` は `unsupported`、知らない値は 4xx |

## 結合テスト：v0.4 の形（`tests/v04_shapes.rs`、#215）

v0.4 の設定（docs/DESIGN-v0.4.md）の形をまとめて確かめる。v0.4.0 ではすべての項目が動く（`features` はすべて true）ので、ここに残っているのは `features` の一覧・新しいエンドポイントのスコープ・`--check-config` と起動時の引数の検証・0.3 の設定ファイルがそのまま通ることだけ。各機能が動くことは、機能ごとのテスト（`tests/api_hardening.rs`・`rulesets.rs`・`limits.rs`・`geoip.rs`・`outlier.rs`・`plan.rs`・`persist.rs`・`handoff.rs`・`self_update.rs`・`performance.rs`）で確かめる。

| テスト | 確かめること |
|---|---|
| `capabilities_list_every_v0_4_feature_as_on` | v0.4 の `features` の印がすべて true（`client_cert_auth`・`token_expiry`・`api_lockout`・`rulesets`・`labels`・`conditions`・`readyz`・`geoip`・`outlier_detection`・`limits`・`bandwidth`・`dry_run`・`persistence`・`handoff`・`self_update`、ミドルウェアの `geoip`・サービスの `outlier_detection`） |
| `upgrade_and_update_endpoints_answer`・`performance_keys_are_all_applied` | 実装した #174・performance：`handoff`・`self_update` が true、`build`、ライブラリとして組んだルーターでの `/admin/*` の答え（Unix ソケットだけの決まり、`GET /admin/update` は `mode: off`）、`features.performance` がすべての項目 |
| `new_endpoints_need_their_scopes` | 新しいエンドポイントのスコープと Unix ソケットだけの決まり |
| `check_config_validates_the_v0_4_shapes`・`a_0_3_settings_file_still_passes` | `--check-config` は v0.4 の形の誤りをエラーにする。v0.4 の設定はすべて動くので警告にならない。0.3 の設定ファイルは警告なしで通る |
| `v0_4_flags_are_checked_at_startup` | 引数・環境変数の誤り（`--tls-client-auth` に CA がない、`--tls-client-ca` に `--tls-cert` がない、`--token-warn-days 0` など）は起動を止める |

## 結合テスト：制御 API の上限（`tests/control_limits.rs`、#358）

ルート・ミドルウェアの名前（改行・引用符・空白・長すぎる名前は `400`、rproxy-gateway の形の名前と日本語は通り、`/metrics` に出る）、`PATCH` でなくなったルートの数が `stats.http`・`/metrics` から消えること、`users_file` の大きさの上限（16 MiB）、`listen_freebind`（`admin` でも `allow_freebind` でもないトークンは `POST /rules`・組の `PUT` とも `403`、rproxy-gateway の形の `allow_rulesets` のトークンの組は通り、変わらない `PUT` も通る）、組の `PUT` の本文の上限（`413 too_large`）、API が断る名前の組も戻すとき（`put_ruleset` の `limits` なし、引き継ぎと同じ道）は動くこと（DB からの復元は `tests/ruleset_persist.rs` の `stored_sets_keep_names_the_api_refuses`）、トークンの `max_rules`（組のルールも数え、組をその場で変えても数は同じ）と `max_rulesets`（`409 limit`）。プロセスの上限（`RPROXY_MAX_RULES` など）はプロセス全体の値なので単体テスト（`core::quota`）で、背景のタスクの再起動は `core::supervise`（`rproxy_task_restarts_total`）、ファイルの大きさは `net::files`、接続の上限（全体・送信元ごと・loopback）は `control::hardening`、`drain_secs` の切り詰めは `control::api`、DB に届かない削除の上限は `config::persist`、古いプロセスの drain の間の引き継ぎは `control::upgrade::handoff`、Traefik の名前の置き換えは `rproxy-traefik` の `convert` で確かめる。

## 結合テスト：制御 API の守り（`tests/api_hardening.rs`、#167）

| テスト | 確かめること |
|---|---|
| `client_certificates_authenticate_alone_or_bound_to_a_token` | main.rs と同じ TLS（`ClientCertAcceptor`）で、`optional` では証明書だけのエントリが証明書（SAN、なければ CN）で通り、スコープも効く。知らない名前・証明書なしは 401、トークンは証明書なしでも通る。証明書に結びついたトークンは、その証明書がないと 401。ほかの CA の証明書はハンドシェイクで断る。`required` では証明書のない接続を断る |
| `failing_sources_are_locked_out_over_tcp_but_not_the_unix_socket` | 窓の中の 401 が上限に達した送信元は、正しいトークンでも `429 locked_out`（`Retry-After`）。Unix ソケットの失敗は数えず、止めている間も Unix ソケットは通る。`/healthz` は止めない。`/metrics` の `rproxy_api_lockouts_total`・`rproxy_api_locked_sources`。時間が過ぎれば戻る |
| `verified_certificates_and_exempt_sources_are_not_locked_out` | 止められた送信元からでも検証済みのクライアント証明書の接続は通る、`--api-lockout-exempt` の範囲は数えも止めもしない、形の誤りは起動を止める（セキュリティレビュー M4） |
| `lockout_is_on_by_default` | 既定（オーナーの決定）で 20 回目の失敗で止まる |
| `expiring_tokens_are_reported_and_exported` | 期限の近いトークンは `token.expiring`（`days_left`）、切れたものは `token.expired`、状態が変わったときに 1 回だけ。`/metrics` の `rproxy_token_expiry_timestamp_seconds` |
| `the_binary_serves_client_certificates` | 本物のバイナリ：`client_cert` のあるトークンファイルで `--tls-client-auth` がなければ起動しない。`required` では証明書だけで `/rules` を読め、証明書のない接続は断る |
| `the_binary_reads_a_changed_token_file_without_sighup` | #253：本物のバイナリ（`RPROXY_TOKENS_CHECK_SECS=1`）が SIGHUP なしでトークンファイルを読み直す。その場の書き換えで足したトークンが通り、Secret のボリュームのような `..data` のリンクの差し替えで新しいトークンが通って消したトークンは 401。誤りのある版では今のトークンのまま、警告は 1 回。ログにトークンは出ない。`features.tokens_reload` |

## 結合テスト：再起動なしの更新（`tests/handoff.rs`、#174）

本物のバイナリを起動して、SIGUSR2 と `POST /admin/upgrade` で引き継ぐ（docs/UPGRADE.md）。

| テスト | 確かめること |
|---|---|
| `tcp_connections_survive_and_new_ones_go_to_the_new_process` | 引き継ぎの前に開いた TCP の接続（固定ルールと API のルール）は古いプロセスが最後まで運ぶ。引き継ぎの後の新しい接続は新しいプロセスのもの（`/proc` でサーバ側のソケットの持ち主を確かめる）。UDP は新しいセッションで続く。API のルール（`targets`・`allow_from`）がそのまま移る。制御 API の TCP と Unix ソケットも移る。`rproxy_process_start_time_seconds` は変わらない。古いプロセスは接続が終わると正常に終わり、統計の数は減らず、古いプロセスが待っている間に数えた分も足される（接続数とバイト数がぴったり）。2 回目の引き継ぎを Unix ソケットの `POST /admin/upgrade` で。最後に普通に止めるとソケットのファイルを消す |
| `api_rules_and_http_counters_carry_over` | `persist: true` のトークンのルールが DB を読み直さずに `origin: "api"`・`created_by`・`created_at`・`persisted` のまま戻る。`stats.http` のルートごとの数が引き継がれて、その後も増える |
| `a_failed_handoff_keeps_the_old_process` | 新しいプロセスにつなげない（引き継ぎ用のソケットのディレクトリがない）と `handoff.failed` で、古いプロセスが動き続ける。`rproxy_handoffs_total{outcome="failed"}`・`rproxy_build_info`。TCP からの `POST /admin/upgrade` は既定で 403 |
| `dtls_sessions_end_with_close_notify_on_a_handoff` | 古いプロセスが終端している DTLS のセッション（省略のルールと、非推奨の `webrtc` と書いた設定ファイルのルール。どちらも dtls13）は、引き継いだらすぐ close_notify で終わる（`reason: handed over`。前は `udp_idle` まで止まったセッションに見えた）。クライアントは同じソケットから新しいプロセスにつなぎ直せ、古いプロセスは drain の 60 秒を待たずに終わる（v0.5.1） |

## 結合テスト：引き継ぎの写しと変更（`tests/handoff_freeze.rs`、#305、v0.4.15）

プロセスの中で、メモリのストアと 2 つのレジストリ（古いプロセスと、写しから始める新しいプロセス。同じ行を見る）で確かめる。引き継ぎの途中（`handoff::set_active`）はプロセス全体のものなので、このファイルのテストは 1 つずつ動く。

| テスト | 確かめること |
|---|---|
| `changes_around_the_snapshot_are_in_it_or_refused` | 書き込みの途中の変更があるうちに引き継ぎが始まり、同じルールへの変更が写しの前後に来る：写し（`handoff::prepare`）は途中の変更を待ち、その後の変更（ルールと組）は何も変えずに `503 upgrading`。古いプロセスは写しの後に変わらず、新しいプロセスは最後に答えた変更で動き、行も同じ（`persisted: true`）。前は写しの後の変更が古いプロセスでだけ動いていた |
| `a_change_that_does_not_end_in_time_stops_the_handoff` | 待ちの上限のうちに終わらない変更（遅い書き込み）：引き継ぎをしない（`prepare` が誤り）、変更は古いプロセスで最後まで動いて `persisted: true`（前は `release` が上限で諦め、変更は古いプロセスにだけあって書けなかった） |
| `after_a_failed_handoff_the_waiting_changes_go_on` | 写しの後に引き継ぎが失敗した：止めていた間に順番を待った変更は断らずに続き、書かれる |
| `a_handoff_that_panics_lets_the_changes_go_on` | 引き継ぎのタスクが写しの後に panic した：`handoff::Running` の drop が引き継ぎの印を外して鍵を放すので、待っていた変更は止まったままにならず（503 にもならず）続いて書かれ、自動更新には引き継ぎをしなかったことが伝わる（`set_on_abort`。試しを取り下げる） |
| `invalid_rules_and_owners_carry_over` | #327・#323：戻すときに検証で落ちたルール（`api`・`dynamic`）は写しの `rules` ではなく保存されていたままの本文で渡り、新しいプロセスでも `failed`（`created_by` も）で、PATCH で直せる（ほかのトークンのものは `admin` で、#401）。作ったトークンも渡り、新しいプロセスでも作ったトークンが `dynamic` のルールを直す・消すことができ、ほかのトークンは `403 not_owner` |

## 結合テスト：SIGTERM での終わり方（`tests/shutdown.rs`、v0.4.1）

本物のバイナリに SIGTERM を送る（docs/DESIGN-v0.4.x.md の 2.、`RPROXY_SHUTDOWN_DELAY` / `_DRAIN`）。

| テスト | 確かめること |
|---|---|
| `by_default_sigterm_stops_at_once` | 既定（両方 `0s`）ではすぐ止まり、今の接続も切れる（今までと同じ）。`features.graceful_shutdown` |
| `delay_keeps_accepting_then_drain_lets_connections_end` | `delay` の間：`/readyz` は 503、`GET /rules` は答え、`POST /rules` は `503 shutting_down`、新しい TCP の接続が通る。`drain` の間：新しい TCP の接続は断られ、前からの TCP の接続・UDP のセッションは続き、新しい UDP のセッションは作られない。アイドルの HTTP/1.1 の接続は閉じ、処理中のリクエストの応答は `Connection: close`。`drain` を過ぎると残りを切って終わる（`shutdown.done` の `cut`） |
| `a_second_sigterm_stops_at_once` | `delay` の間の 2 回目の SIGTERM ですぐ止まる（`shutdown.now`） |
| `a_second_sigterm_cuts_the_drain_short` | `drain` の間の 2 回目の SIGTERM で待つのをやめ、残りの接続を切る |
| `values_out_of_range_stop_the_startup` | 1 時間を超える値は起動を止める |

## 結合テスト：証明書の API（`tests/cert_api.rs`、#240、v0.4.2）

| テスト | 確かめること |
|---|---|
| `store_use_replace_and_delete` | `PUT /certs/{name}` が 201 と `ETag`（指紋）、ファイルは 0600・ディレクトリは 0700。`{"cert": name}` のルールがその証明書で TLS を終える（owner check を通る）。`If-Match` の違いは 412、差し替え（200）で開いている接続は続き、新しい接続は新しい証明書。古い版は消える。使っている間の `DELETE` は `409 in_use`（`used_by`）、使わなくなれば 204。監査の行に名前と指紋があり、鍵はない。`features.cert_store` |
| `bad_certificates_and_names_are_refused` | 読めない PEM・鍵の不一致・期限切れ・鍵なし・知らない項目・名前の誤りは `400 invalid`（応答に鍵を出さない）、1 MiB を超える本文は 413、期限が近いものは `warnings`。保存していない名前を使うルールは `400 tls_config`、`cert` と `cert_file` の両方は誤り |
| `a_chain_in_any_order_is_stored_leaf_first` | v0.4.24：順不同の `cert`・`chain`（サーバ証明書の重複・別の CA つき）を、サーバ証明書を先頭に並べ直して保存し（指紋・`ETag` はサーバ証明書）、別の CA を `warnings` で知らせ、ハンドシェイクでその順に送る。発行者がなく別の CA だけのもの・64 を超えるものは `400 invalid`。正しい順のものは送ったとおりに保存し、`warnings` なし |
| `a_failed_rule_starts_once_its_certificate_is_stored` | 設定ファイルのルールが保存していない名前を使うと `failed`、その名前を `PUT` すると動き出す |
| `tests/cert_leftovers.rs` の `leftovers_of_a_removal_are_cleaned_at_the_next_write` | 途中で止まった削除の残骸（`.removing-*`）が、次の書き込みで消える。ストアのディレクトリはプロセス全体で、どの `PUT /certs` も残骸を消すので、ほかの試験と並べず別のバイナリにしてある（同じバイナリだと、ほかの試験の書き込みが先に消して `fs::write` が NotFound で落ちた） |
| `scopes_and_allow_certs` | `certs:read` / `certs:write` のスコープ、`allow_certs` の外の名前は `PUT`・ルールでの使用とも 403、`GET /certs` は `allow_certs` の内だけ |
| `rule_files_may_not_reach_the_store` | #319：API のルールのファイルがストアの下（そのもの・シンボリックリンク・`..`・後で保存される名前）なら `403 protected_file`（`dry_run`・PATCH・組の PUT・サービスの `ca_file` も）、トークンのファイルも同じ。ほかの場所はよい。`allow_certs` のトークンはファイルを書けず `403 file_not_allowed`（`{"cert"}` はよい）。設定ファイルのルールはストアのファイルで動く。戻したルールは動いて `rule.protected_file`（パスなし）、宛先だけの PATCH は 403。`PUT /rulesets` の断りは監査に残る。`features.protected_files` |
| `key_files_keep_to_their_owner` | #323：ほかのトークンのルールが指す鍵（そのもの・ハードリンク・シンボリックリンク・`..`、dry run）は `409 file_in_use`（誤りの文に相手のことを出さない）。同じ証明書と鍵の写しは通る。同じトークン・`admin` は通る。自分のルールに足す PATCH は断り、持ち主の宛先だけの PATCH は通る（ほかのトークンの PATCH は `403 not_owner`、#401）。ほかのトークンの組・設定ファイル・作ったトークンの分からない戻したルールの鍵も断り、組の持ち主の PUT は通る。前からの共有は動かして `rule.shared_file`（パスなし） |

## 結合テスト：ルールの組の保存（`tests/ruleset_persist.rs`、#241、v0.4.2）

| テスト | 確かめること |
|---|---|
| `persist_tokens_store_their_sets` | `persist: true` のトークンの組は 1 行（`generation`・`etag`・持ち主・ルール）で保存され、応答・`GET /rulesets`・`GET /rulesets/{name}` に `persisted`。dry run と `persist` のないトークンの組は書かない。保存した組は `admin` が変えても行が変わる（持ち主はそのまま）。書けなければ `persisted: false`。`DELETE` で行が消える。`features.ruleset_persistence` |
| `a_set_draining_holds_up_neither_other_sets_nor_the_release` | `DELETE /rulesets/a?drain_secs` の drain の間：ほかの組の `PUT` は待たずに `persisted: true` で書かれ、引き継ぎの `release` もすぐ終わる |
| `stored_sets_are_restored` | 保存した組が `generation`・`etag`・持ち主ごと戻る。先に戻したルールとキーが重なるルールだけ外して、残りを当てる。持ち主が戻るので、ほかのトークンは変えられない |
| `two_puts_of_the_same_generation_leave_the_row_of_the_set_that_runs` | 同じ `generation` の `PUT` が 2 つ重なる（先に組を変えた方が行を列に入れる前に止まり、その間に後の方が最後まで動く、#306）：行は動いている組（後の方）と同じで `persisted: true`。組の中身は行を列に入れるのと同じ `order` の中で読む |
| `the_check_writing_a_set_again_does_not_undo_a_put` | 書けなかった組を照合が書き直す途中で、同じ `generation` の `PUT` が最後まで動く（#306）：照合は列に入れるときの組を書くので、行は `PUT` の中身のまま、`persisted: true` |
| `sets_survive_a_restart_with_mariadb` | 本物のバイナリと MariaDB（`RPROXY_TEST_DATABASE_URL`）：テーブルがなくても起動し `persisted: false`。保存 → 再起動で戻る。ほかのノードの行は戻さない。新しい `generation` の行を古い `PUT` で書き換えない。`DELETE` で行が消える |

## 結合テスト：global の設定の API（`tests/global_api.rs`、#342、v0.4.19）

| テスト | 確かめること |
|---|---|
| `the_api_sets_what_the_file_leaves_out_and_the_next_request_takes_it` | `admin` だけ。ファイルの項目は `409 static`（`items`）、`restart` の項目は `409 restart_only`、`trusted_proxies`・`access_log`・`crowdsec` は TCP から `403`（dry run も）、誤りは `400`、`/etc/profile.d`・`/proc` のアクセスログは `403 protected_file`。`trusted_proxies` の dry run は何も変えず、本当の変更は次のリクエストから `X-Forwarded-For` を信じる。`[]` は値、`null` で既定に戻る。`access_log` は次の行からファイルへ |
| `udp_sessions_and_http_timeouts_change_for_the_next_session_and_connection` | TCP から：`udp_max_sessions: 1` で次の新しいセッションを断り、消すと通る。`cache_max_memory`（#349）は `live` で効き、消すと既定（512 MiB）に戻る。`http.timeouts.first_byte: 1s` は新しい接続を 1 秒で閉じ、消すと既定に戻る |
| `crowdsec_through_the_unix_socket_swaps_only_a_synced_bouncer` | Unix ソケットから `crowdsec` を入れると、LAPI から取ってから効き（判定がある）、それを使うルールが作れる。答えない LAPI への変更は待ってから `502 crowdsec_unavailable` で、今の bouncer のまま。使うルールがあると消せない（`409 in_use`）。API で入れたキーのファイルはルールから指せない |
| `clearing_crowdsec_never_crosses_a_rule_that_needs_it` | `crowdsec` を消す PATCH と、それを使うルールの作成を同時に 10 回：`crowdsec` がないのに動いているルールはない（ルールの鍵の下の `crowdsec_gate` を外すと落ちる） |
| `stored_restored_and_written_again` | メモリのストア：新しい版が書いた知らない項目を残して書き戻す、応答の前に行を書く（`persisted: true`、`spec_version` 1）。書けなければ効かせたまま `persisted: false`、引き継ぎの `pending` に入り、照合が書き直す。再起動のときに戻すと効き、ファイルの項目は `shadowed`（`config.global_shadowed`） |
| `a_change_waits_for_the_stored_values` | 起動で行を読めなかったとき：`PATCH` は `503 not_loaded`、`loaded: false`、行を書かない。照合が読んで効かせた後の `PATCH` は、行のほかの項目を残す |
| `a_live_upgrade_hands_the_values_over` | 引き継ぎの状態の `global` で、新しいプロセスがルールより先に同じ値を効かせる（書いた人・`persisted` も） |
| `a_reload_that_brings_the_item_into_the_file_wins` | 読み直しでファイルに現れた項目はファイルが勝ち（`restart_needed` には出ない）、API の値は `shadowed`、API では変えられない（`409 static`）。live の項目の誤りでも、ルールの誤りでも、読み直しは何も変えない。ファイルから消えれば API の値に戻る |
| `a_reload_keeps_the_crowdsec_rules_need` | 読み直し：新しい `crowdsec` は LAPI から取ってから効く。答えない LAPI・`appsec` を使うルールがあるのに `appsec_url` なし・ファイルから消す、はどれも今のものを残す（`kept`、ほかの PATCH でも残り、引き継ぎの状態にも）。使うルールがなくなった後の読み直しで外す |
| `a_patch_during_a_reload_is_not_undone` | 読み直しが答えない LAPI を待つあいだの `PATCH` は読み直しの後に回り、効いている値と `GET` が合う（読み直しが順番を放すと落ちる） |
| `rules_waiting_for_crowdsec_start_once_it_is_read` | 起動で行を読めず、`crowdsec` がなくて起動できなかったルールが、照合が行を読んで `crowdsec` が効いたときに動く |
| `a_patch_starts_the_rules_waiting_for_crowdsec` | `crowdsec` がなくて起動できなかったルール（ルールの `crowdsec`・ミドルウェア・ミドルウェアの `appsec`）が、`appsec_url` つきの `crowdsec` を入れる PATCH の後に動く（誤りの理由で探す、`turn` を放してから動かし直す、#347） |
| `a_rule_waiting_for_crowdsec_is_retried_until_its_target_resolves` | `crowdsec` が効いたときに転送先の名前をまだ引けないルールは、ほかの名前を引けないルールと同じく裏で試し直し、引けたら動く（#347） |
| `global_in_a_later_file_of_a_directory_is_the_file_s` | `RPROXY_CONFIG` がディレクトリで、`global` が 2 つ目のファイルにあっても、その項目はファイルのもの（`409 static`） |
| `geoip_through_the_api_is_swapped_for_the_next_connection` | `geoip`（#345）：TCP から `403`、`RPROXY_API_GEOIP_DIR` の外・リンク・`.` で始まる名前・`..`・`/dev/zero`・`/proc/self/environ`・トークンファイルは `403 protected_file`、相対パスと mmdb でないファイルは `400`。入れると次の接続から国で判定し、国のリストを使うルールがあると `country_db` を外す・`geoip` を消すのは `409 in_use`（dry run も）、`asn_db` がないと ASN のリストのルールは作れない。新しい版のデータベースに替えると次の接続から。ルールがなくなれば消せる。場所の外を指す保存した値は効かせず `error` |
| `a_reload_swaps_geoip_and_keeps_what_rules_need` | 読み直しで `geoip` が入り（`restart_needed` に出ない）、API では `409 static`。mmdb でないデータベースは読み直しを断り何も変えない。API のルールが使う `country_db` をファイルが外すと前のものを残し（`kept`・`source: file`、引き継ぎの状態にも、ほかの PATCH でも残る）、ルールがなくなった後の読み直しでファイルのものに替わる |
| `a_reload_swaps_acme_and_keeps_the_resolvers_rules_use` | `acme`（#345）：読み直しで入り（`restart_needed` に出ない）、API では `409 static`、ファイルのものは形だけの表示。API のルールが使う resolver をファイルが消すと前のものを残し（`kept`・`source: file`・引き継ぎの状態にも）、誤りのある `acme` は読み直しを断る。ルールがなくなった後の読み直しでファイルのものに替わり、ファイルから消えればなくなる |
| `acme_through_the_api_moves_storage_and_keeps_the_old_one_protected` | `acme`（#345）：`acme` がなくて起動できなかったルールが PATCH で動く、`storage` を変えると証明書が写り（仮の証明書にならず `valid` のまま）、前の `storage` の鍵はルールを書くだけのトークンから指せない（`acme` を消した後も、#319） |
| `rules_waiting_for_geoip_start_once_it_is_in_force` | 起動で行を読めず `geoip` がなくて起動できなかったルール（国・ASN のリスト）が、照合が行を読んだとき（国）・`asn_db` を入れる PATCH の後（ASN）に動く（#345） |

## 結合テスト：performance（`tests/performance.rs`、#194・#184）

本物のバイナリを起動して、`global.performance` の効き目を外から確かめる。

| テスト | 確かめること |
|---|---|
| `the_settings_file_sets_workers_shards_and_pinning` | 設定ファイルが環境変数より先：ワーカーのスレッド（`rproxy-wrk-*`）の数、ワーカー i が一覧の i 番目の CPU に固定（`/proc/<pid>/task/*/status` の `Cpus_allowed_list`）、`udp_shards: auto` でポートのソケットがワーカーの数（`/proc/net/udp`）、`splice` の項目ごとの上書き、`performance` の行の `sources` |
| `the_environment_applies_without_the_file` | 設定ファイルに `global.performance` がなければ `RPROXY_WORKERS`・`RPROXY_UDP_SHARDS=auto`・`RPROXY_SPLICE=0` が効く。何もなければ既定（UDP のソケット 1 本、固定なし） |
| `cpus_that_do_not_exist_are_left_out` | 存在しない CPU は除いて `degraded`、ワーカーは使える CPU の数 |

## 結合テスト：カーネルでの転送（`tests/kernel_offload.rs`、#260）

本物のバイナリで、`global.performance.xdp` の起動時の試験と `--check-kernel` を確かめる。速い道が使えるかはマシン（権限・カーネル）しだいなので、どちらの場合も結果の出し方が揃っていることを見る。

| テスト | 確かめること |
|---|---|
| `nothing_requested_probes_nothing` | 何も求めなければ試さない（`performance.probe` の行なし）、`GET /capabilities` の `performance` はすべて `requested: off` |
| `requested_fast_paths_are_probed_and_fall_back_with_a_reason` | 求めた機能ごとに `performance.probe` の行、`GET /capabilities` と同じ `active`。使えなければ `reason` と `degraded`（`part`） |
| `fallback_false_stops_startup_when_the_fast_path_is_not_usable` | `fallback: false` で使えなければ起動を止める |
| `mistakes_in_the_settings_stop_startup_and_the_check` | `RPROXY_XDP_*` と設定ファイルの値の誤りで起動と `--check-kernel` が止まる |
| `check_kernel_tests_every_fast_path_and_prints_a_table` | `--check-kernel` がすべての速い道の行とホストの情報を出す。終わりの状態が求めたものの結果と合う、JSON も同じ |

### offload-verify（テストだけの常時の照合、#260）

cargo の機能 `offload-verify`（既定で無効、リリースのビルドには入らない。既定のビルドにはこのコードがない）。速い道ごとに、動いている間と終わりに量・止まり・閉じ方を照合し、合わなければ `error` の `offload.verify`（数字つき、標準エラーにも）と `/metrics` の `rproxy_offload_verify_failures_total`（このビルドだけ）。テストは 0 でなければ失敗する（`common::assert_offload_verified`、tests/integrity.rs の TCP・UDP の終わり）。データの中身は tests/integrity.rs が端から端まで比べる。止まりとみなす時間は `RPROXY_OFFLOAD_VERIFY_STALL_SECS`（既定 5 秒）。`RPROXY_XDP_MODE` があると、テストの中の rproxy も起動時の試験を通して速い道を使う（`common::offload_from_env`。`RPROXY_TEST_REQUIRE_OFFLOAD` で使えないことを失敗にする）。sockmap の試み（docs/PERFORMANCE.md）では、これが 4 つのカーネルの癖とバックログの詰まりを見つけた。

## DPDK のデータプレーン（`dpdk.yml`、#261）

cargo の機能 `dpdk` のビルドだけのもの（既定の CI の `cargo test` には入らない）。`.github/workflows/dpdk.yml` が `crates/`・`src/l4/dpdk.rs` などを変えた PR で動かす（必須のチェックではない）。正しさだけを確かめる（速さは実機で、docs/PERFORMANCE.md）。

| もの | 確かめること |
|---|---|
| `crates/rproxy-dpdk` の単体テスト（DPDK なし。`cargo test -p rproxy-dpdk`） | フレームの解析・書き換え（チェックサムの差分の更新が一から計算したものと同じ、断片・壊れたヘッダ）、ARP・ping への返事、NAT のセッション（両向き・別のアドレスからの返事を捨てる・アイドル・ルールの止め方・ゲートウェイ・宛先の切り替え・2,000 クライアント）、起動時の確かめの筋書き（壊れたものを見つける） |
| `crates/rproxy-dpdk/tests/ring.rs`（DPDK あり、root なし、`--no-huge`） | 起動時の確かめを `net_ring` のループバックのポートに本物の mbuf で通す。lcore のループ（`io::run`）を `net_memif` の組の片側で動かし、もう片側から 500 個のデータグラムを往復させて比べる |
| `scripts/test-dpdk.sh`（sudo、ヒュージページ） | 本物の `rproxy-api` を `net_tap` と `net_af_packet`（veth）の 2 つのポートで起動し、カーネルの UDP のソケットと往復（クライアント 20 個 × 70 個、0〜1472 バイト、ポートをまたぐルール、ポートの範囲）、ping、`GET /capabilities` の `performance.dpdk`、`--check-kernel`、使えないときの `fallback: true`（degraded）・`false`（起動しない）、宛先の `max_connections`（#341。2 つ目のクライアントを `target_full` で捨てる） |

手元では `sudo apt install libdpdk-dev` のあと `cargo test -p rproxy-dpdk --features ffi` と `cargo build --features dpdk && sudo scripts/test-dpdk.sh`。

## 結合テスト：自動更新（`tests/self_update.rs`、#174）

HTTPS のミラー（テストの中の小さなサーバ。バイナリは GitHub と同じくリダイレクトで渡す）に、このバイナリを次のパッチの番号で署名して置く。

| テスト | 確かめること |
|---|---|
| `a_signed_patch_is_swapped_in_and_a_forged_one_refused` | 署名つきの索引（番号が飛んでいて、ほかのマイナーも並ぶ）から新しいパッチを選び、`POST /admin/update` で取って確かめ、引き継ぎで入れ替える（新しいプロセスはキャッシュのバイナリ）。`RPROXY_UPDATE_HEALTHY` の後によい版になる。署名がバイナリと合わないパッチは断り（`GET /admin/update` の `error`）、キャッシュにも入れない |
| `launch_runs_the_newest_patch_follows_upgrades_and_rolls_back` | `rproxy-api launch` が最新のパッチを選んで起動する（trial）。SIGUSR2 を渡して引き継ぎの後の主プロセスを追う。trial の版が落ちたら悪い版にしてイメージの版で起動し直す。SIGTERM でサーバと一緒に終わる |
| `a_trial_stopped_by_a_signal_is_not_bad_and_bad_marks_can_be_cleared` | 試している版を起動役への SIGTERM で止めても悪い版にしない（`trial` は消える）。`rproxy-api update-clear-bad --version` で悪い版の印を外せる（セキュリティレビュー M1） |
| `a_trial_killed_three_times_is_bad` | 試している版が SIGKILL で止まる：コンテナごと（起動役も）と、サーバだけ（コンテナのメモリの上限の OOM killer はいちばん大きいサーバを選ぶ）。どちらも `update.interrupted` で数え（サーバだけのときは起動役がその場で起動し直す）、3 回目で悪い版にしてイメージの版を起動する（セキュリティレビュー M1） |
| `signatures_of_the_minisign_tool_verify` | minisign の道具で作った鍵と署名（既定の事前ハッシュの形と古い形）を確かめられる |

## 結合テスト：壊れたもの・攻撃的なものを流す（`tests/hostile.rs`）

本物のバイナリを自分のプロセスグループで起動し、不正な入力を送る 16 本と正規のクライアント 2 本を同時に動かす（1 回 `RPROXY_TEST_HOSTILE_SECS` 秒、既定 2。2 回、メモリがまだ増えていれば 6 回まで繰り返す）。乱数のシードを表示し、`RPROXY_TEST_HOSTILE_SEED` で同じ入力を再現でき、`RPROXY_TEST_HOSTILE_ONLY=名前,…` で入力の種類を絞れる。毎回確かめること：正規のやり取りがバイト単位で一致する、プロセスが生きていて `GET /rules` が答えすべてのルールが running、負荷を止めた後に接続数が 0 に戻り `/proc/<pid>/fd` の数とスレッドの数が基準から余裕の範囲に戻る、RSS が回を重ねても増え続けない（回の後の RSS はそのときに使っている量ではなく、その回の山の分をアロケータが持っているもので、山はその回が使えた CPU で変わる。全部の試験を並べて動かすと 1 回目が CPU を取れずに低く、2 回目との差がリークに見えた（#328）。最初の数回で山がもう足さない所まで上がって止まるので、前の回より 8 MiB（か 16 分の 1）以上増えた回が 6 回目まで続いたら失敗）、ログに panicked・fatal・`rule.failed` がない。長く回すときは CI の Repeat ワークフローで（上の「CI の実行環境」）。

| テスト | 流すもの |
|---|---|
| `tcp_survives_hostile_traffic` | でたらめなバイト列、すぐ閉じる、つなぐだけで送らない、ゆっくり送る、大きな 1 回の書き込み |
| `tls_survives_hostile_traffic` | sni・terminate・passthrough の route 付きの terminate に、壊れた・途中で切れた・細切れの ClientHello、不正な SNI |
| `http_survives_hostile_traffic` | 不正なメソッド・Host なし・大きすぎる・多すぎるヘッダ・壊れた chunked、Content-Length と Transfer-Encoding の食い違い（後ろに続けた要求が転送先に届かないこと）、CR / LF を混ぜたヘッダ、続けて送るゴミ、HTTP/2 の前置きのゴミ |
| `starttls_survives_hostile_traffic` | smtp・imap・pop3 に、STARTTLS の前・代わりのゴミ、TLS の前に混ぜたコマンド（メールサーバに届かないこと） |
| `udp_survives_hostile_traffic` | 平文・QUIC と DTLS の sni・DTLS の terminate に、でたらめな・大きすぎるデータグラム、多くの送信元ポートから、DTLS・QUIC のふりをしたゴミ、途中で切れた・壊れた・繰り返し送る QUIC の Initial と DTLS の ClientHello |

受け取る PROXY protocol（#296・#312）はここでは流さない（ヘッダの解析はファジングの `proxy_header_in`、動きは `tests/proxy_protocol.rs`・`tests/proxy_protocol_udp.rs`）。

## 結合テスト：異常終了（`tests/crash.rs`）

本物のバイナリを SIGKILL（OOM killer・`kill -9` と同じ）で止め、同じファイルで起動し直す（systemd・起動役の再起動と同じ）。kill の時刻はでたらめに変え、各試験を `RPROXY_TEST_CRASH_ROUNDS` 回（既定 3）繰り返す。多く回すのは手動の Crash ワークフロー（`gh workflow run crash.yml -f rounds=50`）。プロセスは自分のプロセスグループで動かし、引き継ぎの新しいプロセスもまとめて止める（systemd の `KillMode=control-group`・コンテナの終わりと同じ）。

| テスト | 確かめること |
|---|---|
| `stored_certificates_survive_kills_during_writes` | `PUT` / `DELETE /certs` を 4 本で続けている間に kill。起動し直すと、保存した証明書はどれも送ったもののどれかで、鍵と組になって読める（ディスクの `current/` を直接確かめる）。`GET /certs` とディスクが一致し、`remove` が脇に置いたもの（`.removing-*`）は残らない。その証明書を使うルールは送った証明書で動く |
| `leftovers_of_a_killed_process_do_not_stop_the_startup` | kill されたプロセスが残すもの（制御 API の Unix ソケット・引き継ぎのソケットのファイル、証明書のストアの一時ファイル・`current.tmp`・`current` のない名前・`.removing-*`）があっても起動し、Unix ソケットで答え、引き継ぎもできる |
| `a_kill_under_traffic_comes_back_with_the_same_rules` | TCP・UDP・HTTP を流している間に kill。起動し直すと `/readyz` が最初に 200 を返したときにはルールがすべてそろっていて（`GET /rules` が kill の前と同じ。数・`started_at` を除く）、流れ、数は 0 から（`counters_since` が起動の時刻） |
| `kills_during_a_live_upgrade_leave_a_service_that_starts_again` | 引き継ぎ（SIGUSR2）の途中（すぐ・`handoff.start`・`handoff.received`・`handoff.sent`・`restore.start`・`handoff.ready` の直後）に古いプロセス・新しいプロセス・両方を kill。準備の前に新しいプロセスが死んだら古いプロセスが変更も含めて動き続け、古いプロセスだけが死んだら新しいプロセスは引き継ぐか自分で終わる（止まったままにならない）。どの場合も起動し直すと、ルール・制御 API（TCP と Unix ソケット）が戻る |
| `stored_rules_survive_kills_with_mariadb` | `persist: true` のトークンでルールの作成・変更・削除を 6 本で続けている間に kill。起動し直すと、各ルールは最後に答えた変更のとおりか、kill のときに送っていた変更のとおり（`origin: api`・`persisted: true`）で、`rproxy_rules` の行とも一致する |
| `a_write_still_running_at_the_kill_is_read_after_it_is_done` | kill のときに送っていた書き込み（作成・削除）が MariaDB でまだ動いている（テストが行のロックで止める。CI では遅い確定で起きた）。起動し直したプロセスはノードのロックを待ってから行を読む（その間は ready にならない）。確定していない書き込みは接続と一緒に取り消されるので、作成は行もルールもなく、削除は両方残る（行とルールが食い違わない）。書き込みの時間を超えて止めた削除は、ロック待ちの時間切れで取り消され、新しいプロセスはロックを取れる（`restore.wait` なし） |
| `a_held_node_lock_holds_up_the_start_only_for_its_bound` | ノードのロックを、生きている rproxy より長く何もしていない接続が持ったまま：起動は `STARTUP_WAIT`（8 秒）だけ待ち、`restore.wait`（持ち主の `host`）を出して、読める行を復元する |
| `the_periodic_check_makes_the_running_rules_what_the_rows_say` | 定期の照合（`RPROXY_PERSIST_CHECK_SECS=1`）：DB に直接足した行のルールが動き、書き換えた行でルールが置き換わり、消した行のルールが消える（`persist.reconcile`） |
| `the_periodic_check_does_not_undo_a_change_under_way` | 書き込みが行のロックで止まっている PATCH（失敗して `persisted: false`）：その間に照合は古い行へ戻さず、終わった後に照合が動いているルールを書き直す |
| `a_second_process_with_the_same_node_name_does_not_start` | 同じ `node` の名前の 2 つ目のプロセス：ロックを取り上げず、`DUPLICATE_STARTUP_WAIT`（40 秒）まで待って、持ち主が文を送り続けている（生きている）ので `persist.duplicate_node`（error、`phase: startup`、持ち主の `host`）と `fatal`（`--node-name`・`RPROXY_NODE_NAME`）を出して 0 以外で終わる（ready にならず、固定ルールの待ち受けも開かない）。1 つ目はロックを持ったまま書ける |
| `a_duplicate_started_while_the_database_was_down_does_not_take_the_lock` | DB に届かないあいだに起動した同じ名前の 2 つ目のプロセス（テストの中継を後から開く）：ロックを取り上げず、書き込みはすぐに `persisted: false`、`DUPLICATE_AFTER` の後に `persist.duplicate_node` を出す。1 つ目はロックを持ったまま書ける |
| `a_process_with_the_same_node_name_that_restores_for_long_is_seen_live` | 同じ名前の 1 つ目のプロセスがロックを取った後、復元（UI のルールの読み込みをテストの中継で止める）に `LIVE_IDLE` より長くかかる（#307）：ロックを取った直後から ping するので、2 つ目は生きているとみて `persist.duplicate_node` で起動をやめる（前は残った接続とみなして起動し、1 つ目の接続は `wait_timeout` で切られていた）。1 つ目は復元を終えてロックを持ち続ける |
| `a_connection_opened_again_takes_the_lock_again` | 接続が切れた（MariaDB で KILL）後、ping が開き直した接続でロックを取り直す（書き込みを待たない） |
| `a_live_upgrade_carries_what_was_not_written` | 古いプロセスで書けなかった変更（行のロックで止めた PATCH、`persisted: false`）のまま引き継ぐ：新しいプロセスはルールを変えたまま動かし、照合で古い行に戻さず、行を書き直す |
| `without_the_database_a_change_answers_at_once` | DB に届かない：変更はすぐに `persisted: false` で答える |
| `after_a_live_upgrade_the_new_process_holds_the_node_lock` | 引き継ぎ（SIGUSR2）の後、drain している古いプロセスはノードのロックを放し、新しいプロセスの書き込みがロックを持つ。新しいプロセスは同じ名前のプロセスとみなさない（`persist.duplicate_node`・`fatal` なし） |
| `stored_rule_sets_survive_kills_with_mariadb` | `persist: true` のトークンでルールの組を世代を上げながら `PUT` し続けている間に kill。起動し直すと、組は最後に答えた世代か kill のときに送っていた世代で、その世代のルールがちょうどそろう |

## 結合テスト：変更前の差分（`tests/plan.rs`、#169）

| テスト | 確かめること |
|---|---|
| `dry_runs_of_the_rule_endpoints_change_nothing` | `POST` / `PATCH` / `DELETE` の `dry_run` は `action`・`change`・`before`（表示）・`after`（形）・`diff` を返し、何も作らない・変えない・消さない（待ち受けも開かない）。誤りは実際の操作と同じ答え（`invalid`・`tls_config`（証明書を読む）・`already_exists`・`unsupported`・`not_found`・`static`）。名前は解決しない |
| `rule_set_dry_runs_change_nothing` | `PUT /rulesets/{name}?dry_run=true` が組の確かめをして、ルールごとの `action`・`change`（変わらない・接続を切らない変更（`diff`）・作り直し・削除・作成）と、なるはずの etag を返し、組もルールも変えない。古い `generation` は実際と同じく断る |
| `dry_runs_need_the_same_permissions` | `allow_listen_ports` とスコープは dry run にも効く |
| `config_plan_compares_with_the_static_rules` | `POST /config/plan` が固定ルールとの違い（作成・接続を切らない変更・作り直し・削除・変わらない数）、`restart_needed`、API のルールが持つアドレスの警告（`failed`）を返し、何も変えない。誤りは `400` と `errors` |
| `config_reload_dry_run_reads_the_file_and_applies_nothing` | `POST /config/reload?dry_run=true` はファイルを読んで差分を返すだけ。誤りは `400`。そのあとの本当の reload は反映する |
| `check_config_diff_asks_the_running_rproxy` | 本物のバイナリを Unix ソケットで動かし、`--check-config --diff` が差分を出す（`text`・`json`、既定の問い合わせ先 `RPROXY_API_SOCKET`、`--diff-token-file`）。トークンなし（401）・つながらない・`--diff-api` の誤り・設定の誤りは 1 |

## 結合テスト：API で作ったルールの保存（`tests/persist.rs`、#144）

| テスト | 確かめること |
|---|---|
| `persist_tokens_store_their_rules` | `persist: true` のトークンのルールは `origin: "api"`・`persisted`・`created_by`・`created_at` で行が書かれる（メモリのストア）。保存しないトークンのルールは `dynamic` のまま。ほかのトークンは直せず（`403 not_owner`、#401）、`api` のルールの変更は直せるトークン（`admin` も）なら書き、作った人は残る。書けなければ `persisted: false` で動き続ける。削除で行も消える。dry run は書かない |
| `without_a_database_nothing_is_stored` | `RPROXY_DATABASE_URL` がなければ `api` だが `persisted: false` |
| `restored_rows_are_api_rules` | 復元した行は `api` のルール（`persisted: true`、保存した `created_at`）。同じキーは UI の行が先 |
| `a_change_whose_client_went_away_is_still_written` | 応答の前にクライアントが切れた `POST`（書き込みを遅くしたメモリのストア）：変更は最後まで進み、行が書かれて `persisted: true`。書き込みの途中の照合はルールを消さない |
| `a_delete_with_drain_spares_a_new_rule_with_the_key` | `DELETE ?drain_secs` の drain の間に同じキーの `POST`：`POST` は drain を待たず、古いルールの行の削除が先なので、新しいルールの行と `persisted: true` が残る |
| `release_does_not_wait_for_a_drain` | drain を待つ削除の途中でも、引き継ぎの `release` はすぐにロックを放す（行の削除は drain の前に済む） |
| `rules_survive_a_restart_with_mariadb` | MariaDB（`RPROXY_TEST_DATABASE_URL`）と本物のバイナリ：作ったルールが `rproxy_rules` に書かれ（変更も）、再起動で `api` として戻る。UI の行と同じキーは UI のもの（`restore.conflict`）、ほかの `node` の行は戻らない。削除で行も消える |
| `global_values_survive_a_restart_with_mariadb` | #342：本物のバイナリと MariaDB：`PATCH /config/global` は `rproxy_global` がなくても効き `persisted: false`、テーブルを作れば応答の前に 1 行書く（`persisted: true`）。再起動でルールより先に戻る（`restore.global`）。読めない形の行（`[1]`）では `loaded: false`・`PATCH` は `503`、行は書き換えない |
| `overlays_survive_a_restart_with_mariadb` | #397：本物のバイナリと MariaDB：固定ルールに重ねる分は `rproxy_rule_overlays` がなくても効き `persisted: false`、テーブルを作れば応答の前に 1 行書く（`persist: true` のトークン）。`persist: false` のトークンのものはメモリだけで行がなく、再起動で消える。再起動で設定ファイルのルールの後に戻り（`restore.overlays`）、`DELETE` で行も消える |
| `rows_that_do_not_validate_are_failed_rules` | #327（メモリのストア）：検証に通らない行は `GET /rules` に `failed`（理由・保存した本文・`created_by`・`conditions` の `Invalid`）、同じキーの `POST` は `409`、直らない PATCH は `400`、直す PATCH（dry run も）で動き行を書く、`DELETE` で行ごと消える。照合は新しい行を `failed` で出し、変われば動かし、なくなれば消す |
| `invalid_rules_keep_their_files_and_count` | #327・#323：検証で落ちたルールの鍵はほかのトークンが指せず（`409 file_in_use`）、持ち主の直す PATCH は前からの共有があっても通る。組が入れなかったキーのものは残り、組の `PUT` はそのキーを `409`（`already_exists`）で断る。組が取ったキーの行の `created_by` は忘れる。`/metrics` の `failed` と `rproxy_rule_up 0`。戻す組のルールが同じキーなら組が勝つ。消すと持ち主を忘れ、同じ行が戻れば `failed` で出し直す |
| `rows_that_do_not_validate_with_mariadb` | #327（MariaDB と本物のバイナリ）：`rproxy_rules` と `forward_rules` の検証に通らない行が `failed`。PATCH で直した行は書き直され再起動の後も動く、`forward_rules` のものは `DELETE` で消え、次の起動でまた出る |
| `a_blank_node_name_stops_the_startup` | 空白だけの `RPROXY_NODE_NAME` は設定のエラー |
## 結合テスト：ルールの組・ラベル・状態・readiness（`tests/rulesets.rs`、#28）

Kubernetes のコントローラ（`max3584/rproxy-gateway`）が使う口。

| テスト | 確かめること |
|---|---|
| `capabilities_turn_the_controller_features_on` | `features` の `rulesets`・`labels`・`conditions`・`readyz` が true |
| `a_set_is_applied_as_a_whole_with_minimal_disruption` | `/` を含む名前の組を作る（`ETag` ヘッダ、`GET /rules` の `ruleset`・`labels`・`conditions`、`GET /rulesets`）。同じ本文はすべて `none` で etag も同じ。宛先だけの違いは `in_place` で、前からの接続は切れずに新しい接続が新しい宛先へ。`source_ip` の違いは `recreate`。外したルールは `delete`。`DELETE /rulesets/{name}` で全部止まる |
| `sets_refuse_stale_writes_and_do_not_take_other_rules` | `If-Match` の食い違い・まだない組への `If-Match`（412）、古い `generation`（409 `stale_generation`）、引用符なし・リスト・`W/` の `If-Match`。組のルールの個別の PATCH / DELETE は `409 owned`、ほかの組は `owned`、POST のルールは `already_exists`（何も作らない）。不正なルールが 1 つあれば何も変えず、`errors` にすべての問題。本文の中の重なり。`dry_run` は消えるルールを答えて何も変えない（詳しくは tests/plan.rs）。名前の誤り |
| `a_rule_that_cannot_bind_fails_alone` | 使用中のポートのルールだけ `failed`（`Programmed` が `False`・`BindFailed`、`BackendsHealthy` が `Unknown`、読み直しても `last_transition` は同じ）、残りは動く。ポートが空いてから同じ本文を PUT すると作り直して動く |
| `conditions_report_targets_that_are_down` | 宛先がすべて down のルールは `BackendsHealthy` が `False`・`AllTargetsDown`（組でないルールにも `conditions`） |
| `labels_are_kept_replaced_and_exported` | `labels` の表示、`/metrics` の `rproxy_rule_labels`、PATCH で丸ごと置き換え・省けばそのまま・`{}` で外す、誤ったキーは `invalid` |
| `readyz_follows_the_startup_and_the_shutdown` | トークンなしで `starting`（503）→ ready（200）→ `draining`（503。ready に戻らない） |
| `sets_need_rules_write_within_the_allowed_ports` | `rules:read` のトークンは読めるが PUT / DELETE は 403、`allow_listen_ports` の外のルールは 403、`updated_by` はトークンの名前 |
| `sets_belong_to_their_token_and_old_ports_are_checked` | 組は作ったトークンのもの（ほかのトークンは大きな `generation` でも `403`、`admin` は変えられて `owner` は残る）、`allow_rulesets` の外の名前は `403`、2^53 を超える `generation` は `400`、変える前の待ち受けの範囲が `allow_listen_ports` の外なら `403`（セキュリティレビュー M2・M3） |

起動した rproxy が復元の後に `GET /readyz` で 200 を返すことは `tests/startup.rs` の `readyz_answers_once_started`。

## 結合テスト：GeoIP（`tests/geoip.rs`、#168）

mmdb はテストが作る（`tests/common/mmdb.rs`：IPv6 の木（IPv4 は ::/96）、32 ビットのレコード、文字列と整数の map だけの小さな書き手。MaxMind のデータベースは使わない・置かない）。loopback の送信元で国を分ける：127.0.0.1 は JP、127.0.0.2 は US（AS64496）、127.0.0.3 はデータベースにない。単体テスト（`net::geoip`）は判定の表、ファイルからの読み込み・壊れた版を飛ばす読み直し・起動時の誤り。

| テスト | 確かめること |
|---|---|
| `tcp_rules_refuse_by_country_and_asn` | `allow_countries` で JP は通り US は閉じる、分からないものは既定で通す。`conn.denied` の `reason: geoip`・`country`・`asn`、`log_country` の `conn.open` の `country`、`stats.denied`。PATCH で `deny_asns`・`unknown: deny` に変え、`{}` で外す |
| `udp_rules_drop_datagrams_by_country` | 断る国のデータグラムは捨て、セッションを作らない |
| `lists_need_the_databases` | `global.geoip` がない・国のデータベースだけのとき、国 / ASN のリスト（ルール・ミドルウェア）は `400 invalid` |
| `the_middleware_answers_403_for_the_client_trusted_proxies_name` | ミドルウェアは `403`。信頼するプロキシの `X-Forwarded-For` のクライアントで判定し、信頼しない送信元のものは見ない。`http.access` の `refused_by: geoip`・`country`・`asn` |
| `check_config_reads_the_databases` | `--check-config` はデータベースを読む。ない・mmdb でないファイルはエラー |

## 結合テスト：受け身のヘルスチェック（`tests/outlier.rs`、#170）

設定がないときの動き（1 回の失敗で 10 秒外す）は `tests/targets.rs`。単体テスト（`core::outlier`・`core::balance`）は既定値、倍にする外す時間、L7 のしきい値、`max_ejected_percent`、`short_lived`。

| テスト | 確かめること |
|---|---|
| `consecutive_failures_eject_a_target_for_a_while` | 3 回続けて断られたら外す（`stats.targets[]` の `up`・`ejections`・`ejected_until`、`target.down` の `reason: outlier`・`cause: connect`）。`ejection_time` の後に自然に戻る（`target.up`） |
| `short_lived_connections_count_as_failures` | 転送先がすぐ閉じる接続は `short_lived` で失敗（`cause: short_lived`）。クライアントが終えた接続は数えない |
| `max_ejected_percent_keeps_targets_and_patch_changes_it_in_place` | `max_ejected_percent: 0` は外さない。PATCH の `{}` で既定に戻る |
| `http_servers_that_keep_failing_are_ejected` | 500 を続けて返すサーバを外し、残りに送る（`stats.http.services` の `ejected`、`target.down` の `service`・`server`・`cause`） |
| `http_ejection_leaves_at_least_half_by_default` | 既定の `max_ejected_percent: 50` で、全部は外さない |

## 結合テスト：宛先ごとの上限（`tests/target_caps.rs`、#341）

単体テスト（`core::balance`・`l7::backend`）は選び方（spillover・round_robin・least_conn・down といっぱい）、作り直しで数を渡すこと、8 スレッドから取り合っても上限を超えないこと。

| テスト | 確かめること |
|---|---|
| `tcp_failover_fills_the_targets_in_order_then_refuses` | `failover` で上から上限まで詰めて次へ。すべていっぱいなら何も送らずに閉じ、`stats.limited`・`rproxy_rule_limited_total{reason="target_full"}` に数え、`total_connections` には数えない。`stats.targets[]` の `max_connections`・`full`、`rproxy_target_full`。閉じた接続の分が空く |
| `failed_connections_give_their_place_back` | 接続に失敗した宛先の数が戻る（いっぱいにならない） |
| `patching_the_targets_keeps_the_open_connections_counted` | PATCH で宛先を置き換えても、開いている接続を同じ宛先の上限に数える |
| `a_udp_session_stays_on_its_target_through_a_patch` | PATCH の後も UDP のセッションは渡った宛先に残り、そこで数える。宛先が 1 つのルールは `stats.targets` を出すが up / down（`rproxy_target_up`・`rproxy_rule_all_targets_down`）は出さない |
| `tests/tls.rs` の `a_tls_route_target_takes_its_max_connections_and_a_patch_keeps_the_count` | `tls.routes[].targets[]` の上限、`stats.tls_routes`・`route` のラベル、同じ名前の route の PATCH で数を渡す |
| `tests/dtls.rs` の `dtls_sessions_count_against_the_target_cap` | DTLS を終端するセッションも宛先の上限に数える |
| `udp_sessions_fill_the_targets_and_come_back_when_idle` | UDP のセッションの上限。いっぱいならデータグラムを捨て、アイドルで終わったセッションの分が空く |
| `http_servers_take_their_max_requests_then_spill_over_or_answer_503` | `http` の転送先の処理中のリクエストの上限：`failover` で次の転送先へ、1 つだけなら 503 と `stats.limited`。`stats.http.services` の `in_flight`・`full` |
| `caps_are_validated_and_shown_in_features` | `max_connections: 0` は `400`、`features.target_max_connections` |

## 結合テスト：そのほか

ここまでの節にないテストのファイル（中身はファイルの先頭の説明とテストの名前を見る）。

| ファイル | 確かめること |
|---|---|
| `tests/check_all.rs` | `rproxy-api --check`（v0.5.1）：起動の設定のすべて（`RPROXY_*` と引数の値の形・組み合わせ・知らない名前、トークンファイルのすべての誤りを名前と行で、制御 API の TLS のファイル、ディレクトリ、設定ファイル（`--check-config` と同じ報告））を本物のバイナリで確かめる。何も開かず・書かず・`--check=db` でなければ DB につながない（使用中のポート・書き込みのないディレクトリ・接続のない待ち受けで確かめる）、終了コード・テキスト・JSON、`RPROXY_API_ADDR` のカンマの前後の空白 |
| `tests/check_config.rs` | `rproxy-api --check-config`（#140。ほかの人が読める鍵は誤り、`global.files.owner_check: off` なら通る）：起動・再読み込みと同じ道筋で設定ファイルを確かめ、何も開かず、終了コード・テキスト・JSON で答える。API なら断るファイル（#319）は警告（`files_the_api_may_not_name_are_warnings`）。`key_exchange`（#439）：`global.tls_client`・`tls.upstream` は `post_quantum`・`classic` だけ。`tls.dtls_engine`・`tls.upstream.dtls_engine` の `webrtc`（v0.5.3、`the_webrtc_dtls_engine_is_a_deprecation_warning`）は誤りでなく、項目ごとに非推奨の警告（dtls13 で動く） |
| `tests/startup.rs` | 本物のバイナリの起動：設定の誤りは止まり、環境の問題（権限・使用中のポート）は制限つきで動き続けて、直れば戻る。制御 API の TLS と SIGHUP の読み直し、`GET /readyz`。`the_process_key_exchange_for_tls_clients_comes_from_the_file_or_the_environment`（#439）：`RPROXY_TLS_CLIENT_KEY_EXCHANGE=classic` で `key_exchange` のない転送先への ClientHello から X25519MLKEM768 が消え、転送先の `post_quantum` が勝つ、`global.tls_client` が環境変数に勝つ、`GET /config/global` の `tls_client`（`restart`・`env`）、誤った値は起動を止める |
| `tests/targets.rs` | 複数の宛先（#98）：`targets`・`balance`（round_robin / least_conn / failover）・`backup`・`health_check`（L4 と `http` のサービス）。`outlier_detection` がないときの既定の動き。`connect_timeout`（v0.4.3。SYN を捨てる宛先） |
| `tests/tcp_deadlines.rs` | L4 の TCP の中継の時間切れ（#353）：`idle_timeout` で黙った接続が閉じる（平文の splice の道と TLS の終端）、運んでいる接続は閉じない、読まない転送先で書けない接続も閉じる。PATCH（`0s`・省けば今のまま）、検証（`udp`・`http`・`1s` 未満）、`features.tcp_idle_timeout`。両側の RST と `conn.close` の `reason`、splice に移った後の時間切れと splice で運び続ける接続、`half_close_timeout`（と `0s`） |
| `tests/listen.rs` | 1 つのルールの複数の待ち受けアドレス（`extra_listen_addrs`、#99。外したアドレスの UDP のセッションは終わる、#354）、まだホストにないアドレスでの待ち受け（`listen_freebind`、v0.4.3。実経路は `scripts/test-freebind.sh`） |
| `tests/udp_shards.rs` | UDP のポートを `SO_REUSEPORT` の複数のソケットで読む（#194）：セッションが二重にならない、返信の送信元（#137）、数の合計 |
| `tests/udp_source.rs` | ワイルドカードで待ち受ける UDP の返信が、クライアントが送った宛先のアドレスから出る（#137。127.0.0.2 宛て） |
| `tests/udp_sessions.rs` | udp のルールのセッションの既定の上限（#332、`RPROXY_UDP_MAX_SESSIONS`）：超えた新しいセッションを断る、idle で空いたら受ける、ルールの `limits.max_connections` が先、0 でなし、上限では確立していない（転送先の返事とクライアントの 2 つ目のない）いちばん古いセッションが空けて断らない（転送先が答えても 1 つしか送らない送信元は終える、2 つ目を送ったクライアントは残る）・確立していないセッションは 5 秒で終わる（#354）（上限はプロセス全体なので、このファイルの 1 つの試験だけが変える） |
| `tests/udp_sni.rs` | UDP の `tls.mode: sni`（#130）：本物の QUIC（quinn）・DTLS（dtls13。DTLS 1.3 の ClientHello は X25519MLKEM768 で複数のデータグラムに分かれ、1.2 だけなら 1 つ）のクライアントと転送先。名前の続きを待つセッションの枠が送信元のプレフィックスごとに限られる（#332） |
| `tests/http.rs` | `http` のルールの L7 のルーティング |
| `tests/http3.rs` | `http3: true` の HTTP/3（#56）、quinn + h3 のクライアント。耐量子の鍵交換（#439）：X25519MLKEM768 だけを提示するクライアントがつながる（quinn は決まった鍵交換を見せないので、ほかの選択肢をなくして確かめる。ClientHello は複数の Initial にまたがる）、rproxy の並び・X25519・P-256・P-384 だけのクライアントもつながる。守り（#355）：未確認のアドレスに Retry（中継で Retry のパケットを見る）、`limits` の `max_connections` を QUIC の接続で数える、`bandwidth` を上り・下りの本文に、`Content-Length` より長い・短い本文は 200 にならない（先頭の 0 は通る、読めない値は 400）、本文を読まずに答えたら `STOP_SENDING`、`Content-Length` の分が届いた本文は応答の後に遅れて来る FIN を待ち、止めない（5 秒たっても来なければ `STOP_SENDING`）、短い `idle` でも遅い転送先を待つリクエストは切れない。AppSec の本文が読めず `on_error: allow` で通したとき、転送先は本文を完全には受け取らず、`outlier_detection` で外されないのは `tests/crowdsec.rs` の `appsec_lets_a_failed_body_through_as_failed`。`Content-Length` の読み方・QUIC のアイドルは `src/l7/h3.rs`、AppSec の本文の上限と時間切れは `src/l7/middleware/crowdsec.rs` の単体テスト |
| `tests/http_auth.rs` | 認証のミドルウェア（#59）：`basic_auth`・`forward_auth`・`oidc`。OIDC の client secret のファイルの使い回しは `409 secret_reuse`（#319、`oidc_client_secrets_keep_to_one_use`。`/proc/self/environ`・`/proc/self/fd/N` は `403 protected_file`、誤りの文にほかのルールのことは出ない） |
| `tests/http_resilience.rs` | ヘルスチェック・`sticky`・`compress`・`buffering`・`retry`・`circuit_breaker`・`errors`・転送先の接続の使い回し（#61・#63・#64・#65） |
| `tests/http_cache.rs` | `cache`（#340）：同時の 40 件で転送先へは 1 回・`ttl` の間は `HIT` と `Age`・クエリは別のキー・HEAD は GET の答えから、`stale_on_error`（5xx・つながらない転送先、時間を過ぎたら誤りのまま、ルールを変えたら空から）、キャッシュしないもの（`Set-Cookie`・`Cache-Control: private`・`max_body` を超える本文・`Authorization`・`Cookie`・POST）、ルートの検証（後ろの `ip_allow`、前の認証は `share_after_auth` だけ、サーバの `forward_auth`）、`stats.http.cache`・`/metrics`・`features.middlewares`。レビューの指摘（#343）：HTTP/2 で長さのない本文つきの GET は `BYPASS`、同じミドルウェアのルートどうし（`Header` のベータ版・`ip_allow` の後ろ）は答えを混ぜない、後ろの `cors` がオリジンを分ける、落ちている間は `ttl` のあいだ転送先へ行かずに `STALE`、クライアント証明書は資格情報で証明書ごとのキー。HTTP/3 は `tests/http3.rs` の `http3_gets_are_cached_unless_they_carry_a_body`、認証サーバの応答のヘッダをほかの利用者に渡さないのは `tests/ext_authz.rs` の `auth_response_headers_stay_with_their_request`。まとめ方（待つ上限・3 回で自分で行く）・誤りを待つものに渡す・`Vary`（`Accept-Encoding` の並び）・If-None-Match（引用符の中の `,`）・ゆっくりの本文・`max_memory` より大きい答え・HEAD の `STALE`・古いものから捨てるのは `src/l7/middleware/cache.rs` の単体テスト（止めた時計） |
| `tests/http_cache_budget.rs` | すべての `cache` の合計の上限（#349、`RPROXY_CACHE_MAX_MEMORY`。上限がプロセスで 1 つなので別のバイナリ）：2 つのルールの `cache` が上限を分け合い、入らない答えは返すが持たない（ほかのルールの答えは消さない）、同じ `cache` の次の答えは古いものを捨てて持つ、ルールを消すと合計から引く、`0` で上限なし、`/metrics` の `rproxy_http_cache_memory_bytes`・`rproxy_http_cache_memory_limit_bytes`。期限を過ぎたほかの `cache` の答えを捨てて空けること・`passes` も数えること・下げた上限は `src/l7/middleware/cache.rs` の単体テスト（`caches_share_the_process_budget`・`the_process_budget_can_change_and_be_lifted`） |
| `tests/fd_budget.rs` | プロセスのファイルの数の枠（#373。枠がプロセスで 1 つなので別のバイナリ、`budget::init_exact` で 4）：TCP の中継は 2 つずつで 3 本目はすぐ閉じる、`http` の接続は受け付けに 2 つ要って 1 つ持ち、転送先への接続が 1 つ（閉じたら返す）、転送先への接続が取れなければ 503 でクライアントの接続は残る、埋まっても制御 API は答える、`/metrics` の `rproxy_rule_limited_total{reason="fd_budget"}`・`rproxy_session_budget_limit`・`_in_use`、空けばまた通る |
| `tests/http_semantics.rs` | HTTP の転送の約束（docs/API.md の「HTTP の転送の扱い」）：HTTP/2 の転送先のストリームが埋まったときの 504 と接続の追加（セキュリティレビュー M6）。`client_auth` のない HTTPS のルールでクライアントの証明書のヘッダを HTTP/1.1・HTTP/2・HTTP/3 とも消す（セキュリティレビュー H1）。クッキー・繰り返しのフィールド・hop-by-hop・本文・大きなヘッダ・時間切れを HTTP/1.1・HTTP/2・HTTP/3 のクライアントで。HTTP/2 の転送先（#233）：h2c の 1 本の接続の多重化、トレーラーの両方向（gRPC の trailers-only の応答を含む）、`te: trailers`、h2（TLS + ALPN）・`auto`（`h2` / `http/1.1` のどちらを選ぶ転送先でも）・`h2` を選ばない転送先は 502、`protocol` と URL のスキームの組み合わせ。転送先へのパスの正規化とクエリ（#320） |
| `tests/path_normalize.rs` | 照合の前のパスと Host の正規化（#320）：`/%61dmin`・`//admin`・`/x/../admin`・`/admin/.` と末尾のドットの Host が `ip_allow` のルートに当たることを HTTP/1.1・HTTP/2・HTTP/3 で、転送先が受け取るパス、壊れた符号化の 400、`raw_path`。認証のないルートで身元のヘッダを消す。`global.http.timeouts`：何も送らない接続・slowloris・HTTP/2 の前置きだけの接続を閉じる、HTTP/2 のアイドル、遅いアップロードは通り止まった本文は切る。`strict_path`、アクセスログの `raw_path`、応答の始まったストリームと gRPC の本文は `request_body_idle` で切らない |
| `tests/http_stream_limits.rs` | L7 で 1 つのクライアントが持てるもの（#356、v0.4.20）：Upgrade した接続がルールの `limits` の `max_connections` に数えられ、`upgraded_idle` で閉じ、閉じた後は空く。応答を読まないクライアントが `write_stall` で閉じられる（64 MiB の応答の途中で、接続の数も 0 に戻る。HTTP/1.1 と、流量制御の窓を最大にしてソケットだけで止める HTTP/2 の生のフレームで）、ゆっくり読むクライアントと 300 ms ごとの SSE は切らない、`upgraded_idle: 0s` は上限なし。`timeouts.request` が遅い `forward_auth` も含めて 504。`features.http_stream_limits` |
| `tests/gateway_l7.rs` | Gateway API 向けの L7（#224・#226〜#232・#235）：`headers` の `add`、リダイレクトの `status`、ルートの `timeouts`（504、送信ごと、本文の途中で切る）、`replace_host`、転送先ごとのミドルウェア、`cors`（プリフライト・ワイルドカードのオリジン）、`retry` の `status`、`mirror`（割合・本文・つながらないミラー）、`status` の転送先、`features`。許さないオリジンのプリフライトに rproxy が答える・転送先が 1 つでも `retry` が送り直す、クライアント証明書の `X-Client-Verify`・`X-Forwarded-Client-Cert`（`optional_no_verify`、偽のヘッダは消す）（#238）。`client_auth` のない平文のルール・Upgrade・`forward_auth`・`mirror` でも証明書のヘッダを偽れない、`mirror` の写しの X-Forwarded-For（セキュリティレビュー H1・M5） |
| `tests/pre_routing.rs` | ルートを選ぶ前のミドルウェア（`http.pre_routing`、#386、v0.4.22）：照合の前に書いた順で働く（`headers` で足したトークンが `forward_auth` の前か後か）、認可サーバのヘッダ（`response_headers`）でルートが変わる（クライアントが送った同じヘッダは効かない）、`forward_body` の本文が認可サーバと転送先の両方に届く、合わないリクエストも 404 の前に断る、`default` の前にも働く、変えたパスで照合する、`Host` を変えても照合・転送先はクライアントの値、ルートの `timeouts.request` が前のミドルウェアの時間から数える、`circuit_breaker` が 1 回ずつ数える、置けない種類（`retry`・`cache`・`replace_host`・`mirror`）と定義のない名前・2 回書いた名前は `400 invalid`、前の認証とルートの `cache` の `share_after_auth`、ルートにも同じミドルウェアがあれば 1 回だけ（`circuit_breaker` が閉じる・`in_flight` の 1・`basic_auth`）、変えたパスの正規化（`/x../admin` → `/admin`、壊れた `%` は 400）、前で期限を使い切ったら転送先へ送らずすぐ 504（前の `circuit_breaker` に数えない）、HTTP/2 の `:authority`、`features` |
| `tests/static_overlay.rs` | 固定ルールに重ねる分（#397、v0.4.23）：ファイルのルートが先（重ねる分の高い `priority` でもファイルの `ip_allow` を避けられない）、重ねる分のルートがファイルのサービスを使える、ルールの表示はファイルの形と `overlay`、`stats.http.routes`・`rproxy_rule_overlay`、ファイルの名前は `409 overlay_conflict`、`default` などは置けない、通らない形は何も変えない、`If-Match`（`412`）・`dry_run`、`If-None-Match: *`（#399：ないときは作る、あれば `dry_run` でも `412`、`If-Match` と両方は `400`、同時に 2 つ作ると片方が `412`）、`DELETE`。API のルールは `409 not_static`、ないキーは `404`、`http` のないルールは `400`。読み直しで同じ名前（`shadowed`）・`http` がなくなる（`not_applied`・`shape`）・ルールが消える（`no_static_rule`、重ねる分は残る）・戻る（また効く）。重ねる分の `oidc` のパスはファイルのルートのリクエストに答えない。`sni` の `tls.routes`（ファイルの名前・ワイルドカードが先、同じ名前は `409`、`upstream` は `400`）。スコープとポート、`created_by`・`updated_by`。`persist: false` のトークンのものはメモリだけ（行なし）、`persist: true` のものはメモリのストアに書き、後で `admin` が変えても書く（ほかのトークンは `403 not_owner`、#401）。引き継ぎの状態（JSON を通す）と再起動で戻る、`DELETE` で行も消える。DB が止まっている間に消した保存済みのものの後に `persist: false` の PUT があっても、照合は行を消すだけで書かない。`features.static_overlay`。v0.5.5 の http のルールの passthrough（`features.overlay_http_passthrough`）：独自ドメインは生の TLS で転送先へ（クライアントが転送先の証明書を受け取る）、ファイルの `Host`・`tls.routes`・証明書の名前（ワイルドカードも）は `409`、重ねる分のワイルドカードの下でもファイルの名前はファイルの http のルートが認証ごと答える、`HostRegexp` のあるファイルではワイルドカードと当たる名前が `409`、`*` は `400 invalid`、passthrough でない route は `400 tls_config`、自分の `Host` を取る passthrough は `409`、dry run も同じ誤り、読み直しで足した `Host`（http だけの変更）・証明書が勝つ（`shadowed`） |
| `tests/rule_owners.rs` | 持ち主だけが直す・消す（#401、v0.4.23）：`admin` でないトークンは、ほかのトークンのルールの `PATCH`・`DELETE`（dry run も）が `403 not_owner`（何も変えない、読むのは通る）、作ったトークンと `admin` は通り、`admin` が直しても持ち主のまま。`allow_restored` はほかのトークンのルールに効かない。`forward_rules` から戻したルール・検証に通らない戻したルール・`created_by` が空の `rproxy_rules` の行は `admin` と `allow_restored` のトークンだけ（直しても持ち主は分からないまま）。重ねる分は作ったトークンと `admin` だけが直す・外す（dry run も）、なければ誰でも作れる。組の断りは `not_owner`、組のルールは `409 owned`。同じ名前で `sha256` を入れ替えたトークンは持ち主のまま、名前を変えると違うトークン。持ち主はルールの表の鍵の中でもう一度確かめる（先の確かめの後にほかのトークンのルールがキーを取ったときの `Registry::take_as`・`update_as`、検証に通らないルールの直しも断り、何も変えない）。`features.rule_owners`。トークンのグループ（v0.5.5）：同じグループのトークンはほかのメンバーのルール・組・重ねる分を直す・消す（dry run も）、グループの外は `not_owner`（相手の名前・グループを言わない）、ポート・`max_rules` は直すトークンのまま、トークンファイルの読み直しで入る・抜ける・消したトークンのものは `admin` だけ、ルールの表の鍵の中の確かめ（認めたときのトークンファイルで）、監査の `group`・`created_by`、`features.token_groups`・`rule_etag` |
| `tests/rule_etag.rs` | ルールの `ETag` と `If-Match`（v0.5.5、`features.rule_etag`）：表示の `etag`（設定だけ、A → B → A で同じ）と `GET`・`POST`・`PATCH` の `ETag`、`PATCH` / `DELETE` の `If-Match`（dry run も、引用符・`W/`・並び・`*`）、合わなければ・ルールがなければ `412`、持ち主の確かめが先、`If-None-Match` は `400`、固定ルール・組のルールは今までどおり `409`、ルールの表の鍵の中でもう一度比べる（`update_checked`・`take_checked`）、`updated_by`・`updated_at` |
| `tests/backend_tls.rs` | サービスの `tls`（#236）：サービスの CA・SNI の名前、`subject_alt_names`（DNS 名・URI）、転送先へのクライアント証明書（順不同のチェーンも、v0.4.24）、平文の HTTP のルールからの `https://` の転送先、形とファイルの誤り。`service_tls_key_exchange_decides_what_the_servers_are_offered`（#439）：サービスの `tls` の `key_exchange: classic` は ClientHello の `supported_groups`・`key_share` に X25519MLKEM768 を入れない、省略・`post_quantum` は入れる |
| `tests/tls_client.rs` | プロセス全体の `key_exchange`（#439、プロセスに 1 回なので試験のバイナリを分けた）：`classic` にすると ACME の HTTP のクライアント（DNS のプロバイダ・自己更新も同じ）の ClientHello が X25519 の鍵だけになる |
| `tests/crowdsec.rs` | `crowdsec` ミドルウェア（偽の LAPI と AppSec）。API のルールはキーのファイルを指せない（#319、`rules_may_not_name_the_key_file`） |
| `tests/acme.rs` | ACME（#208）：API の守り（いつも動く。#319 の保存先と秘密のファイルは `rules_may_not_name_acme_files`）と、Pebble・PowerDNS で実際に証明書を取る（上の表）。`acme_changes_while_running_with_pebble`（#345）は Pebble だけ（`PEBBLE_VA_ALWAYS_VALID`）で、`PATCH /config/global` の `acme` を Unix ソケットから入れ・変え・消す：場所の外のファイル・直接書いた秘密・`key_file` を断る、resolver・`acme` を消す・ルールのポートの `http01_listen` は `409 in_use`、注文中（TXT が見えるのを待つ間）の変更で TXT が消え新しい設定で取り直す、`http01_listen` の移動、新しい `storage` で取り直す、`key_type`（#432）：知らない値は `400`、`p384` にしても使っている P-256 の証明書はそのまま、取り直すと P-384 の鍵になる |
| `tests/traefik_convert.rs` | Traefik の設定の変換（`crates/rproxy-traefik`）：`tests/fixtures/traefik/` のすべての場合（`cases`）の出力を rproxy が読んで受け付ける。いくつかは中身も確かめる。変換が知っているミドルウェア（`KNOWN_MIDDLEWARES`）が `Features::CURRENT` にある |
| `crates/rproxy-traefik` のテスト（`cargo test -p rproxy-traefik`） | 出力が `tests/fixtures/traefik/*/expected*` とバイト単位で同じ（期待する出力は Python の版 `contrib/traefik2rproxy.py` が書いたもの。足し方は `tests/fixtures/traefik/README.md`）、終了コード・`-o`、YAML の書き方（PyYAML と同じ）・ルール・ミドルウェア・期間などの単体テスト。読むのは管理者が渡す手元のファイルなので、ファジングのターゲットは置かない（インターネットから読むものではない） |

## DB からの復元（`tests/db_restore.rs`）

| テスト | 確かめること |
|---|---|
| `loads_every_schema_version` | `src_port_end` / `options` 列（`allow_from` を含む）を含む現在のテーブル（壊れた `options` の行は飛ばす）、その前のテーブル、`source_ip` / `udp_idle_secs` もない古いテーブルのどれからも読める。`options` の `idle_timeout`・`half_close_timeout`（`0s`）と `connect_timeout`（#379）も戻る |

## transparent の実経路（`scripts/test-transparent.sh`）

クライアント（10.0.1.2）・rproxy・転送先（10.0.2.2）をネットワーク名前空間で作り、転送先から見える送信元を確かめる。

| 組み合わせ | 期待する結果 |
|---|---|
| TCP / `proxy` | 転送先には rproxy の IP が見える |
| TCP / `transparent` | 転送先にはクライアントの IP とポートが見える |
| UDP / `proxy` | 転送先には rproxy の IP が見える |
| UDP / `transparent` | 転送先にはクライアントの IP とポートが見える |

## 性能の回帰（Benchmarks ワークフロー、#163）

`benches/` の criterion のベンチマーク。遅くなる変更に気付くためのもので、数字そのものに意味はない（同じマシンで比べたときだけ意味がある）。

| ベンチマーク | 測るもの |
|---|---|
| `benches/parse.rs` の `matcher/*` | L7 の `match` の評価（7 本のルートを順に見て最後に一致するリクエスト 1 件）と、7 本の式の解析（正規表現を含む） |
| `clienthello/*` | rustls が作る ClientHello（約 250 バイトと 3 KiB）からサーバ名を読む（`sni::parse_client_hello`） |
| `quic_initial/v1` / `v2` | RFC 9001 / 9369 の Initial（`tests/fixtures/quic`）から鍵を計算し、ヘッダの保護と AEAD を外してサーバ名を読む（`udp_sni::Sniffer`） |
| `proxy_dgram/v4` / `v6` / `untrusted_plain` | `udp` のルールの `proxy_protocol`（#312）でデータグラムごとにする判断（`proxy_in::datagram`：信じる前段か、v2 の DGRAM のヘッダの解析、外す位置。割り当てなし）。`untrusted_plain` は `from` の外のヘッダのないデータグラム |
| `balance/*` | 新しい L4 の接続・UDP のセッションごとの宛先の選び方（4 つの宛先の `Pool::order` と `Lease::take`。`round_robin`・`least_conn`・`failover` と、届かない `max_connections` つきの `_capped`。#341） |
| `benches/udp_sessions.rs` の `udp_new_session/*` | UDP の新しいセッション 1 つを、確立していないセッションの列（ルールの列と、プロセス全体の列 `ALL_UNREPLIED`）に入れる時間（ソケットなし、#367）。1・2・4・8 スレッド（スレッドごとに別のルール）で、全体の Mutex が詰まらせるかを見る。`rule_only` は全体の列に入れない同じ処理（共有のロックのない基準） |
| `benches/dataplane.rs` の `l4_tcp/*` | TCP の転送の 1 MiB の往復（スループット）と、新しい接続（接続 → 1 バイトの往復 → 切断） |
| `l4_udp/*` | UDP の 1 KiB の往復と、新しいセッション（毎回新しい送信元ポート）。`roundtrip_1KiB_proxy_protocol` は同じ往復を `proxy_protocol` のルールに PROXY v2 のヘッダを付けて（#312） |
| `tls_terminate/*` | TLS の終端の新しい接続（再開なしの完全なハンドシェイク）と、終端した接続での 1 MiB の往復 |
| `l7_http1/request` / `l7_http2/*` | `http` のルール（ルート 4 本、`headers`・`strip_prefix` のミドルウェア）への HTTP/1.1 の keep-alive のリクエスト、HTTP/2（h2c）の 1 件ずつと 32 件同時 |
| `l7_cache/hit` | `cache`（#340）がメモリから答える道：HTTP/1.1 の keep-alive のリクエストで、転送先へは最初の 1 回だけ |

`dataplane` は `tests/` と同じハーネス（`tests/common`）で、制御 API からルールを作り、loopback で本物のクライアントと転送先をつなぐ。手元では `cargo bench --bench '*'`（全体で 1〜2 分）、一部だけなら `cargo bench --bench dataplane -- l7_http2`。変更の前後を比べるには、前で `-- --save-baseline before`、後で `-- --baseline before`。

`.github/workflows/bench.yml` が `src/`・`benches/`・`tests/common/`・`examples/resource_probe.rs`・`Cargo.*` を変えた PR で動く。ランナーは速さが揺れるので、同じジョブでマージベース（`--save-baseline base`）と PR（`--baseline-lenient base`）を続けて測り、`scripts/bench-summary.py` が表にしてジョブのサマリーと PR のコメント（1 件を更新する）に出す。平均が 15 % より遅くなり、95 % の信頼区間がすべて遅い側にあるものを警告にする（失敗にはしない。必須のチェックでもない）。警告が出たら、まずジョブを再実行して同じ結果になるか確かめる。

CPU とメモリは同じジョブの `examples/resource_probe.rs` が測る（ステップ「resource usage (merge base vs. PR)」）。マージベースと PR の release のバイナリ（`rproxy-api`）を別のプロセスとして、ワークロードごとに新しく起動し（設定ファイルなし、ルールは 127.0.0.1 の制御 API で作る）、loopback で決まった量を流して `/proc/<pid>` から CPU 時間（`stat` の utime + stime、全スレッド）・`VmRSS`・`VmHWM`・FD の数を読む。名前空間も root も要らない。ワークロードは、`udp`（1,000 のソケットで 1,000 セッション → セッションあたりのメモリ（作った後の RSS − 前の RSS を数で割る）、続けて 64 バイトの往復を各 100 回 → 往復あたりの CPU）、`udp-pp`（同じものを `proxy_protocol` のルールで。データグラムごとに PROXY v2 の DGRAM のヘッダを付け、ソケットごとに別のクライアント（198.18.0.0/15）を書く。`/capabilities` に `features.proxy_protocol_in_udp` がない版では飛ばす）、`tcp`（1,000 のアイドルの接続 → 接続あたりのメモリ、20,000 回の接続・1 KiB の往復・切断 → 接続あたりの CPU、4 本で 8 GiB の送信 → MiB あたりの CPU）。`udp-mtu` は `udp` と同じことを 1,200 バイトのデータグラム（QUIC・DTLS の満杯に近い大きさ）で。2 つのバイナリを交互に（A、B、B、A…）5 回動かした中央値を表にし、PR の側が CPU は `THRESHOLD`（15 %）、メモリは `MEM_THRESHOLD`（15 %）より悪ければ警告にする（失敗にはしない）。遅延も測る：`udp`・`udp-pp` は往復の p50・p99・p99.9 とジッタ（続けて届いた返事の往復時間の差の平均）、`tcp` は接続して 1 KiB の返事が戻るまでの p50・p99。ランナーの上では裾が揺れる（同じバイナリを並べても p99 で ±数 %〜十数 %）ので、遅延は `--lat-threshold`（既定 50 %）より悪いときだけ警告にする。

**運べなければ不合格、軽すぎれば比べない**：どのワークロードも、決まった量を中身まで合わせて運べなければ終了コード 1（そのラウンドの数字は意味がない）。データグラムは 1 つずつ違うバイト列で、返事は 1 バイトずつ照合する（届かなかった割合は 99.99999 %、つまり 1e-5 % まで。1,000 万個未満では 1 つ失えば超えるので、失わないことと同じ）。TCP は 1 バイトも失わず・変えない：エコーは 301 バイトで 2 つに切って送り、上りは 1・7・1,460・4,093・32,767・32,769・65,537 バイトの書き込みを順に繰り返して（リレーの 32 KiB のバッファと splice への切り替えの境をまたぐ）、受け側が周期 251 の並びと突き合わせる。もう 1 つ `interrupted`（数字は比べない、正しさだけ）：UDP・切って送るエコー・上りを 6 秒同時に流しながら、rproxy に 100 ms ごとに 20 ms の SIGSTOP / SIGCONT を送り（約 60 回）、読みかけ・書きかけ・バッファ満杯のまま止まって再開しても同じ条件を満たすかを見る。CPU の窓（`/proc` は 10 ms 刻み）が 1 秒に満たないワークロードは「軽すぎて比べられない」と警告に出す（量を増やす）。loopback の MTU は 64 KiB なので、IP のフラグメントは試せない（`--privileged` の名前空間の試験の仕事）。表はジョブのサマリーと PR のコメントに criterion の表と並べて出し、生の数字は成果物 `resource-usage`（`resources.json`）。数字はランナーの上の目安（CPU 時間は 10 ms 刻み）で、確かな比べ方は負荷テスト（下の「負荷・soak のテスト」）。手元では `cargo build --release --bin rproxy-api --example resource_probe` の後に `target/release/examples/resource_probe --rproxy base=<古いバイナリ> --rproxy pr=target/release/rproxy-api`（`--rounds`・`--sessions`・`--datagrams`・`--conns`・`--churn`・`--mib` で量を変えられる）。

`dataplane` の 1 回の繰り返しが 30 秒進まないとき（`STALL`）は、ベンチマークが止まったものとして panic し、何をしていたか（書いた・読み戻したバイト数、TLS のクライアントが送っていないレコードを持っているか）とルールの統計を出す（#187）。ワークフローの各ステップにもタイムアウト（20 分）がある。TLS のストリームは `write_all` のあとに `flush` しないと、ソケットが詰まっていたときの最後のレコードが rustls に残る（#187 の止まった原因。クライアント側の問題で、rproxy のリレー（`l4::relay`）は読むものがないときに flush する）。

切り分け用に `examples/stall_probe.rs` がある（`bench.yml` の `stall-probe` ジョブ）。同じ 1 MiB の往復を 1 回 3 秒のタイムアウトで何百回も繰り返し、L4 の TCP・TLS の終端・rproxy を通さない TLS、クライアントの flush の有無、送信バッファ（既定・4 KiB）、rproxy を同じプロセスで動かすか別のプロセス（`--rproxy target/release/rproxy-api`）にするか、を並べて止まった回数と時間を表にする。#187 では、止まるのは flush しない TLS のクライアントだけで、rproxy を通さなくても、別のプロセスにしても同じように止まり、そのときクライアントの rustls は送っていないレコードを持っていた（`wants_write = true`）。flush するクライアントが止まったらジョブは失敗する。手元では `cargo run --release --example stall_probe -- --iters 300`。

## まだテストしていないこと

- 実際のメールクライアント（Thunderbird など）と、ブラウザの WebRTC（手動で確かめる：#42・#44）。実際のメールサーバ（Postfix / Dovecot）・TURN（coturn）・RTSP（MediaMTX）との組み合わせは Interop ワークフロー（下）で確かめている
- 数時間を超える連続転送（Load ワークフローの soak は手動で `soak_secs` を長くすれば回せる）
- iptables（`-m socket`）を使う transparent のルーティング手順

TLS を有効にした制御 API と、SIGHUP によるトークン・証明書の再読込は `tests/startup.rs`（`an_unreadable_api_certificate_is_retried`・`sighup_reloads_tokens_and_the_api_certificate_and_keeps_them_on_bad_files`）で確かめている。

## 実際のサーバとの組み合わせ（Interop ワークフロー）

`.github/workflows/interop.yml` が、実際のサーバを rproxy の後ろに置いて通す。時間がかかるので必須のチェックにはせず、`src/` や `scripts/interop/` を変えた PR、毎週、手動（Actions の画面から）で動かす。

| スクリプト | 相手 | 確かめること |
|---|---|---|
| `scripts/interop/mail.sh` | Postfix / Dovecot | STARTTLS の終端 + PROXY v2 で、Submission・SMTP（STARTTLS 任意）・IMAP・IMAPS・POP3 が通る。STARTTLS 前の送信・ログインを拒否する。OpenSSL 3.5 以降の `s_client` で IMAPS に TLS 1.3：`-groups X25519MLKEM768` と OpenSSL の既定の並びで X25519MLKEM768、X25519・P-256 だけなら従来の鍵交換、`P-384:X25519MLKEM768` はクライアントの順で P-384（#439） |
| `scripts/interop/media.sh` | coturn / MediaMTX | TURN の UDP・TCP の素通し、TLS の終端、DTLS の終端で、割り当てと中継ができる（中継アドレスは範囲ルール越し）。P-384 の鍵の DTLS の終端も coturn と OpenSSL（`s_client -dtls1_2`）で通り、署名は `ecdsa_secp384r1_sha384`、チェーンを確かめる（#432）。DTLS の終端は coturn で通る（#442。25349・25350 は非推奨の `dtls_engine: webrtc` と書いたルール（v0.5.3 から dtls13 で動く）、25351・25352 は省略で既定の dtls13。P-256・P-384。OpenSSL の P-384 の確かめは `webrtc` と書いたルール）。RTSP（TCP interleaved）と RTSPS の終端で映像を受け取れる。10000 ポートの UDP の範囲ルールを作って消す時間・ファイル数・メモリ |
| `scripts/interop/dtls.sh` | OpenSSL 4.1 の `s_client`・`s_server`（ジョブがリリースの tarball からビルドしてキャッシュ） | DTLS の終端（dtls13、#442）。P-256 のルールは `dtls_engine` を省略し、既定で DTLS 1.3 と X25519MLKEM768 になる（ServerHello の key_share と、そのルールの `conn.open` の `dtls_engine`・`dtls_version`・`dtls_group`）、いつも HelloRetryRequest の cookie（ClientHello と ServerHello が 2 つずつ）、P-256・P-384（`ecdsa_secp384r1_sha384`）・Ed25519 の鍵、`-groups X25519` で X25519、クライアント証明書（なければ転送しない。CertificateRequest に `ca_file` の CA の名前）、20 のクライアントを同時に、HelloRetryRequest の後の ServerHello を失う（openssl/openssl#34329：ServerHello のデータグラムを失い同じ flight の後ろのデータグラム（Finished まで）が届くと、OpenSSL 4.1.1 の `s_client` は ClientHello2 の再送のタイムアウトで最初の `SSL_write()` から早く戻り、続く `SSL_read()` がサーバの ACK でハンドシェイクを終え、`SSL_MODE_AUTO_RETRY` を切っていてもそのままアプリケーションデータを読みにいく。ソケットはブロックし再送のタイマーも残っていないので `recvfrom()` で止まり、標準入力の行を送らない。サーバが ACK の後に NewSessionTicket を送ればその道で呼び出し元に戻るので止まらない（OpenSSL の保守者の調べ、2026-12-11）。間に置く `scripts/interop/dtls-drop.py` が HelloRetryRequest の後の最初の平文の ServerHello を中身で選んで 1 回だけ捨て、その後ろの暗号化したデータグラムが先に届いたことを確かめる。flight が 2 つのデータグラムにわたるように、P-384 の鍵と 2 段の中間 CA のチェーン、`-groups X25519`（rproxy に MTU の設定はなく、dtls13 の既定の 1200 バイト）。通るのは dtls13 が既定で空の NewSessionTicket（`with_empty_session_ticket`、`ticket_lifetime` 0、再開なし。dtls13 の docs/DESIGN.md の「As implemented (M9)」と §9.5）を送り、rproxy がその既定のままだから。rproxy の設定では切れないので、送らないときに止まることはここでは確かめない（dtls13 の interop の `DTLS13_TICKET=0`））。DTLS 1.2 で HelloVerifyRequest の cookie・P-384・クライアント証明書。`webrtc`（非推奨、v0.5.3）と書いたルール：dtls13 で動き（DTLS 1.2 と 1.3、`conn.open` の `dtls_engine` が `dtls13`）、`rule.deprecated` の警告が出る。転送先への DTLS の dtls13 のクライアント（v0.5.2。v0.5.3 から既定、`upstream.dtls_engine` は省略・`dtls13`・非推奨の `webrtc` で同じ）：OpenSSL 4.1.1 の `s_server -dtls1_3`・`-dtls1_2` を転送先にし（1 接続ずつ、標準入力の行を送る）、`s_client` の行が転送先に、転送先の行が `s_client` に届く。DTLS 1.3 は X25519MLKEM768（`conn.open` の `upstream_dtls_*`）と `key_exchange: classic` で X25519、P-256・P-384・Ed25519 の転送先の鍵、クライアント証明書（`-Verify 1`：あれば通り転送先が名前を見る、なければ通らない）。DTLS 1.2 は P-256・P-384・クライアント証明書、`server_name` の違う名前は通らず、`insecure_skip_verify` なら通る。root は要らないので手元でも動く（`OPENSSL=…/openssl-4.1.1/apps/openssl scripts/interop/dtls.sh`。DTLS 1.3 のない OpenSSL では 1.3 を飛ばす） |
| `scripts/interop/webrtc.sh` | ヘッドレスの Chromium / MediaMTX / coturn | ブラウザの WebRTC（WHIP で送り WHEP で受ける。映像は canvas）が、rproxy 越しに映像を受け取れる（#44）。直接：メディアの UDP が範囲ルール（passthrough）を通り、選ばれた候補の相手が rproxy のアドレス。TURN：`iceTransportPolicy: relay` で rproxy 越しの coturn だけでつながり、受け取った映像が rproxy の TURN のルールを通る。どちらも 30 フレーム以上をデコードする |
| `scripts/interop/crowdsec.sh` | CrowdSec（LAPI・エージェント・AppSec） | rproxy のログから CrowdSec が検知して ban し、rproxy（L7 の `crowdsec`・L4 の `crowdsec: true`・AppSec）が止める。文書用アドレスのクライアント（IPv4・IPv6）は ban され、私用アドレスは whitelist で ban されない |

10000 ポートの範囲ルール（UDP）の結果（GitHub の Ubuntu ランナー、2026-09）: 作成 約 0.2 秒、ファイル記述子 +10000（削除で元に戻る）、RSS 約 +94 MiB。

どれも使い捨てのコンテナ（mail・media・webrtc は `alpine:3.25`、crowdsec は CrowdSec の公式のイメージ）の中で root で動かし、サーバをスクリプトが設定して起動する。手元の機械では実行しない。

## 長時間の負荷テスト（Soak ワークフロー）

`scripts/soak.py` が rproxy-api（release ビルド）に TCP と UDP の負荷をかけ続け、10 秒ごとに RSS・fd の数・接続数を CSV に書く。

- TCP: 接続の開け閉めを繰り返すワーカー 200 と、つなぎっぱなしで送り続ける接続 20
- UDP: 送信元ポートを変えながら送る 100 クライアント（`udp_idle_secs: 5` でセッションの作成と破棄を繰り返す）
- 合格の条件: 負荷を止めた後に fd の数が元に戻る（+20 以内）、後半の RSS が前半の 1.5 倍を超えない、転送の失敗が 0.1% 以下

`.github/workflows/soak.yml` は必要なときだけ手動で動かす（定期の実行も PR での実行もしない）。Actions の画面か `gh workflow run soak.yml -f duration=<秒>` で時間（既定 3600 秒）を指定し、CSV は artifact に残る。手元では `cargo build --release && ulimit -n 65536 && scripts/soak.py --duration 600`。


## 負荷・soak のテスト（Load ワークフロー、#183）

試した改善とその結果（採用しなかったものを含む）は [PERFORMANCE.md](PERFORMANCE.md) に記録する。

大きな通信を何度も・長く流したときの転送効率（速さ、遅延、CPU 1 コアあたりの転送量、メモリ、FD、UDP の取りこぼし）を測る。カーネルでの高速化（#184）とメモリの削減（#185）の前後を比べるための基準の数字で、上の criterion のベンチマークより重く長い。数字はマシンで変わるので、同じマシン（ランナー）の前回と比べて見る。

`scripts/load/run.sh` がネットワーク名前空間を 3 つ作り、真ん中で `scripts/load/load.py` を動かす。

```
client 10.71.1.2 ── 10.71.1.1 [rproxy / HAProxy / ルータ] 10.71.2.1 ── 10.71.2.2 backend
```

- **direct**（基準）：プロキシなし。真ん中の名前空間のカーネルが転送するので、同じ veth と netem を通る
- **rproxy**：release ビルド。ログは `LOG_LEVEL`（既定 `warn`。接続ごとのログの重さを測りたいときは `info`）
- **haproxy**：入っていれば同じ条件で並べる（参考。UDP は対象外）
- `NETEM="delay 5ms loss 0.1%"` で、クライアント側の回線の両方向に tc netem をかける
- 送受信は `scripts/load/loadgen/`（std だけの小さなクレート。自分の `Cargo.toml`・`Cargo.lock`・workspace で、直下の build・test・deny には入らない）。大きな転送は擬似乱数のデータで、受け手が 1 バイトずつ送られるはずの中身と比べる（チェックサムより厳しい。抜け・重複・並べ替え・ずれがあれば失敗）

| シナリオ | 測るもの | 道具 |
|---|---|---|
| `tcp` | TCP の速さ（上り 1 本・8 本、下り 1 本） | iperf3 |
| `verify` | `SIZE_MIB` の転送を `REPEAT` 回、1 本と 4 本で。全バイトを転送先で確かめる | loadgen `send` / `sink` |
| `tls` | TLS 終端（`tls.mode: terminate`）への上り（全バイト確認）と、再開なしの新しいハンドシェイクの数 | socat、`openssl s_time` |
| `http` | L7 の小さなリクエスト（HTTP/1.1・h2c・TLS 上の HTTP/2。req/s、p50 / p99）と大きなダウンロード（全バイト確認） | h2load、curl |
| `udp` | 1400 バイトを `UDP_BW` で（取りこぼし・ジッタ）、64 バイトを最大の速さと `UDP_PPS` で 16 の送信元から（届いた pps、取りこぼし、rproxy の `stats.dropped`、カーネルの受信バッファあふれ） | iperf3、loadgen `udp-flood` / `udp-sink` |
| `latency` | 64 バイトの往復を 1 本と 64 本で（p50 / p99） | loadgen `rtt` |
| `churn` | 接続 → 1 KiB の往復 → 切断を 32 並列で（1 秒あたりの接続数） | loadgen `churn` |
| `memory` | 新しく起動したプロセスで：起動直後、ルール `RULES` 件（既定 100・1000）、待機中の接続 `CONNS` 本、転送中（4 KiB の往復）の接続、UDP のセッション `UDP_SESSIONS` 個。1 件・1 本・1 つあたりの RSS と FD | loadgen `hold` / `udp-hold` |
| `soak` | `SOAK_SECS` 秒、iperf3（`SOAK_BW`）・接続の開け閉め・送信元を変え続ける UDP を同時に。RSS・FD・CPU を記録（`soak.csv`） | |

表の値：

- **GiB / proxy CPU-s**：プロキシのプロセス（全スレッドのユーザー + システム時間）の CPU 1 秒あたりに運んだ量。**proxy cores** は使ったコアの数
- **GiB / system CPU-s**：マシン全体（クライアント・転送先・カーネルの転送・プロキシ）の CPU 1 秒あたり。direct と比べられる
- **vs direct**：同じ条件の direct に対する速さ（Gbit/s・req/s・pps・conns/s）の割合
- **peak RSS**：その間のプロキシの RSS の最大（L7 のリクエスト中のメモリもここに出る）

失敗（終了コード 1）にするのは確かめごとだけ：転送したデータが 1 バイトでも違う、シナリオが動かない、接続・セッションが張れない、接続を閉じた後に FD が戻らない、soak で FD が元（+20）に戻らない・RSS の後半 1/4 の平均が前半 1/4（最初の 1 割を除く）の 1.5 倍を超える・接続の失敗が 0.1 % を超える。遅くなったことは前回との差分（表の `(+x%)`。悪い向きに 10 % を超えると太字）で見る。

設定（環境変数）：

| 変数 | 既定 | 意味 |
|---|---|---|
| `SCENARIOS` | すべて | 動かすシナリオ（カンマ区切り） |
| `SIZE_MIB` / `REPEAT` | 1024 / 3 | 大きな転送 1 回の大きさと回数 |
| `DURATION` | 10 | 速さ・遅延を測る 1 回の秒数 |
| `CONNS` / `UDP_SESSIONS` / `RULES` | 2000 / 1000 / 100,1000 | `memory` の接続数・セッション数・ルール数 |
| `UDP_BW` / `UDP_PPS` | 1G / 50000 | `udp` の iperf3 の帯域と、64 バイトの決まった速さ |
| `H2_REQS` / `H2_CONNS` | 200000 / 64 | h2load のリクエスト数と接続数（HTTP/2 は接続あたり 10 本同時） |
| `SOAK_SECS` / `SOAK_BW` | 0（省く）/ 1G | soak の秒数と iperf3 の帯域 |
| `NETEM` | なし | tc netem の引数（例 `delay 5ms loss 0.1%`） |
| `HAPROXY` | auto | `0` で HAProxy を並べない |
| `BINS` | なし（`BIN`、既定 `target/release/rproxy-api`） | 並べて比べる rproxy のビルド（`ラベル=パス,ラベル=パス`。最初が基準） |
| `OUT` / `PREVIOUS` | `load-results` / なし | 結果の置き場所、比べる前回の `results.json` |

### 手元・VM で動かす

```bash
sudo apt-get install iperf3 nghttp2-client socat haproxy   # ないものは飛ばす（HAProxy は任意）
cargo build --release
cargo build --release --locked --manifest-path scripts/load/loadgen/Cargo.toml --target-dir target/loadgen
SIZE_MIB=256 REPEAT=1 DURATION=5 SOAK_SECS=60 scripts/load/run.sh      # root なし（ユーザー名前空間）
sudo -E env "PATH=$PATH" SOAK_SECS=3600 scripts/load/run.sh            # 開けるファイルの数・ソケットのバッファを上げられる
scripts/load/report.py load-results/results.json old/results.json      # 2 回の結果を比べる
```

root なしで動かすにはユーザー名前空間が要る（Ubuntu 24.04 以降は `sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0`）。netem には `sch_netem` のモジュールが要る（Ubuntu では `linux-modules-extra-$(uname -r)`）。結果は `load-results/` の `results.json`（すべての値）と `summary.md`（表）。

### CI

`.github/workflows/load.yml` は手動（Actions の画面か `gh workflow run load.yml`。大きさ・回数・秒数・接続数・soak の秒数・netem の条件・シナリオを指定できる）でだけ動かす。重く長いので定期や PR では動かさない（オーナーが頼んだときに回す）。必須のチェックでもない。

- `load (clean)`：netem なしで全シナリオ（既定 2 GiB × 3、接続 5000、soak 10 分）
- `load (netem)`：`delay 5ms loss 0.1%` で `tcp`・`verify`・`tls`・`http`・`udp`・`latency`（512 MiB）

ジョブは Alpine のコンテナ（musl。リリースのバイナリと同じ libc）で、rproxy も musl でビルドする。musl の malloc は glibc のより遅いので、結果の頭に各ビルドの libc とアロケータ（バイナリから読む）を書く。比べるのは libc とアロケータが同じもの同士にする（違えば「Builds compared」に注意を出す）。

結果は artifact（`load-clean` / `load-netem`、90 日）とジョブのサマリーに残す。前回の成功した手動の実行（master を先に、なければほかのブランチ）の artifact を取ってきて、差分を表に出す。ランナーは 4 コアの共有の VM なので、1 回だけの差は気にせず、続けて出る変化を見る。

### 高速化の案を比べる（`perf/<topic>` のブランチ）

高速化・メモリの削減の案は、案ごとに `perf/<topic>` のブランチ（例 `perf/splice`・`perf/ktls`・`perf/mimalloc`）にして、Load ワークフローで master と比べる。案が増えればブランチも増える。

```bash
gh workflow run load.yml -f refs=master,perf/splice,perf/sockmap
gh workflow run load.yml -f refs=master,perf/mimalloc -f scenarios=memory,soak -f soak_secs=1800
```

- `refs`（カンマ区切り。既定 `master`）の各 ref をそれぞれビルドし、同じランナーで同じシナリオを動かす。ランナーの揺れがどれにも同じように効くように、シナリオ（とその中の繰り返し）ごとに ref を順に回す（A, B, C, A, B, C, …）。rproxy はビルドごとに別のアドレス（10.71.1.11〜）で同時に起動しておき、測るものだけに流す（`memory`・`soak` はビルドごとに新しく起動する）
- `summary.md` の先頭に「Builds compared」：シナリオごとに ref ごとの列を並べ、最初の ref（基準）に対する差分を出す。JSON は全体の `results.json` と ref ごとの `results-<ref>.json`（`/` は `_`）
- ref が増えるほど時間がかかる（soak はビルドごと）。必要なシナリオだけを `scenarios` で選ぶ
- `profile: true`（#195）：`load (clean)` で HTTP の小さなリクエスト（HTTP/1.1・h2c・h2 over TLS）の間、rproxy を `perf record -g`（499 Hz）で記録し、artifact の `profile/` にフレームグラフ（`<ケース>-<ターゲット>.svg`）と重い関数の一覧（`.txt`、`perf report` の self と children）を残す。スタックを辿れるように、このジョブだけフレームポインタ（`-C force-frame-pointers=yes`）・シンボル・行の情報つきでビルドする（リリースは今までどおり strip）。記録の負荷もあるので、数字はふだんの実行と比べない（比べる計測は `profile` なしで別に回す）。手元では `PROFILE=1 FLAMEGRAPH=<brendangregg/FlameGraph のディレクトリ>`（`perf` が要る）
  ```bash
  gh workflow run load.yml --ref perf/h2-cpu -f refs=master,perf/h2-cpu -f scenarios=http -f profile=true
  ```
- ワークフローの手動実行は、既定のブランチ（master）にあるワークフローだけが Actions の画面・`gh workflow run` に出る。スクリプト（`scripts/load/`）は実行したブランチ（`--ref`。既定は master）のものを使う

`scripts/soak.py`（上の「長時間の負荷テスト」）は loopback で接続の開け閉めを中心にした soak（手動）で、そのまま残している。

## ファジング（Fuzz ワークフロー）

インターネットから届くものを自前で読んでいる部分を、[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz)（libFuzzer）で確かめる（#162）。panic・範囲外の読み出し・止まらないループ・メモリの使い過ぎを探す。`fuzz/` は独立したクレート（自分の `Cargo.toml`・`Cargo.lock`・workspace）で、リポジトリの直下の `cargo build`・`cargo test`・`cargo deny` には入らない。

| ターゲット | 対象 | 入力の形 |
|---|---|---|
| `tls_client_hello` | `tls::sni`：TLS の ClientHello（レコード、ハンドシェイク、本体） | バイト列そのまま |
| `udp_sni` | `tls::udp_sni` の `Sniffer`：DTLS の ClientHello の断片と QUIC v1 / v2 の Initial | データグラムごとに 16 ビットの長さを前に付ける |
| `quic_initial` | 同じく QUIC。ファザーが選んだフレームを Initial の鍵で暗号化して渡す（AEAD の内側のフレームの解析と CRYPTO のつなぎ合わせまで届くように） | フラグ（v2）、DCID、（パケット番号、フレーム）の並び |
| `proxy_header` | `net::source`：転送先へ書く PROXY protocol v1 / v2 のヘッダ。どんなアドレス・TLS の情報でも正しい形で、読み戻すと同じになることを確かめる | `arbitrary` |
| `proxy_header_in` | `net::proxy_in::parse`：前段から受け取る PROXY ヘッダ（#296）。どんなバイト列でも panic せず、ヘッダは上限（v1 107・v2 16 + 4096 バイト）と入力より長くならず、ヘッダのバイトだけでも同じ答え、短い部分は続きを待ち、`classify` と食い違わず、読んだアドレスを rproxy が書き直して読み戻すと同じ。同じバイト列を `udp` のデータグラムとして（#312、`parse_dgram`・`datagram`）：続きを待つことはなく、受け付けるのは v2 の DGRAM（と `LOCAL`・`UNSPEC`）だけ、ヘッダはデータグラムの中で終わり、rproxy の DGRAM のヘッダは読み戻すと同じ | バイト列そのまま |
| `matcher` | `l7::matcher`：`match` の式の解析と評価 | 式、続けて 1 行ずつホスト・パス・クエリ・メソッド・ヘッダ・クライアントの IP |
| `starttls` | `l4::starttls`：STARTTLS 前のクライアントとのやり取り、メールサーバの挨拶と EHLO の応答、平文での引き継ぎ | 先頭のバイト（プロトコル・STARTTLS 必須・1 回に読む量）、続けて相手が送るもの |
| `config` | `config::ConfigDoc::parse`（YAML / JSON）と、ルールごとの `RuleRequest::validate` | 先頭のバイト（偶数: YAML、奇数: JSON）、続けて文書 |
| `dns_response` | `acme::dnsq::parse_response`：DNS-01 で読む DNS の応答（CNAME・SOA・TXT、名前の圧縮とそのループ） | バイト列そのまま |
| `tsig_answer` | `acme::rfc2136::verify_answer`：RFC 2136 の UPDATE への応答の TSIG（署名のないもの・作ったものが通らないこと） | バイト列そのまま |
| `http_url` | `net::url::parse`：rproxy がつなぐ http(s) の URL（#324。設定・API と、OIDC の discovery・ACME のディレクトリのようにインターネットから届くもの）。受け付けた URL は空でないホストと 1〜65535 のポートを持ち、`http::Uri` が同じように読み、読み直しても同じ | バイト列そのまま（UTF-8） |
| `dpdk_packet` | `rproxy_dpdk::packet` と転送の `rproxy_dpdk::engine`：DPDK の道が受け取るフレーム（Ethernet・ARP・IPv4・UDP・ICMP の echo）。チェックサムの正しい UDP は、書き換えて送ってもチェックサムと中身が正しいまま | フレームごとに 16 ビットの長さを前に付ける |

入力の種は `fuzz/seeds/<ターゲット>/`（`python3 fuzz/gen_seeds.py` で作り直せる。TLS の ClientHello は Python の ssl、QUIC は `tests/fixtures/quic` の RFC 9001 / 9369 の例、設定は `contrib/rproxy.example.yaml` と `docs/en/` の例）。

`.github/workflows/fuzz.yml` が、`src/`・`crates/`・`fuzz/` を変えた PR で各ターゲットを 60 秒、毎日 10 分動かす（必須のチェックではない）。CI は Alpine（musl）なので sanitizer なし（`--sanitizer none`。Rust の AddressSanitizer は glibc のターゲットにしかない）で、debug assertions（整数のあふれの検査）を有効にする。ターゲットのパーサーは unsafe のない Rust なので、範囲外へのアクセスは sanitizer がなくても境界の検査で panic になる。毎日の実行で育てたコーパスは Actions のキャッシュに残し、次の実行の種にする。落ちたら `fuzz-artifacts-*` の成果物に入力が残るので、`cargo +nightly fuzz run <ターゲット> <入力のファイル>` で再現し、直したらその入力を単体テストに足す。

手元では（nightly と C/C++ コンパイラが要る）：

```bash
cargo install cargo-fuzz
cargo +nightly fuzz run matcher fuzz/corpus/matcher fuzz/seeds/matcher -- -max_total_time=60
```
