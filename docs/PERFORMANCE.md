English: [PERFORMANCE.md](en/PERFORMANCE.md)

# 性能の改善の記録（rproxy-api）

速さ・CPU・メモリのために試したことと、その結果の記録。採用したものだけでなく、**採用しなかったものと理由も残す**（同じことをもう一度試さないため、条件が変わったときに見直すため）。
進め方はマイルストーン「performance」とラベル「area: performance」。測り方は [TESTING.md](TESTING.md) の「負荷・soak のテスト」（`load.yml`、`refs` で複数のブランチを同じランナーで交互に測る）。

## 測る条件と読み方の注意

- GitHub のランナー（4 vCPU）の中の、ネットワーク名前空間と veth の仮想の回線。実際の NIC では差が小さくなる見込み。
- 同じランナーでも実行ごとに速さが大きく揺れる（同じ master が 27k〜58k req/s）。**比べてよいのは同じ実行の中の列どうしだけ**。同じものを 2 つ並べたときの揺れは約 5%。
- `load.py` の h2load は、#197 より前は遅延の記録を同じファイルに追記していた。**それより前の実行の HTTP の p50 / p99 は、表の先頭の列以外は正しくない。**
- `load.yml` の同時実行のグループは、#200 より前はブランチ単位で、同じブランチから起動した実行が取り消し合っていた。
- 調べたほかのプロジェクト（HAProxy・nginx・Envoy・Pingora・linkerd2-proxy・Cilium など）のやり方は、#184・#185・#194・#195 の issue のコメントにまとめた。

## 基準（v0.3.17 / v0.3.18 の時点）

| 項目 | 直結 | rproxy | HAProxy |
|---|---|---|---|
| TCP 1 本 | 28 Gbit/s | 6〜7 Gbit/s | 10.6 Gbit/s |
| L4 の CPU あたりの転送量 | – | 0.65〜0.85 GiB/CPU 秒 | 1.2〜1.3 |
| HTTP/2 の小さいリクエスト | – | 約 30k req/s | 約 90k req/s |
| TCP の接続 1 本あたりのメモリ | – | 17.7 KiB（待機中）/ 25.7 KiB（転送中） | 約 3.3 KiB |
| UDP 64 バイトの全力 | 約 47 万 pps | 約 24 万 pps（取りこぼしはカーネルの受信バッファ） | – |

## 採用したもの（v0.3.19）

| 変更 | PR | 効果（v0.3.18 との比べ） | 気をつけること |
|---|---|---|---|
| TCP の転送のバッファを必要なときだけ持つ（`src/l4/relay.rs`） | #198 | 接続 1 本あたり 7.5 KiB（-58〜71%）、TCP 1 本 2 倍以上 | バッファは 32 KiB。TLS は 8 KiB ずつ読む（16〜32 KiB で読むと TLS 終端が 14〜25% 遅くなった） |
| 大きな転送だけ splice(2)（`src/l4/splice.rs`） | #202 | 大きな転送の CPU あたりの量が約 7 倍（#198 と合わせて）、TCP 8 本 3.7 倍 | plain の TCP だけ。32 KiB の読み込みが 4 回続けて満杯になったら切り替える。パイプは待機中に返す。root 以外では `pipe-user-pages-soft` に注意 |
| HTTP/2 の CPU（転送先の接続の使い回し・リクエストごとの処理の省略） | #197 | HTTP/2 +50〜60%、遅延 -30% 前後 | 待機中の転送先の接続はサーバごとに最大 1024 本、4 秒で閉じる。高い負荷の間はピークのメモリが増える |
| UDP のまとめ読み・まとめ書き（`recvmmsg` / `sendmmsg`）と大きな受信バッファ | #199 | 届く量 +65%、取りこぼし 57% → 21% | ソケットの分割（`SO_REUSEPORT`）は既定で 1 本（下の「採用しなかったもの」） |
| mimalloc を選べるようにする（`--features alloc-mimalloc`） | #201 | HTTP +9〜26%、CPU あたり +17〜31% | 既定は musl の malloc のまま（下） |

## 採用しなかったもの

### rustls の暗号の実装を aws-lc-rs にする（#196、閉じた）
- **試したこと**：rustls・tokio-rustls・quinn の暗号の実装を ring から aws-lc-rs に替えた。
- **結果**（run 37386709216）：TLS 終端の速さ -3%、ハンドシェイク/秒 -6%、**ハンドシェイクの CPU あたり +22%**、HTTP/2 over TLS +3%（揺れの範囲）。バイナリが 5〜14% 大きくなり、RSS +2 MiB、ビルド +30〜50 秒。dtls が ring に依存するので暗号のライブラリが 2 つになる。
- **理由**：ring も AES-NI / VAES を使っており、暗号の計算はボトルネックではなかった（TLS 終端が遅いのはレコードの処理とコピー）。
- **気付いたこと**：rustls の `ring` と `aws-lc-rs` の feature が両方有効になると、既定のプロバイダを選べずに DTLS の mTLS の検証で panic する。ring だけの今は起きない。
- **見直す条件**：ハンドシェイクが非常に多い使い方、耐量子の鍵交換（X25519MLKEM768）が必要になったとき。
- **その後**：v0.4.25（#439）で、耐量子の鍵交換（X25519MLKEM768）のために aws-lc-rs に替えた（速さのためではない）。上の panic は、起動時に rproxy のプロバイダを rustls の既定に入れて避けた（`tls::install_default_provider`）。v0.5.3 で webrtc-rs の `dtls` を外し、rustls は aws-lc-rs だけで組まれるので、既定を入れる処理も外した。ring は minisign・OIDC などのために残る。

### kTLS（#204、閉じた）
- **試したこと**：TLS 終端の L4 で、rustls のハンドシェイクの後に鍵を取り出し（`dangerous_extract_secrets`）、`TCP_ULP tls` と `TLS_TX` / `TLS_RX` に渡して平文で読み書きする。TLS 1.2 / 1.3 × AES-GCM 128/256 / ChaCha20 の 6 通りは正しく動いた。
- **結果**（run 37394020575）：CPU あたりの転送量 +3%、**速さ -18%**、ハンドシェイク +6%（揺れの範囲）。8 KiB のバッファのままでは -33%。
- **理由**：ring のユーザー空間の AES-GCM がカーネルと同じくらい速く、平文のコピーも残る。
- **残る制限**：クライアントからの KeyUpdate を受けると接続を切る（rustls の buffered API から次の鍵を取れない）。AES-GCM のレコード数の上限に近づいた接続も切る。
- **見直す条件**：splice と組み合わせて平文をユーザー空間に持ち込まない形（HAProxy 3.3 の kTLS + splice）を試すとき。

### 常に splice する（最初のバイトから）
- 小さなやり取りで CPU を余計に使う（64 バイトの往復、64 本で CPU あたり -12〜13%）。大きな転送が続くときだけ切り替える形（#202）にした。
- 最初の版は、使い回し用のパイプと待機中の接続のパイプで FD が増えた（待機中の接続 1 本あたり 6 本）。待機中に返す・プールを小さくする・使われなくなったら空にする形に直した。

### TCP の転送のバッファを 64 KiB にする
- 32 KiB よりわずかに速いだけで、iperf3 の 8 本で再送が 379 → 1,706 に増え、スレッドあたり最大約 2 MiB を余計に持つ。32 KiB にした。

### jemalloc
- armv7 向けにビルドできない（zig cc が jemalloc の `-mcpu` の指定を受け付けない）。Alpine のジョブすべてに `make` が要る。aarch64 では 16 KiB / 64 KiB ページのカーネル向けに `JEMALLOC_SYS_WITH_LG_PAGE` が要る。待機中の RSS が 2.4 倍で、soak で RSS が増え続けた（1.18）。mimalloc より速くもない。

### mimalloc を既定のアロケータにする
- 速さは上がる（HTTP +9〜26%）が、待機中のメモリ +8 MiB、負荷の後 +12 MiB。メモリを最小限にする方針なので、既定は musl のままにして選べるようにした（#201）。
- UDP のセッションの 64 KiB のバッファは、musl では使わないページが RSS に出なかったが、mimalloc では全部数えられた（1 万ポートの範囲で 650 MiB）。この受信バッファだけ `std::alloc::System` から取る（`RecvBuf`）。
- その後、musl でもセッションのバッファはメモリに出ていた（rproxy-gateway の負荷試験、ランダムな 12 万リクエスト：UDP のセッション 14,639 で VmRSS 867 MiB・anon 850 MiB、1 セッションあたり約 58 KiB）。平文のセッションは転送先の返事をワーカーのスレッドごとに 1 つのバッファで受けるようにした（#268）。同じ試験で UDP のセッション 23,080 で VmRSS 289 MiB・anon 272 MiB（1 セッションあたり約 12 KiB）。DTLS のセッションは今も 2 つずつ持つ。

### UDP のソケットを既定で分割する（`SO_REUSEPORT`）
- 分割（ワーカーの数）で届く量はさらに +3.5%、取りこぼし 45% → 34% だが、CPU が増え、CPU あたりの量は分割しないほうが上。受信が速くなった分、セッションの処理と受け側が詰まるようになった。既定は 1 本、`global.performance.udp_shards`（v0.4。`auto` でワーカーの数）か `RPROXY_UDP_SHARDS` で増やせる。コアに余裕のあるマシンで測ってから見直す。
- UDP の GRO / GSO（quinn-udp）は使っていない。quinn-udp は DF を立てる（`IP_MTU_DISCOVER`）ので、汎用の UDP の転送で動きが変わる。GRO は多数のクライアントからの小さなパケットにはほぼ効かない。

### HTTP/2 の大きな処理を Box に入れる
- memcpy を減らすつもりで入れたが、それだけでは効果がなかったので戻した（#197 の中で）。

### eBPF の sockmap で平文の L4 TCP をカーネルの中で中継する（#260、#265、閉じた）
- **試したこと**：rproxy がいつもどおり両側の TCP を張った後（ハンドシェイク・PROXY protocol・`source_ip`・`allow_from` / `crowdsec` / `limits` の判定はユーザー空間）、2 本のソケットを接続ごとの SOCKMAP（2 スロット）に入れ、`skb->local_port` で向きを決める小さな stream-verdict の BPF プログラム（BPF バイトコードを直接 bpf(2) で load）が相手側へ渡す。カーネルの中でソケットからソケットへ（システムコールもコピーもなし）。起動時にテストデータを流す試験（ループバックの組、64 KiB 超・分割・SHA-256・データと FIN を続けて）と、テスト用の常時の照合（`offload-verify`）で確かめた。CI のカーネル 6.17.0-azure、特権コンテナ。
- **途中で見つけて直したカーネルの癖**：
  1. リダイレクトで FIN が相手に届かない（ユーザー空間の read は EOF を返す）。→ データが相手の送信キューに入りきってから（`TCP_INFO` の受信量と、相手の acked + `TIOCOUTQ` を比べる）rproxy が `shutdown(SHUT_WR)`。リダイレクトはバックログを通るので、先に FIN を出すとデータを追い越す。
  2. 空の skb（FIN）をリダイレクトすると、カーネルのバックログが相手のソケットに EPIPE を付ける（送信が 0 を返すのを誤りとみなす。moved 458,866 / queued 458,865、差は FIN のシーケンス番号）。→ verdict で空の skb は `SK_PASS`。
  3. 両側が同時に閉じるとき、データが入りきった後の `shutdown` が ENOTCONN / EPIPE で失敗するのを中継の失敗とみなして RST していた。→ best-effort に。
  4. sockmap に入れる前に受信キューにたまっていたバイト（すぐ送るクライアント）を、ユーザー空間の read が拾っていた（verdict は次の data_ready でしか動かない）。→ 入れた直後に `SO_RCVLOWAT` を設定して verdict を走らせる。
- **採らなかった理由**（offload-verify を入れた `tests/integrity.rs` を sockmap で）：8 MiB を両方向へ同時に流す接続が 4 本並ぶケースで、ときどき 1 本が止まった。クライアント→転送先はリダイレクトした量 7,962,624 バイトに対し、転送先のソケットに入った量は 4,816,843 バイト。転送先の送信キューは空で、書いた分はすべて確認済み（TCP の流量制御ではない）。**約 3 MB が psock のリダイレクトのバックログに残ったまま 5 秒以上進まなかった**（転送先→クライアントも 64 KiB が残り、クライアント側のソケットに EPIPE）。
- **安全にできない理由**：止まった接続をユーザー空間に戻すと、バックログに残ったデータが捨てられる（途中で切れたものを完全に見せない約束を守れない）。起動時のテストデータでの試験では、この並列・両方向の詰まりを毎回再現できるとは限らない（短い試験・本物の rproxy での 256 KiB の往復はすべて通っていた）。Cilium が 1.14 で機能ごと消したのと同じ判断。
- **見直す条件**：バックログの詰まりが直ったカーネルがあり、かつ詰まりを再現するテスト（並列・両方向の大きな転送を offload-verify で照合）が通ること。
- **残したもの**：起動時の試験の枠組み・`--check-kernel`・`offload-verify` は AF_XDP（#260 の 3）と DPDK（#261）で使う。4 つの癖の直し方も、ソケットを渡す速い道を試すときの参考になる。

### AF_XDP で L4 の UDP を受け渡す（#260、#266、途中で止めた）
- **入れたもの**：ルールの UDP のポートだけを AF_XDP のソケットへ振り分ける XDP のプログラム（`bpf/xdp-redirect/`、aya-ebpf。ビルド済みのオブジェクトをコミット。CI の `bpf object (reproducible)` が、固定したツールチェーンでソースから同じバイトに作り直せることを確かめる）、UMEM と 4 つの ring（`src/net/offload/xdp/`、xdpilone）、フレームの解析と返信の組み立て、起動時の試験（`--check-kernel`）。cargo の機能 `kernel-offload`（既定のビルドとリリースには入らない）。
- **入れていないもの**：UDP のデータプレーン（`l4/udp.rs`）を AF_XDP に乗せる部分。試験に通っても起動時には使わず、`GET /capabilities` の `performance.xdp` は `active: false`（理由に「試験は通過、転送の処理はこのビルドにない」）。
- **止めた理由**（オーナーの決め）：効果を出すにはカーネルと NIC の調整が前提で、実機で測れる環境がない。転送の処理まで作っても、CI では正しさしか確かめられず、速さが上がるかは分からないまま本体の複雑さが増える。チューニングは別の機会にする。
- **本番で使うのに要る調整**（再開するときの前提）：
  - NIC とドライバ：ネイティブの XDP と AF_XDP の zero-copy に対応したもの（veth・多くの仮想 NIC は generic と copy だけで、遅い道になる）。
  - キュー：NIC の受信キューの数と RSS（どのキューに届くか）、割り込みを受ける CPU。**受信キューごとに AF_XDP のソケットを付ける**（プログラムは届いたキューのソケットへ渡す。付いていないキューに届いたパケットは普通の処理に流れる）。
  - 権限：`CAP_BPF`・`CAP_NET_ADMIN`・`CAP_NET_RAW`（Kubernetes では privileged）。
  - 測り方：同じ NIC で今の `recvmmsg` / `sendmmsg` と比べる（64 バイトの pps、取りこぼし、CPU あたりの量）。DPDK（#261）とも比べる。
- **起動時の試験でつまずいたこと**（CI、カーネル 6.17.0-azure、特権コンテナ）：
  1. `include_bytes!` で埋め込んだ BPF のオブジェクトは境界が揃わず、ELF の読み取りが失敗した（`error parsing ELF data`）。→ aya の `include_bytes_aligned!`。
  2. veth は既定で CPU の数だけキューを持ち、データグラムが 0 番以外のキューに届いて、キュー 0 のソケットに来なかった。→ 試験の veth はキュー 1 つで作る（本番では全部のキューにソケットを付ける）。
  3. veth の両端を同じネットワーク名前空間に置くと、カーネルは相手のアドレスもローカルとして直接届け、veth を通らない（プログラムが数えた UDP は 0）。→ 送り手を別の名前空間に分け、veth の片側をそちらに作る（`IFLA_NET_NS_FD`）。
  4. veth では zero-copy の bind は `Not supported`（copy で動く）。
  - 調べるために、プログラムの数（UDP を見た・ポートが一致した・振り分けに失敗した）とソケットの `XDP_STATISTICS` を、試験の失敗の理由に出すようにした。
- **再開するとき**：`perf/af-xdp` の続きで、(1) 全部の受信キューのソケット、(2) `l4/udp.rs` の受信・送信を XSK に（使えなければ今の道へ）、(3) `offload-verify` の照合（パケット数・バイト数・止まり・中身）、(4) integrity / UDP のテストを AF_XDP の道で、(5) 実機で測る。

### UDP の確立前の列（`ALL_UNREPLIED`）を prefix で複数のテーブルに分ける（#367、出さなかった）
- **測ったこと**：`benches/udp_sessions.rs`。新しいセッション 1 つを、ルールの列とプロセス全体の列（`ALL_UNREPLIED`、Mutex 1 つ）に入れる時間を、1・2・4・8 スレッド（スレッドごとに別のルール）で（12 コア、ソケットなし）。全体の列に入れない場合（`rule_only`）を共有のロックのない基準にする。
- **競合は実在する**：1 セッションあたり（全スレッドの wall time ÷ セッション数）、全体の列ありは 1 スレッド 0.60 µs → 2 スレッド 1.12 → 4 スレッド 1.41 → 8 スレッド 1.48 µs（スレッドが増えても 1 秒あたりのセッション数は 166 万から 68 万に減る）、`rule_only` は 0.51 → 0.27 → 0.14 → 0.08 µs と線形に伸びる。
- **試した直し**：全体の列を、送信元の prefix のハッシュ（プロセスごとの鍵）で `PROCESS_TABLES` 個のテーブルに分ける（prefix は必ず 1 つのテーブルなので、prefix ごとの数・追い出しは今と同じ。全体で一番古いもの・一番多い prefix は、枠に達したときだけテーブルを 1 つずつ見て決める。ロックは重ねない）。結果（1 スレッド / 8 スレッド、µs）：1 テーブル 0.64 / 1.60、2 テーブル 0.72 / 1.03、4 テーブル 0.84 / 0.70、8 テーブル 0.85 / 0.53、16 テーブル 0.88 / 0.47。
- **出さなかった理由**：
  - 8 スレッドで 3 倍以上速くなるが、1 スレッドは 20〜40 % 遅くなる（原因は分からない。ハッシュの計算ではなく、セッションがテーブルに散ること：`index` を常に 0 にすると戻る）。
  - 実際の新しい UDP のセッションは、転送先への UDP ソケットを作る（`socket`・`connect`）ので 1 つ 10 µs 以上かかる。この列に入れる 0.1〜1.5 µs は 1 桁小さく、競合が処理の天井になるのは 1 秒あたり約 60 万セッションを超えるときで、その前にソケットの作成が天井になる。端から端では差が測れない見込み。
  - 全体で一番古いもの・一番多い prefix の判断がテーブルをまたぐ近似になる。これは偽装した送信元の洪水への守り（#354・#366）の核心で、効果が測れないものに払う代償として大きい。
- **見直す条件**：端から端の洪水（新しい送信元から 1 秒あたり数十万のセッション）で、プロセス全体のロックがプロファイルの上位に出たとき。実験は `perf/unreplied-shards` のブランチ（出していない）。

### 調べただけで試していないもの
- **io_uring**：Google が本番のサーバで無効にしている。公開されている性能値も限られる。
- **XDP・busy poll**：GitHub のランナーでは確かめにくい。
- **thread-per-core のランタイム**：Pingora も既定は work stealing。TCP / HTTP は今のまま。

## 実験中：DPDK のデータプレーン（#261）

NIC をカーネルから外して DPDK の PMD でユーザー空間から直接扱い、L4 の UDP の転送の上限（pps・遅延）がどこまで上がるかを確かめる実験。**採否は実機の数字を見て決める**（GitHub のランナーで確かめられるのは正しさだけ）。

### 形
- 別のビルドだけ：cargo の機能 `dpdk`（`cargo build --release --features dpdk`。DPDK 22.11 以降の `pkg-config libdpdk` が要る）。既定のビルドと 6 つのリリースのターゲット（musl・armv7）には入らない。配るなら x86_64 / aarch64 の glibc の別の成果物（DPDK を動的にリンク。採ると決めたとき）。
- C は `crates/rproxy-dpdk/src/shim.c` の薄い包み（DPDK の速い道の関数は static inline なので）だけ。フレームの解析・書き換え・セッション・ARP は Rust（`crates/rproxy-dpdk` の `packet`・`engine`）で、DPDK なしで単体テストとファジング（`dpdk_packet`）を回す。
- UDP だけ。TCP はユーザー空間の TCP スタックが要るので扱わない（TCP は #260 の eBPF で）。L7・TLS・制御 API はカーネルのまま。
- どのルールが DPDK を通るか：**待ち受けのアドレスが DPDK のポートのアドレスである UDP のルール全部**（そのアドレスはカーネルにないので、ほかに選びようがない）。ルールごとの `performance: dpdk` は要らないと考える（同じアドレスでカーネルと分ける意味がない）。DPDK の道ができないこと（`source_ip` の PROXY protocol・transparent、`tls` の DTLS / sni、`http`）を使うルールは、そのアドレスでは作れない（`bind_failed` に理由）。`allow_from`・`geoip`・`crowdsec`・`limits`・`bandwidth`・ポートの範囲・`targets` / `balance` / ヘルスチェック・`udp_idle_secs`・統計・`conn.open` / `conn.close` のログはカーネルの道と同じ（ログに `path: dpdk`）。
- 仕組み：クライアントごとのセッションに、送信元のアドレスの NAT のポート（32768〜60999、ルールのポートは除く）を 1 つ割り当て、転送先からの返事をそのポートで受けてクライアントに返す（カーネルの道の接続した上りのソケットと同じ形）。ARP（自分のアドレスへの問い合わせに答える・転送先 / ゲートウェイの MAC を問い合わせる）と ping への返事は自分でする。IPv4 だけ（IPv6・VLAN・IP の断片は捨てる）。lcore ごとに RX キューを受け持ち、TX キューは lcore ごとに 1 つ（`tx_queues` は lcore の数以上）。ルールの表は lcore ごとの写し（版が変わったときだけ取り直す）、セッションは NAT のポートごとの Mutex（ほかの lcore と同じセッションを触るときだけ競合）。
- 起動時の確かめ（オーナーの決め、#260 と同じ枠組み `net::offload::probe`）：ヒュージページ → EAL → mempool → **rproxy のループバックのポート（`net_ring_rpchk`）に、本物の mbuf でテストのデータグラムを通して比べる**（ARP の両向き、クライアント → 転送先の 8 種類の大きさを `burst` 個、転送先からの返事。アドレス・ポート・MAC・チェックサム・中身）→ 設定のポートを開く（リンクの状態）。どれかが通らなければ使わず（`reason`）、カーネルの道に戻る（`fallback: false` なら起動を止める）。結果は `performance.probe`（`feature: dpdk`）、`degraded`（`part: global.performance.dpdk`）、`GET /capabilities` の `performance.dpdk`、`rproxy-api --check-kernel` の表（`dpdk.enabled=true` の行と各段階）。
- 動いている間は数えたり見張ったりしない。異常を扱ったときだけ今のログの決まりで出す（TX キューがいっぱい：`dpdk.tx_full` を debug、転送先の MAC が分からない・NAT のポートが尽きた：そのデータグラムを `stats.dropped`）。

### CI（正しさだけ）
`.github/workflows/dpdk.yml`（ランナーの VM、Ubuntu の `libdpdk-dev`）：
- `crates/rproxy-dpdk` の単体テスト（DPDK なし）と `tests/ring.rs`（root なし・`--no-huge`）：起動時の確かめを `net_ring` に、lcore のループを `net_memif` の組に通す（500 個のデータグラムの往復を比べる）。
- `scripts/test-dpdk.sh`（sudo・ヒュージページ）：本物の `rproxy-api` を `net_tap`（`dtap0`）と `net_af_packet`（veth）の 2 つのポートで動かし、カーネルの UDP のソケット（エコーのサーバとクライアント 20 個 × 70 個のデータグラム、0〜1472 バイト）と往復させて中身を比べる。ポートをまたぐルール（クライアントは af_packet、転送先は tap）、ポートの範囲、ping、`GET /capabilities`、`--check-kernel`、使えないときの `fallback`（`true` で degraded、`false` で起動しない）も。
- ランナーの数字は DPDK の速さについて何も言わない（仮想の NIC・共有の CPU）。ここには書かない。

### 実機での測り方（オーナーが手で回す）
1. **準備**（root）
   - ヒュージページ：`echo 1024 > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages`（2 GiB。mempool の 65535 mbuf で約 160 MiB）。1 GB のページは起動時に `default_hugepagesz=1G hugepagesz=1G hugepages=4` を付けて `hugepages: {size: 1GB}`。
   - CPU：転送の lcore を専有させる。カーネルの起動の引数に `isolcpus=2-5 nohz_full=2-5 rcu_nocbs=2-5`（lcore と同じ CPU）を付けるのが確実。rproxy のワーカーは `global.performance.cpu_affinity` で lcore 以外の CPU に（重なると設定の誤り）。同じ NUMA ノードの CPU と NIC を使う（`cat /sys/bus/pci/devices/0000:3b:00.0/numa_node`）。
   - NIC を vfio-pci に付け替える（このポートはカーネルから見えなくなる。**SSH・管理の通信は別の NIC で**）：
     ```sh
     modprobe vfio-pci
     ip link set ens1f0 down
     dpdk-devbind.py --bind=vfio-pci 0000:3b:00.0      # 戻すとき：dpdk-devbind.py --bind=ixgbe 0000:3b:00.0（元のドライバ）
     dpdk-devbind.py --status
     ```
     IOMMU が要る（`intel_iommu=on iommu=pt` / AMD は既定）。仮想マシンなら `vfio-pci` の no-IOMMU（`echo 1 > /sys/module/vfio/parameters/enable_unsafe_noiommu_mode`）か virtio の PMD。Mellanox（mlx5）は付け替えずに bifurcated のまま使える（`pci` にアドレス、ドライバは mlx5_core のまま）。
2. **設定**（`RPROXY_CONFIG`）
   ```yaml
   global:
     performance:
       cpu_affinity: "0-1"          # rproxy のワーカー（lcore と重ねない）
       dpdk:
         enabled: true
         lcores: "2-5"              # 最初の CPU が main lcore（転送もする）
         eal_args: ["--in-memory", "--file-prefix=rproxy"]
         ports:
           - pci: "0000:3b:00.0"
             rx_queues: 4           # lcore の数に合わせる（RSS で lcore に配る）
             tx_queues: 4           # lcore の数以上
             rx_desc: 1024
             tx_desc: 1024
             addresses: ["198.51.100.2/24"]
             gateway: 198.51.100.1  # 別のネットワークの転送先・クライアントへの次の宛先
         mempool: { mbufs: 65535, cache: 256 }
         hugepages: { size: 2MB }
         burst: 32
         fallback: false            # 測るときは、使えなければ起動しないほうが分かりやすい
   rules:
     - { protocol: udp, listen_addr: 198.51.100.2, listen_port: 5300, remote_addr: 198.51.100.10, remote_port: 5300 }
   ```
   `sudo rproxy-api --check-kernel --config rproxy.yaml` で先に確かめる（表の `dpdk.enabled=true` が `usable`、段階ごとの結果）。起動したら `GET /capabilities` の `performance.dpdk.active` と `mode`（DPDK の版・lcore・ポートのリンク）。
3. **比べ方**：同じマシン・同じ相手で、(a) 今の道（NIC をカーネルに戻し、同じアドレスで `udp_shards`・`busy_poll_usecs` を変えて最良のもの）、(b) DPDK の道（lcore 1・2・4）を交互に測る。負荷は別のマシンから（`pktgen-dpdk`・TRex、なければ `scripts/load/loadgen` の `udp-flood`（`--sources`・`--size 64`・`--pps 0`・`--threads`）を送る側、`udp-sink` を転送先で。`load.py` の「64 B max rate」と同じ道具）。見るもの：64 バイトの最大の pps と取りこぼし（送った数と転送先が受けた数）、1472 バイトの Gbit/s、p50 / p99 の遅延（往復）、lcore 以外の CPU 使用率、セッション（クライアントの数）1・1,000・100,000。`/rules` の `stats`（rx/tx バイト・`dropped`）と転送先の受信数を突き合わせる。
4. **結果をここに書く**（採らなかった場合も理由と一緒に）。

### 今の判断
- 実装と正しさの確かめまで。速さの数字はまだない（実機待ち）。
- 採るかどうかの目安：同じ NIC で、AF_XDP（#260 の段階 1、zero-copy）が DPDK の 64 バイトの pps の 7〜8 割以上に届くなら、**AF_XDP を採り DPDK は採らない**（NIC をカーネルと共有できる・vfio の付け替えもヒュージページも別のビルドも要らない・TCP も同じ枠組み）。DPDK が明らかに上回り、NIC を専有できる使い方（UDP の大量の小さいパケットだけを受ける専用のホスト）があるときだけ、別の成果物（x86_64 / aarch64 の glibc）として配ることを考える。
- 分かっている制限：IPv4 だけ、IP の断片は捨てる、ジャンボフレームなし（mbuf 1 つに収まるものだけ）、転送先の MAC は ARP の返事・GARP からだけ覚え直す、NAT のポートは送信元のアドレスごとに約 28,000（セッションが多いならアドレスを足す）、UDP のチェックサムは確かめずに差分だけ直す（壊れたものは転送先のカーネルが捨てる。veth の相手側がチェックサムを「ハードウェア」に任せていると `net_af_packet` で読むフレームは途中の値なので、veth で試すときは相手側で `ethtool -K <veth> tx off`）、セッションの表は NAT のポートごとの Mutex（RSS で返事が別の lcore に着くとき競合する。速さが問題なら Toeplitz を計算して返事が同じキューに着く NAT のポートを選ぶ）。

## 次の候補
- カーネルでの転送（#260・#261、止めている）：AF_XDP は起動時の試験まで（上の「AF_XDP で L4 の UDP を受け渡す」）、DPDK は別のビルドで正しさを CI で確かめたところまで。どちらも NIC・キューの調整と実機での測定が要るので、チューニングは別の機会に。
- HTTP/2：プロファイルで残っているのは memcpy（約 11%）、アロケータ（約 12%）、カーネルの起床（約 7%）。h2 の書き込みをまとめて大きくする。
- 複数のコアの使い方（#194）：キューの深さで動きを変える（役ごとのパイプライン・コアごとの並列・バックプレッシャー）。
