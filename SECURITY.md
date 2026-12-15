# セキュリティポリシー / Security policy

English follows the Japanese.

## 脆弱性の報告

脆弱性は公開の issue・プルリクエスト・ディスカッションではなく、**非公開で** 報告してください。

GitHub の非公開の脆弱性報告（private vulnerability reporting）を使います。リポジトリの **Security** タブの
**Report a vulnerability**（<https://github.com/max3584/rproxy-api/security/advisories/new>）から送ってください。
報告はメンテナーにだけ見えます。

分かる範囲で次を書いてください。

- 影響のある版（`rproxy-api --version`、または `GET /capabilities` の `version`）かコミット、インストールの方法（apt・リリースのバイナリ・コンテナ）、cargo の機能（`kernel-offload` など、自分でビルドしたとき）
- 攻撃者にできること（例：制御 API の認証やトークンのスコープ・持ち主の制限を越える、転送で他人の通信を読む・偽る、サーバを落とす・止める、メモリを使い尽くさせる、自動更新に署名のないものを入れさせる）
- 再現の手順か入力（設定・API のリクエスト・パケットの並び・ファジングの入力・テストなど）

## 対応の目安

少人数で、できる範囲で保守しているプロジェクトです。有償のセキュリティチームや報奨金はありません。目安は次のとおりです。

- 7 日以内に受け取ったことを返す
- 30 日以内に、確かめた結果（脆弱性かどうか）と深刻度の見立てを返す
- 直した版を出したら GitHub のセキュリティアドバイザリを公開する。報告者が望まない限り、報告者の名前を載せる

直す前に公開しないでください。公開の日は相談して決めます。7 日たっても返事がなければ、同じ報告に催促を書いてください。

## サポートしている版

直すのは最新の 0.5.x のパッチだけです。古いパッチ・0.4.x 以前には出しません。最新のパッチに上げてください
（同じ X.Y の中のパッチは引き継ぎで入れ替えられます。[docs/UPGRADE.md](docs/UPGRADE.md)）。

| 版 | 直す |
|---|---|
| 0.5.x の最新のパッチ | はい |
| 0.5.x の古いパッチ | いいえ（最新に上げる） |
| 0.4.x 以前 | いいえ |

## 配布物の署名

- **リリースのファイル**：GitHub Releases のバイナリ・`manifest.json`・`SHA256SUMS`・`releases.json` には minisign の署名（`.minisig`）を付けています。公開鍵と確かめ方は [docs/UPGRADE.md の「リリースの鍵」](docs/UPGRADE.md)。自動更新（`RPROXY_UPDATE`）は署名の合わないものを実行しません。
- **apt リポジトリ**（<https://max3584.github.io/rproxy-api/>）：索引（`InRelease`・`Release.gpg`）を GPG で署名しています。鍵（`rproxy-archive-keyring.gpg`）と `signed-by=` の使い方は [docs/APT.md](docs/APT.md)。

## 範囲

対象：このリポジトリのコード（`rproxy-api` と、同じ .deb に入る `rproxy-traefik`）、リリースのバイナリ・.deb・apt リポジトリ、インストーラ（`scripts/install.sh`）、systemd のユニットなど同梱の設定。例えば：

- ネットワークや制御 API からの入力によるメモリの安全性の破れ・panic・際限のないメモリの確保やループ
- 制御 API の認証・認可の抜け（トークン・スコープ・持ち主・ポートの制限、mTLS、失敗の多い送信元の締め出し）
- TLS・DTLS・STARTTLS・ACME・PROXY protocol の扱いの誤り、秘密の漏れ（ログ・エラー・API の応答）
- 自動更新・リリース・apt の署名の確かめ方の穴
- 一般的な設定を安全でなくする既定値

対象外（それぞれの上流へ報告してください）：

- 依存するもの（rustls・aws-lc-rs・tokio・hyper など）の脆弱性。rproxy-api の使い方でそれが届くなら、こちらにも知らせてください
- 管理 UI（[TCP-UDP-rproxy-ui](https://github.com/max3584/TCP-UDP-rproxy-ui)）。その UI のリポジトリへ
- 試験・計測のためだけのもの（`tests/`・`fuzz/`・`benches/`・`examples/`・`scripts/load/`・`scripts/interop/`、テスト用の cargo の機能 `offload-verify`）
- 処理させる量より多い通信が要るサービス妨害（ただの大量の送信）。守りの設定は下の文書

## 関連する文書

- 運用での守り（トークン・CrowdSec・GeoIP・ルールが指すファイル）：[docs/GUIDE.md の「7. 守り」](docs/GUIDE.md)
- 必要な権限と、権限を減らした動かし方：[docs/PERMISSIONS.md](docs/PERMISSIONS.md)
- これまでのセキュリティレビューと直したこと：[docs/DESIGN-v0.4.md の「17. v0.4.0 のセキュリティレビューで直したこと」](docs/DESIGN-v0.4.md)、[docs/DESIGN-v0.5.md の「9.7 セキュリティの見直し」](docs/DESIGN-v0.5.md)
- 自動更新の確かめ方：[docs/UPGRADE.md](docs/UPGRADE.md)

---

## Reporting a vulnerability

Please report vulnerabilities **privately**, not in a public issue, pull request or discussion.

Use GitHub's private vulnerability reporting: on the repository's **Security** tab, choose
**Report a vulnerability** (<https://github.com/max3584/rproxy-api/security/advisories/new>).
Only the maintainers see the report.

Please include what you can of:

- the affected version (`rproxy-api --version`, or `version` in `GET /capabilities`) or commit, how it was installed (apt, a release binary, a container), and the cargo features in use (such as `kernel-offload`, for your own builds);
- what an attacker can do (for example: get past the control API's authentication or a token's scope, ownership or port limits, read or forge someone else's forwarded traffic, crash or hang the server, exhaust its memory, make the self-update run something unsigned);
- the steps or input that reproduce it (settings, API requests, a sequence of packets, a fuzz input, a test).

## What to expect

This is a small project maintained on a best-effort basis; there is no paid security team and no bug bounty. The aim is:

- to acknowledge a report within 7 days;
- to confirm or reject it, with a first assessment of its severity, within 30 days;
- to publish a GitHub security advisory once a fixed release is out, crediting the reporter unless they ask not to be named.

Please do not disclose the problem before it is fixed; we will agree on a date with you. If you do not hear back within 7 days, please send a reminder on the same report.

## Supported versions

Only the latest 0.5.x patch release gets security fixes. Older patches and 0.4.x or earlier are not patched: upgrade to the latest patch
(patches within the same X.Y can be swapped in with a handoff; [docs/en/UPGRADE.md](docs/en/UPGRADE.md)).

| Version | Supported |
|---|---|
| latest 0.5.x patch | yes |
| older 0.5.x patches | no (upgrade to the latest) |
| 0.4.x and earlier | no |

## Signed releases

- **Release files**: the binaries, `manifest.json`, `SHA256SUMS` and `releases.json` on GitHub Releases carry minisign signatures (`.minisig`). The public key and how to verify are in [docs/en/UPGRADE.md, "Release key"](docs/en/UPGRADE.md). The self-update (`RPROXY_UPDATE`) never runs anything whose signature does not verify.
- **apt repository** (<https://max3584.github.io/rproxy-api/>): the indexes (`InRelease`, `Release.gpg`) are signed with GPG. The key (`rproxy-archive-keyring.gpg`) and how to use it with `signed-by=` are in [docs/en/APT.md](docs/en/APT.md).

## Scope

In scope: the code in this repository (`rproxy-api`, and `rproxy-traefik`, which ships in the same .deb), the release binaries, the .deb packages and the apt repository, the installer (`scripts/install.sh`), and the bundled settings such as the systemd units. For example:

- memory unsafety, panics, unbounded allocation or unbounded loops caused by input from the network or the control API;
- holes in the control API's authentication and authorization (tokens, scopes, ownership and port limits, mTLS, locking out sources that keep failing);
- mistakes in the handling of TLS, DTLS, STARTTLS, ACME or the PROXY protocol, and leaks of secrets (in logs, errors or API responses);
- holes in how the self-update, the releases or the apt repository check signatures;
- defaults that make a typical configuration insecure.

Out of scope here (please report them upstream instead):

- vulnerabilities in dependencies (rustls, aws-lc-rs, tokio, hyper and so on); tell us too if rproxy-api uses them in a way that makes the issue reachable;
- the management UI ([TCP-UDP-rproxy-ui](https://github.com/max3584/TCP-UDP-rproxy-ui)): report it in that repository;
- what exists only for testing and measuring (`tests/`, `fuzz/`, `benches/`, `examples/`, `scripts/load/`, `scripts/interop/`, and the testing-only cargo feature `offload-verify`);
- denial of service that needs more traffic than the work it causes (plain flooding); the documents below describe the protections to configure.

## Related documents

- Protections in operation (tokens, CrowdSec, GeoIP, files that rules point to): [docs/en/GUIDE.md, "7. Security"](docs/en/GUIDE.md)
- The permissions rproxy-api needs, and running with fewer: [docs/en/PERMISSIONS.md](docs/en/PERMISSIONS.md)
- Past security reviews and what was fixed: [docs/en/DESIGN-v0.4.md, "17. Fixes from the v0.4.0 security review"](docs/en/DESIGN-v0.4.md), [docs/en/DESIGN-v0.5.md, "9.7 Security review"](docs/en/DESIGN-v0.5.md)
- How the self-update verifies what it installs: [docs/en/UPGRADE.md](docs/en/UPGRADE.md)
