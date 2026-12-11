English: [APT.md](en/APT.md)

# Debian パッケージと apt リポジトリ

## パッケージの中身

`cargo deb` で作る（設定は `Cargo.toml` の `[package.metadata.deb]`、スクリプトとユニットは `debian/`）。
リリースでは musl で静的リンクしたバイナリを使うので、Debian / Ubuntu のどのリリースでも同じパッケージが動く。

| パス | 内容 |
|---|---|
| `/usr/bin/rproxy-api` | 本体 |
| `/usr/lib/systemd/system/rproxy-api.service` | ユニット（`contrib/rproxy-api.service` と同じ内容で、`ExecStart` だけ `/usr/bin`） |
| `/etc/rproxy/rproxy.env` | 設定（conffile。アップグレードで書き換えた内容は保たれる） |
| `/etc/rproxy/tokens` | API のトークン。初回のインストール時に 1 つ生成する（`root:rproxy`、640） |
| `/var/log/rproxy/` | ログ（`rproxy.<日付>.log`、JSON Lines）。rproxy が日ごとに分け、`RPROXY_LOG_KEEP` を超えた古いものを消すので logrotate は不要 |
| `/usr/share/doc/rproxy-api/` | README、API.md、PROFILES.md、固定ルールの例 |

- インストール時に `rproxy` グループと `rproxy-api` システムユーザー（主グループ `rproxy`）を作る。v0.3 の `rproxy` ユーザーがあれば、uid を変えずに `rproxy-api` に改名する（ファイルの所有者はそのまま。改名のために一度止めて、終わったら起動する）。サービスはこのユーザーで動き、ユニットが `CAP_NET_BIND_SERVICE`（1024 未満のポート）と `CAP_NET_ADMIN`（`source_ip: transparent`）を与える（docs/PERMISSIONS.md）。
- インストールしただけでは有効にも起動にもしない（設定前に API が上がらないように）。`systemctl enable --now rproxy-api` で起動する。
- アップグレードでは、動いていれば再起動する（`try-restart`）。トークンと設定は変えない。
- `apt purge` で `/etc/rproxy/tokens`、`/etc/rproxy/`、`/var/log/rproxy/` を消す。`rproxy-api` ユーザーと `rproxy` グループは残す。
- ログを journald（`journalctl -u rproxy-api`）に出すなら、`rproxy.env` の `RPROXY_LOG_FILE` の行をコメントにする。
- `source_ip: transparent` の戻りのパケットのポリシールーティングは、`scripts/install.sh --transparent-clients ... --transparent-iface ...` で入れられる（README の「送信元 IP の引き渡し」）。

CI の `Debian package` ジョブ（`scripts/test-deb.sh`）が、実際にインストール・起動・署名つきリポジトリからの再インストール・purge までを確かめる。

## リポジトリ

`v*` のタグを push すると `.github/workflows/release.yml` が次を行う。

1. 各ターゲットのバイナリと、amd64 / arm64 / armhf の `.deb` を作って GitHub Release に添付する（タグと `Cargo.toml` の `version` が違うと止まる）
2. `scripts/apt-repo.sh` で `.deb` を `gh-pages` ブランチの apt リポジトリに足し、索引（`dists/stable/`）を署名し直して push する

`https://max3584.github.io/rproxy-api/` を GitHub Pages が配る。管理 UI の `rproxy-ui`（Architecture: all）も同じリポジトリに載せる。rproxy-ui は rproxy-api とは別に版を進めるので（docs/RELEASING.md）、タグの push では載せない。UI のリリースに `rproxy-ui_X.Y.Z-1_all.deb` が添付されたら、`release.yml` を手動で実行する（`gh workflow run release.yml -R max3584/rproxy-api -f ui_tag=vX.Y.Z`）と、[TCP-UDP-rproxy-ui のリリース](https://github.com/max3584/TCP-UDP-rproxy-ui/releases) から取ってきて rproxy-ui だけを載せる。構成は次のとおり。

```
pool/main/r/<パッケージ>/<パッケージ>_<version>_<arch>.deb   rproxy-api と rproxy-ui。新しい 5 つの版だけ（下）
dists/stable/main/binary-{amd64,arm64,armhf}/Packages{,.gz}
dists/stable/{Release,InRelease,Release.gpg}
rproxy-archive-keyring.gpg                                signed-by= に使う公開鍵
index.html                                                トップページ（docs/apt-index.html を写す）
config/                                                   設定ジェネレータ（site/config。下）
```

`config/` は設定ジェネレータ（https://max3584.github.io/rproxy-api/config/ 、#406）で、master の `site/` が変わると `.github/workflows/pages.yml`（`scripts/publish-config-page.sh`）が `config/` だけを書き換える。apt の置き場（`dists/`・`pool/`・鍵・`index.html`）には触らない。release.yml の apt ジョブは `gh-pages` を取ってきて足すので `config/` はそのまま残り、間に pages.yml が push していたら自分のコミットをその上に載せ直す（どちらも `--force` しない）。`docs/apt-index.html` の変更は、次に apt ジョブが動いたときに載る。

同じバージョンのパッケージを中身を変えて出し直すことはできない（`apt-repo.sh` が止める）。直すときはバージョンを上げる。

### 残す版（新しい 5 つ）

apt リポジトリには、パッケージとアーキテクチャごとに**新しい 5 つの版だけ**を置く（オーナーの決定）。それより古い版の `.deb` は、各版の [GitHub Release](https://github.com/max3584/rproxy-api/releases)（rproxy-ui は [TCP-UDP-rproxy-ui のリリース](https://github.com/max3584/TCP-UDP-rproxy-ui/releases)）から取る（`sudo apt install ./rproxy-api_X.Y.Z-1_amd64.deb`）。GitHub Pages は 1 GB を超えるサイトを公開しないため（すべての版を残していたら 1.1 GB を超え、v0.5.0 と rproxy-ui v0.4.17 が公開されなかった）。

- `apt-repo.sh` が `.deb` を足した後に、`pool/` の古い版を消してから索引を作り直す。新しさは Debian の版の順（`dpkg --compare-versions`。`0.4.10` は `0.4.9` より新しく、`0.5.0~rc1` は `0.5.0` より古い）。残す数は環境変数 `APT_KEEP`（既定 5）。
- 足した `.deb` が残す版より古いとき（古い UI のタグを `ui_tag` で載せたときなど）は、載せずに警告を出す。
- `.deb` を足さずに古い版の削除と索引の署名だけをやり直すには、`gh workflow run release.yml -R max3584/rproxy-api -f apt_reindex=true`（何度実行しても同じ結果）。
- `scripts/test-apt-repo.sh` が、版の順・残す数・`.deb` なしの実行・署名を確かめる（CI の `apt repository (dry run)`）。


## 初回の準備（リポジトリの管理者が 1 回だけ）

### 1. 署名用の鍵を作り、GitHub の Secrets に登録する

パスフレーズなしの署名専用の鍵を作る（CI が対話なしで署名するため）。秘密鍵は Secrets 以外に置かない。

```shell
export GNUPGHOME=$(mktemp -d)
gpg --batch --passphrase '' --quick-gen-key 'rproxy-api apt repository <max3584.work@gmail.com>' ed25519 sign never
KEY_ID=$(gpg --list-keys --with-colons | awk -F: '/^fpr/ {print $10; exit}')
gpg --armor --export-secret-keys "$KEY_ID" | gh secret set APT_GPG_PRIVATE_KEY -R max3584/rproxy-api
gh secret set APT_GPG_KEY_ID -R max3584/rproxy-api --body "$KEY_ID"
# 失くしたときに困らないよう、秘密鍵をオフラインで保管してから消す
gpg --armor --export-secret-keys "$KEY_ID" > rproxy-apt-signing-key.asc
rm -rf "$GNUPGHOME"
```

Secrets がなければ、release.yml は apt リポジトリの更新だけを飛ばす（警告を出す）。

### 2. 最初のリリースの後で GitHub Pages を有効にする

`gh-pages` ブランチは最初のリリースで作られる。その後で 1 回だけ実行する。

```shell
gh api -X POST repos/max3584/rproxy-api/pages -f 'source[branch]=gh-pages' -f 'source[path]=/'
```

### 鍵を替えるとき

新しい鍵を Secrets に登録してタグを打つと、索引と `rproxy-archive-keyring.gpg` が新しい鍵に替わる。
使っている側は `rproxy-archive-keyring.gpg` を取り直すまで `apt update` が署名エラーになる。

## 手元で試す

```shell
cargo deb                                   # target/debian/rproxy-api_<version>-1_amd64.deb
export GNUPGHOME=$(mktemp -d)
gpg --batch --passphrase '' --quick-gen-key 'test <test@example.invalid>' ed25519 sign never
scripts/apt-repo.sh /tmp/apt-repo target/debian/*.deb
python3 -m http.server 8000 -d /tmp/apt-repo
```

`scripts/test-deb.sh` はインストールとアンインストールを実際に行うので、rproxy-api を本番で動かしている機械では実行しない。
