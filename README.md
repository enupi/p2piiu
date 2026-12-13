# p2piiu

NetBSD を動作させた Wii U 用の軽量 P2P トンネリングツールです。

> [!WARNING]
> `p2piiu` は開発中のソフトウェアのため、動作・安定性・セキュリティに関する一切の保証はありません。自己責任でご利用ください。

---

## ネットワーク設計

```text
[外出先 PC] (通常の WireGuard クライアント / または p2piiu)
     ▲
     │  WireGuard 暗号化 UDP パケット (直接 P2P)
     ▼
[Wii U: NetBSD 11.99.6 (evbppc / 32bit BE)]
  └── p2piiu (Rust バイナリ / powerpc-unknown-netbsd)
        ├── 1. UDP ソケットで STUN サーバーへ問い合わせ ➔ 自分の外側 IP:Port を取得
        ├── 2. HTTPS で Cloudflare Workers へ自分の IP:Port を登録 & 相手の IP:Port を取得
        ├── 3. UDP ホールパンチング（同じローカルポートから相手に向けてパケット送信）
        └── 4. boringtun::noise::Tunn で暗号化/復号し、/dev/tun0 (10.0.0.2) とパケットをやり取り
```

仕様・モジュール構成の詳細は [`docs/SPECIFICATION.md`](docs/SPECIFICATION.md) を参照してください。

---

## 1. リリースバイナリを使ったセットアップと実行（推奨・ビルド不要）

[GitHub Releases](https://github.com/enupi/p2piiu/releases) で **NetBSD 10.x / 11.x (`evbppc` / 32-bit Big-Endian PowerPC) 両対応** のビルド済みバイナリを配布しています。
動的リンク依存は NetBSD ベースシステムの `libc.so.12`, `libpthread.so.1`, `libgcc_s.so.1` のみのため、OpenSSL や pkgsrc パッケージの追加インストールは不要です。

### 1.1 ダウンロードと配置（Wii U 側）

Wii U（NetBSD）上で標準の `ftp` コマンドを使ってアーカイブを取得・展開します（PC でダウンロードして `scp` で転送しても構いません）：

```sh
VER=v0.1.0
ftp -o "p2piiu-${VER}.tar.gz" \
  "https://github.com/enupi/p2piiu/releases/download/${VER}/p2piiu-${VER}-powerpc-unknown-netbsd.tar.gz"
tar xzf "p2piiu-${VER}.tar.gz"
cd "p2piiu-${VER}-powerpc-unknown-netbsd"

# バイナリ・設定テンプレート・rc.d スクリプトを配置
sudo mkdir -p /usr/local/bin
sudo install -m 755 p2piiu /usr/local/bin/p2piiu
sudo install -m 600 p2piiu.example.toml /etc/p2piiu.toml
sudo install -m 755 rc.d/p2piiu /etc/rc.d/p2piiu
```

> [!TIP]
> 必要に応じて Releases の `SHA256SUMS.txt` と `cksum -a sha256 "p2piiu-${VER}.tar.gz"` を照合して改ざんがないか確認できます。

### 1.2 動作確認（`self-test`）

```sh
/usr/local/bin/p2piiu version
/usr/local/bin/p2piiu self-test
```

WireGuard 暗号処理（クロスエンディアン）・TLSv1.3 HTTPS・STUN の 3 項目がすべて `[PASS]` になれば正常に動作します。

### 1.3 鍵ペア生成と設定ファイル編集

```sh
# Wii U 用の WireGuard 鍵ペアを生成
/usr/local/bin/p2piiu keygen
```

`/etc/p2piiu.toml` を編集して以下を記入します：
- `interface.private_key`: 上で生成した Wii U の秘密鍵
- `peer.public_key`: 外出先 PC / スマホの WireGuard 公開鍵
- `signaling.url` / `signaling.token`: [セクション 2](#2-シグナリングサーバーcloudflare-workers--kvのデプロイ) でデプロイした Cloudflare Workers の URL と `SECRET_TOKEN`（使わない場合は `[signaling]` セクションごと削除可）

### 1.4 起動と自動起動 (`rc.d`)

`p2piiu` はデフォルト（`auto_configure_tun = true`）で `/dev/tun0` オープン直後に IP・MTU・`UP`・ルートを自動設定するため、事前の手動 `ifconfig tun0` は不要です。

```sh
# 手動で起動してログを確認する場合
sudo /usr/local/bin/p2piiu run --config /etc/p2piiu.toml

# バックグラウンド常駐 & Wii U 起動時の自動起動を有効化する場合
echo 'p2piiu=YES' | sudo tee -a /etc/rc.conf
sudo /usr/sbin/service p2piiu start
sudo /usr/sbin/service p2piiu status
tail -f /var/log/p2piiu.log
```

`sshd` が未起動の場合は `sudo /usr/sbin/service sshd onestart`（または `/etc/rc.conf` に `sshd=YES`）を有効化してください。

---

## 2. シグナリングサーバー（Cloudflare Workers + KV）のデプロイ

```powershell
cd worker
wrangler login

# KV Namespace を作成し、出力された id を worker/wrangler.toml の PEERS に記入
wrangler kv:namespace create PEERS

# 共有 Bearer トークンをシークレット登録
wrangler secret put SECRET_TOKEN

# デプロイ（Wrangler v2 の場合は `wrangler publish`、v3+ の場合は `wrangler deploy`）
wrangler publish
```

デプロイ後、`GET https://<your-worker>.workers.dev/health` が `{"status":"ok"}` を返せば準備完了です。

---

## 3. 外出先 PC / スマホからの接続（通常 WireGuard クライアント）

Wii U 側で以下を実行すると、外出先クライアント（PC / iOS / Android の公式 WireGuard アプリ等）用の設定テンプレートを出力できます（シグナリング登録済みなら最新の `Endpoint` も自動取得します）:

```sh
sudo /usr/local/bin/p2piiu wg-config --config /etc/p2piiu.toml
```

出力例:

```ini
[Interface]
PrivateKey = <REMOTE_CLIENT_PRIVATE_KEY>
Address = 10.0.0.1/32
MTU = 1420

[Peer]
PublicKey = <WIIU_PUBLIC_KEY>
AllowedIPs = 10.0.0.2/32
Endpoint = <WIIU_EXTERNAL_IP:PORT>
PersistentKeepalive = 25
```

WireGuard トンネルを有効化したら、Wii U へ SSH 接続します:

```sh
ssh <user>@10.0.0.2
```

---

## 4. ソースからのクロスコンパイル手順（開発者向け：Windows ➔ Wii U NetBSD）

### 前提ツール

- Rust `nightly` ツールチェーン + `rust-src` コンポーネント:
  ```powershell
  rustup toolchain install nightly --profile minimal --component rust-src --component clippy --component rustfmt
  ```
- PowerPC (`ppc32`) バックエンドを含む Clang + LLD（MSYS2 CLANG64 推奨）:
  ```powershell
  C:\msys64\usr\bin\pacman.exe -Sy --noconfirm --needed mingw-w64-clang-x86_64-clang mingw-w64-clang-x86_64-lld
  ```
- Python 3（NetBSD sysroot 展開スクリプト用）

### NetBSD `evbppc` sysroot の準備（初回のみ）

```powershell
# NetBSD 10.x / 11.x 両対応のため、デフォルトは NetBSD 10.0 sysroot を構築します
powershell -ExecutionPolicy Bypass -File scripts\setup-netbsd-sysroot.ps1
```

NetBSD 10.0 (`evbppc`) の `base.tgz` / `comp.tgz` から `/lib`, `/usr/lib`, `/usr/include` を `.sysroot/netbsd-10.0-evbppc` へ自動展開します（`-Version 10.2` や `-Version 11.1` での指定も可能）。

### 品質チェック + Wii U 向けビルド

```powershell
# 開発ビルド（高速反復用）
powershell -ExecutionPolicy Bypass -File scripts\build-wiiu.ps1

# 配布用リリースビルド（サイズ最適化・strip・ローカルパス除去、NetBSD 10.x / 11.x 互換）
powershell -ExecutionPolicy Bypass -File scripts\build-wiiu.ps1 -Release -NetBsdVersion 10.0
```

以下を順に実行します:
1. `cargo fmt --check`
2. `cargo clippy --all-targets -- -D warnings`
3. `cargo +nightly build --target powerpc-unknown-netbsd -Z build-std=std,panic_abort`（`-Release` 指定時は `--release`）

生成バイナリ:
- 開発用: `target\powerpc-unknown-netbsd\debug\p2piiu`
- リリース用: `target\powerpc-unknown-netbsd\release\p2piiu`（約 1.7 MB、NetBSD 10.0 ABI）

---

## ライセンス

`p2piiu` 本体は [MIT License](LICENSE-MIT) または [Apache License, Version 2.0](LICENSE-APACHE) のデュアルライセンスで提供されます。
同梱のパッチ済み `boringtun` (`patches/boringtun`) は BSD-3-Clause ライセンスに従います。
