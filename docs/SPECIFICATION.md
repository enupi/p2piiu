# p2piiu 仕様書・設計書 (Specification & Architecture)

## 1. 概要

**p2piiu** は、NetBSD (`evbppc` / 32-bit Big-Endian PowerPC) が動作する Wii U と外部デバイス（外出先 PC 等）の間で、NAT 越え可能な直接 P2P VPN（WireGuard 互換）を単一バイナリで実現する Rust 製デーモンである。
これにより、ポート開放や外部 VPN サーバーの中継なしに、外部ネットワークから Wii U へ SSH 接続できる環境を提供する。

### ターゲット環境

- **Wii U 側**: NetBSD 11.99.6 (`evbppc` / 32-bit Big-Endian PowerPC)
  - Rust ターゲット: `powerpc-unknown-netbsd` (Tier 3 / `-Z build-std`)
  - 仮想ネットワークデバイス: `/dev/tun0` (`tun(4)`, 例: `10.0.0.2/24`)
- **外部クライアント側**:
  - 通常の WireGuard クライアント（Linux / macOS / Windows / iOS / Android）、または `p2piiu` クライアント

---

## 2. ネットワークアーキテクチャ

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

### 重要設計方針

1. **単一 UDP ソケットの共有**
   - STUN 問い合わせ・UDP ホールパンチング・WireGuard 暗号化通信はすべて同一のローカル UDP ポートにバインドした `std::net::UdpSocket` を使用する（NAT マッピングを維持するため）。
2. **軽量・単一スレッドイベントループ (`poll(2)`)**
   - `tokio` 等の大規模非同期ランタイムを使わず、NetBSD 上では `libc::poll` により `UdpSocket` FD と `/dev/tun0` FD を同時に待機する。
   - 250ms 周期で `boringtun::noise::Tunn::update_timers()` を駆動し、ハンドシェイク再送・セッション更新・Persistent Keepalive を処理する。
3. **依存クレートの最小化とビルド高速化**
   - WireGuard プロトコル処理: `boringtun` (`0.7.1`, `ring 0.17` 利用、32-bit Big-Endian PowerPC 対応、NetBSD 向けに `CLOCK_MONOTONIC` を使用するパッチを `patches/boringtun` として同梱)
   - HTTPS シグナリング通信: `ureq` + `rustls` (`ring` プロバイダ + `webpki-roots` により、OS の OpenSSL ライブラリに依存しない単一構成)
   - `dev` プロファイルでは依存クレートを `opt-level = 2`、自クレートを `opt-level = 0` + `debug = "line-tables-only"` とし、再ビルドを高速化する。

---

## 3. モジュール構成

| パス | 役割 |
| :--- | :--- |
| `src/main.rs` | CLI エントリーポイント・サブコマンドディスパッチ |
| `src/config.rs` | TOML 設定ファイル読み込み・バリデーション・デフォルト値 |
| `src/crypto.rs` | WireGuard X25519 鍵生成・Base64 エンコード/デコード |
| `src/tun/mod.rs` | 仮想ネットワークインタフェース抽象化・IP パケット種別判定 |
| `src/tun/netbsd.rs` | NetBSD `tun(4)` (`/dev/tun0`) 読み書き・`TUNSIFHEAD` / Raw モード制御・`poll(2)` 対応 |
| `src/tun/stub.rs` | 非 NetBSD 環境向けのスタブ実装（ホスト開発・単体テスト用） |
| `src/stun.rs` | RFC 5389 STUN Binding Request/Response 実装 (`XOR-MAPPED-ADDRESS` / `MAPPED-ADDRESS`)・UDP ホールパンチング |
| `src/signaling.rs` | Cloudflare Workers シグナリング API クライアント (`POST /register`, `GET /peer`) |
| `src/daemon.rs` | P2P VPN デーモン本体（STUN ➔ シグナリング ➔ ホールパンチング ➔ WireGuard/TUN パケット転送ループ） |
| `patches/boringtun/` | `boringtun 0.7.1` の NetBSD `CLOCK_MONOTONIC` 対応・`rlib` 専用化パッチ |
| `worker/src/index.ts` | Cloudflare Workers + KV シグナリングサーバー |
| `scripts/setup-netbsd-sysroot.py` | NetBSD 11.1 `evbppc` sysroot 自動構築スクリプト |
| `scripts/build-wiiu.ps1` | 品質チェック (`fmt`, `clippy`) + `powerpc-unknown-netbsd` クロスビルドスクリプト |
| `scripts/rc.d/p2piiu` | NetBSD 起動時自動起動用 `rc.d` サービススクリプト (`/etc/rc.d/p2piiu`) |

---

## 4. CLI サブコマンド仕様

```text
p2piiu <COMMAND> [OPTIONS]

COMMANDS:
  run [--config <path>]         デーモンを起動（デフォルト: p2piiu.toml）
  keygen                        WireGuard 秘密鍵・公開鍵ペアを Base64 形式で生成して出力
  stun [--server <host:port>] [--bind <ip:port>]
                                STUN 問い合わせを実行し、外側 IP:Port を表示
  wg-config [--config <path>]   外出先 PC の通常 WireGuard クライアント用設定テンプレートを出力
  self-test                     boringtun AEAD・HTTPS (rustls/ring)・STUN の実機自己診断を実行
  version                       バージョン・ターゲットアーキテクチャ情報を表示
  help                          ヘルプを表示
```

---

## 5. 設定ファイル仕様 (`p2piiu.toml`)

```toml
[interface]
# 自ノードの WireGuard 秘密鍵 (Base64, `p2piiu keygen` で生成)
private_key = "<BASE64_PRIVATE_KEY>"
# バインドするローカル UDP ポート (0 の場合は自動割当)
listen_port = 51820
# NetBSD tun デバイスパス
tun_device = "/dev/tun0"
# TUN ヘッダモード: "ifhead" (4バイト AF ヘッダ, IPv4/IPv6 両対応, 推奨) または "raw" (ヘッダなし, IPv4 のみ)
tun_mode = "ifhead"
# 自ノードのトンネル内 IP アドレス（自動 tun0 設定・設定生成用）
address = "10.0.0.2/24"
# MTU サイズ
mtu = 1420
# 起動時に NetBSD ifconfig / route で tun0 の IP・MTU・UP・ルートを自動設定するか (デフォルト: true)
auto_configure_tun = true

[peer]
# 相手ピアの WireGuard 公開鍵 (Base64)
public_key = "<BASE64_PEER_PUBLIC_KEY>"
# 事前共有鍵 (オプション, Base64)
# preshared_key = "<BASE64_PSK>"
# 許可するトンネル内送信元 CIDR (複数指定可)
allowed_ips = ["10.0.0.1/32"]
# 静的エンドポイント (オプション: シグナリングを使わない場合やフォールバック用)
# endpoint = "203.0.113.10:51820"
# Persistent Keepalive 間隔 (秒, NAT 維持のためデフォルト 25)
persistent_keepalive = 25

[stun]
# STUN サーバー一覧（上から順に試行）
servers = [
  "stun.l.google.com:19302",
  "stun1.l.google.com:19302",
  "stun.cloudflare.com:3478",
]
# タイムアウト (ミリ秒)
timeout_ms = 2000
# 定期再問い合わせ間隔 (秒)
refresh_interval_secs = 60

[signaling]
# Cloudflare Workers のベース URL (未設定時はシグナリングを無効化)
url = "https://p2piiu-signaling.<your-subdomain>.workers.dev"
# Bearer 認証トークン (Workers の SECRET_TOKEN と一致させる)
token = "<SHARED_BEARER_TOKEN>"
# 相手エンドポイントのポーリング / 自エンドポイント再登録間隔 (秒)
refresh_interval_secs = 30
# ホールパンチング時に送信するダミーパケット数
punch_packets = 5
```

---

## 6. NetBSD `tun(4)` 処理仕様

- `/dev/tun0` を `O_RDWR` でオープンする（スーパーユーザー権限が必要）。
- `tun_mode = "ifhead"` の場合:
  1. `ioctl(fd, TUNSLMODE, &0)` でリンク層モードを無効化
  2. `ioctl(fd, TUNSIFHEAD, &1)` で 4 バイトネットワークバイトオーダーアドレスファミリヘッダ (`AF_INET = 2`, `AF_INET6 = 24`) モードを有効化
  3. 読み込み時は先頭 4 バイトを除去して生 IP パケットを取り出し、書き込み時は IP バージョン (`pkt[0] >> 4`) に応じて `AF_INET` / `AF_INET6` の 4 バイトヘッダを先頭に付与する
- `tun_mode = "raw"` の場合:
  1. `ioctl(fd, TUNSLMODE, &0)`、`ioctl(fd, TUNSIFHEAD, &0)` を設定
  2. ヘッダなしの生 IPv4 パケットをそのまま送受信する
- `ioctl(fd, FIONBIO, &1)` によりノンブロッキングモードを設定し、`poll(2)` と組み合わせてパケット境界を崩さず処理する。
- NetBSD の `tun(4)` はデバイスをクローズすると自動で `IFF_UP` が落ちて `DETACHED` 状態になるため、`auto_configure_tun = true`（デフォルト）では `/dev/tun0` をオープンした直後に `/sbin/ifconfig <tun> inet <local> <peer> netmask <mask> mtu <mtu> up` およびサブネットルート設定を自動実行する。
- 手動設定 (`auto_configure_tun = false`) を行う場合の例:
  ```sh
  ifconfig tun0 create
  ifconfig tun0 10.0.0.2 10.0.0.1 netmask 255.255.255.0 mtu 1420 up
  route add -net 10.0.0.0/24 10.0.0.1
  ```

---

## 7. STUN & UDP ホールパンチング仕様

- **RFC 5389 Binding Request**:
  - 20 バイト固定ヘッダ: Type `0x0001`、Length `0x0000`、Magic Cookie `0x2112A442`、12 バイト暗号論的ランダム Transaction ID。
- **Response パース**:
  - Header Type `0x0101` (Binding Success Response)、Magic Cookie、Transaction ID の一致を検証。
  - `XOR-MAPPED-ADDRESS` (`0x0020`) を優先的にデコード（IPv4/IPv6 両対応）、無い場合は `MAPPED-ADDRESS` (`0x0001`) にフォールバック。
- **UDP ホールパンチング**:
  - 同一 `UdpSocket` から相手の外部 `IP:Port` へ向けてダミーパケット（および WireGuard Handshake Initiation）を複数回送信し、双方の NAT にマッピングを作成する。
  - `boringtun` が復号に成功した送信元アドレスへエンドポイントを動的更新（ローミング対応）する。

---

## 8. シグナリング API 仕様 (Cloudflare Workers + KV)

全 API（`/health` を除く）は `Authorization: Bearer <SECRET_TOKEN>` ヘッダを必須とする。

### `GET /health`
- 疎通確認用。`200 OK` + `{"status":"ok"}` を返す。

### `POST /register`
- 自ノードの公開鍵と外部エンドポイントを KV に登録（TTL: 300 秒）。
- Request JSON:
  ```json
  {
    "public_key": "<BASE64_PUBLIC_KEY>",
    "endpoint": "203.0.113.5:51820"
  }
  ```
- Response JSON (`200 OK`):
  ```json
  {
    "ok": true,
    "public_key": "<BASE64_PUBLIC_KEY>",
    "endpoint": "203.0.113.5:51820",
    "updated_at": 1733930000
  }
  ```

### `GET /peer?public_key=<URL_ENCODED_BASE64_PUBLIC_KEY>`
- 指定した相手ピアの最新エンドポイントを KV から取得する。
- Response JSON (`200 OK`):
  ```json
  {
    "public_key": "<BASE64_PEER_PUBLIC_KEY>",
    "endpoint": "198.51.100.20:51820",
    "updated_at": 1733930000
  }
  ```
- 未登録時は `404 Not Found` + `{"error":"peer not found"}` を返す。

---

## 9. クロスコンパイル環境仕様

- **ホスト**: Windows (`x86_64-pc-windows-msvc`) + MSYS2 CLANG64 (`clang` 23.1.7 + `ld.lld` + `llvm-ar`, `ppc32` バックエンド有効)
- **Rust ツールチェーン**: `nightly` + `rust-src` コンポーネント
- **ターゲット**: `powerpc-unknown-netbsd` (`-Z build-std=std,panic_abort`)
- **Sysroot**: NetBSD 10.0 `evbppc`（デフォルト、NetBSD 10.x / 11.x の両方で後方互換動作。`-Version` で 10.2 / 11.1 等も選択可能）。`base.tgz` + `comp.tgz` の `/lib`, `/usr/lib`, `/usr/include` を `.sysroot/netbsd-<ver>-evbppc` へ展開（Windows 上で権限不要な実ファイル展開でシンボリックリンク解決）
- **リンク設定**: `-C panic=abort -C relocation-model=static` + `clang --target=powerpc-unknown-netbsd --sysroot=<sysroot> -fuse-ld=lld -Wl,-m -Wl,elf32ppc -Wl,-rpath-link=<sysroot>/lib`
  - NetBSD `crt0.o` の `_SDA_BASE_` リロケーションと `ld.lld` の互換性を確保するため非 PIE (`relocation-model=static`) を使用
  - 動的リンク依存は NetBSD ベースシステムの `libc.so.12`, `libpthread.so.1`, `libgcc_s.so.1` のみ
- **C クロスコンパイル (`ring` 0.17)**: `CC_powerpc_unknown_netbsd`, `AR_powerpc_unknown_netbsd`, `CFLAGS_powerpc_unknown_netbsd` を `scripts/build-wiiu.ps1` で自動設定
- **`boringtun` NetBSD パッチ (`patches/boringtun`)**: `sleepyinstant/unix.rs` で `target_os = "netbsd"` に `CLOCK_MONOTONIC` を選択し、`crate-type = ["rlib"]` でビルドを高速化
