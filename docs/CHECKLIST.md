# p2piiu 実装チェックリスト

各フェーズの完了ごとにチェック（`- [ ]` → `- [x]`）を更新する。

## Phase 0: プロジェクト基盤・ドキュメント整備
- [x] 仕様書・設計書 ([`docs/SPECIFICATION.md`](SPECIFICATION.md)) の作成
- [x] 実装チェックリスト ([`docs/CHECKLIST.md`](CHECKLIST.md)) の作成
- [x] `.gitignore` の作成
- [x] `Cargo.toml` および高速ビルドプロファイル設定の作成
- [x] `.cargo/config.toml` の作成

## Phase 1: クロスコンパイル環境の構築（優先）
- [x] Rust `nightly` ツールチェーンと `rust-src` / `clippy` / `rustfmt` の導入
- [x] NetBSD 11.1 `evbppc` sysroot 構築スクリプト (`scripts/setup-netbsd-sysroot.py` / `.ps1`) の実装と実行
- [x] `boringtun` 0.7.1 の NetBSD `CLOCK_MONOTONIC` パッチ (`patches/boringtun`) と `powerpc-unknown-netbsd` クロスコンパイル・リンク成功確認
- [x] 生成されたバイナリを `llvm-readelf` で検証（ELF32 MSB PowerPC, `/libexec/ld.elf_so`, `.note.netbsd.ident`, 依存は `libc.so.12` / `libpthread.so.1` / `libgcc_s.so.1` のみ）
- [x] ビルド＋品質チェックスクリプト (`scripts/build-wiiu.ps1`) の整備

## Phase 2: NetBSD `tun(4)` デバイスの読み書き実装
- [x] NetBSD 11.1 ヘッダ (`<net/if_tun.h>`) から `TUNSIFHEAD` / `TUNGIFHEAD` / `TUNSLMODE` / `FIONBIO` の正確な ioctl 定義を確認・実装
- [x] `/dev/tun0` オープン・`TUNSIFHEAD`（4 バイト AF ヘッダ）および Raw モード対応のラッパー (`src/tun/netbsd.rs`) 実装
- [x] IPv4 / IPv6 パケットバージョン判定およびヘッダ付与・除去処理と単体テスト
- [x] 非 NetBSD ホスト向けスタブ (`src/tun/stub.rs`) の実装
- [x] `powerpc-unknown-netbsd` クロスビルドおよびホスト品質チェック通過確認

## Phase 3: STUN クライアントとホールパンチングの実装
- [x] RFC 5389 STUN Binding Request (20 バイト) 生成・送信処理 (`src/stun.rs`)
- [x] `XOR-MAPPED-ADDRESS` (IPv4/IPv6) および `MAPPED-ADDRESS` レスポンスパーサー実装
- [x] 複数 STUN サーバーへのフォールバック問い合わせ実装
- [x] 同一 `UdpSocket` を用いた UDP ホールパンチング（ダミーパケット送信）実装
- [x] STUN パケットエンコード/デコードの網羅的単体テストおよび実サーバー (`stun.l.google.com:19302`) 疎通確認
- [x] `p2piiu stun` / `p2piiu keygen` サブコマンド実装

## Phase 4: シグナリング（Cloudflare Workers + KV）とデーモン統合
- [x] Cloudflare Workers シグナリング API (`worker/src/index.ts`, `worker/wrangler.toml`, `worker/package.json`) の実装
  - [x] `GET /health`
  - [x] `POST /register` (Bearer 認証 + KV TTL 保存)
  - [x] `GET /peer` (Bearer 認証 + 公開鍵検索)
- [x] `p2piiu` HTTPS シグナリングクライアント (`src/signaling.rs`, `ureq` + `rustls` + `ring` + `webpki-roots`) の実装
- [x] 設定ファイルパーサー (`src/config.rs`) およびサンプル設定 (`p2piiu.example.toml`) の作成
- [x] WireGuard 鍵管理 (`src/crypto.rs`) と `wg-config` サブコマンドの実装
- [x] メインデーモンループ (`src/daemon.rs`) の実装
  - [x] 起動時 STUN ➔ シグナリング登録・相手取得 ➔ UDP ホールパンチング
  - [x] `poll(2)` による UDP ソケットと `/dev/tun0` の多重待機
  - [x] `boringtun::noise::Tunn` による暗号化・復号・AllowedIPs 検証・キューフラッシュ・250ms タイマー駆動
  - [x] 定期的な STUN 再取得・シグナリング更新・エンドポイントローミング対応
  - [x] WireGuard ハンドシェイク応答および受信拒否理由のレート制限付き診断ログ出力
- [x] ホスト品質チェック (`cargo fmt --check`, `cargo clippy`, `cargo test`) と `powerpc-unknown-netbsd` クロスビルド最終確認
- [x] Wii U 実機転送・NetBSD `tun0` 設定・Cloudflare Workers デプロイ手順を README に整備

## Phase 5: Wii U 実機検証
- [x] `scp` による Wii U (`NetBSD 11.99.6 evbppc`) へのバイナリ転送および起動確認 (`p2piiu version`, `ldd`)
- [x] `p2piiu self-test` サブコマンドの実装および Wii U 実機での全項目通過確認 (`boringtun` AEAD / Little-Endian ➔ Big-Endian クロスエンディアン WireGuard テストベクタ / `CLOCK_MONOTONIC`, `rustls`/`ring` TLSv1.3 HTTPS, RFC 5389 STUN)
- [x] Cloudflare Workers (`worker/`) の本番デプロイ（KV Namespace 作成 + `SECRET_TOKEN` 設定）
- [x] Wii U 実機での `sudo` による `/dev/tun0` 設定・`p2piiu run` 起動確認
- [x] 外部クライアント（WireGuard / iPhone 4G 回線）からの P2P トンネル確立および `ssh <user>@10.0.0.2` 接続確認

## Phase 6: 運用・常駐化の改善
- [x] 起動時の NetBSD `tun0` 自動設定・自動 `UP` (`auto_configure_tun`, `/sbin/ifconfig`・`/sbin/route`) の実装
- [x] 待機中の `[wg] Session expired` ログ連発抑制と起動直後の STUN 高速リトライ実装
- [x] NetBSD 自動起動 `rc.d` スクリプト (`scripts/rc.d/p2piiu`) の整備およびドキュメント同期
- [x] Wii U 実機への最新版デプロイおよび `/etc/rc.d/p2piiu` サービス起動・疎通確認
