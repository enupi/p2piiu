#!/usr/bin/env python3
"""Download and extract a NetBSD evbppc sysroot for Windows cross-compilation.

Extracts only ./lib, ./usr/lib, and ./usr/include from NetBSD base.tgz and comp.tgz,
and materializes Unix symlinks/hardlinks as real files/directories so Clang + LLD
can link powerpc-unknown-netbsd binaries on Windows without Administrator privileges.
"""

from __future__ import annotations

import argparse
import os
import posixpath
import shutil
import sys
import tarfile
import urllib.request
from pathlib import Path

DEFAULT_VERSION = "10.0"
CDN_BASE_URL = "https://cdn.netbsd.org/pub/NetBSD"
ARCHIVE_BASE_URL = "https://archive.netbsd.org/pub/NetBSD-archive"
SETS = ("base.tgz", "comp.tgz")
INCLUDE_PREFIXES = ("lib/", "usr/lib/", "usr/include/")


def candidate_urls(version: str, set_name: str) -> list[str]:
    return [
        f"{CDN_BASE_URL}/NetBSD-{version}/evbppc/binary/sets/{set_name}",
        f"{ARCHIVE_BASE_URL}/NetBSD-{version}/evbppc/binary/sets/{set_name}",
    ]


def normalize_member(name: str) -> str:
    clean = name.lstrip("./")
    return posixpath.normpath(clean) if clean else ""


def should_extract(rel_path: str) -> bool:
    if not rel_path or rel_path == ".":
        return False
    return any(
        rel_path == p.rstrip("/") or rel_path.startswith(p)
        for p in INCLUDE_PREFIXES
    )


def download_file_from_mirrors(urls: list[str], dest: Path) -> None:
    if dest.exists() and dest.stat().st_size > 0:
        print(f"[skip] Already downloaded: {dest.name}")
        return
    last_err: Exception | None = None
    for url in urls:
        try:
            download_file(url, dest)
            return
        except Exception as exc:
            print(f"[warn] Mirror failed ({url}): {exc}")
            last_err = exc
    raise RuntimeError(f"failed to download {dest.name} from all mirrors: {last_err}")


def download_file(url: str, dest: Path) -> None:
    if dest.exists() and dest.stat().st_size > 0:
        print(f"[skip] Already downloaded: {dest.name}")
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    print(f"[download] {url} -> {dest}")
    with urllib.request.urlopen(url) as resp, open(tmp, "wb") as out:
        total = int(resp.headers.get("Content-Length", "0"))
        downloaded = 0
        chunk_size = 1024 * 512
        last_pct = -1
        while True:
            chunk = resp.read(chunk_size)
            if not chunk:
                break
            out.write(chunk)
            downloaded += len(chunk)
            if total > 0:
                pct = (downloaded * 100) // total
                if pct >= last_pct + 10:
                    print(f"  ... {pct}% ({downloaded // (1024 * 1024)} MB / {total // (1024 * 1024)} MB)")
                    last_pct = pct
    tmp.replace(dest)
    print(f"[done] Downloaded {dest.name}")


def resolve_link_target(link_rel: str, target: str, is_hardlink: bool) -> str:
    if is_hardlink:
        return normalize_member(target)
    if target.startswith("/"):
        return normalize_member(target.lstrip("/"))
    parent = posixpath.dirname(link_rel)
    joined = posixpath.join(parent, target)
    return posixpath.normpath(joined)


def extract_sets(downloads_dir: Path, sysroot_dir: Path) -> None:
    sysroot_dir.mkdir(parents=True, exist_ok=True)
    deferred_links: list[tuple[str, str, bool]] = []

    for set_name in SETS:
        archive_path = downloads_dir / set_name
        print(f"[extract] Reading {archive_path.name} ...")
        file_count = 0
        with tarfile.open(archive_path, "r:gz") as tf:
            for member in tf:
                rel = normalize_member(member.name)
                if not should_extract(rel):
                    continue
                if rel.startswith(".."):
                    continue

                dest_path = sysroot_dir / Path(*rel.split("/"))
                if member.isdir():
                    dest_path.mkdir(parents=True, exist_ok=True)
                elif member.isreg():
                    dest_path.parent.mkdir(parents=True, exist_ok=True)
                    src_f = tf.extractfile(member)
                    if src_f is not None:
                        with src_f, open(dest_path, "wb") as out_f:
                            shutil.copyfileobj(src_f, out_f)
                        file_count += 1
                elif member.issym():
                    deferred_links.append((rel, member.linkname, False))
                elif member.islnk():
                    deferred_links.append((rel, member.linkname, True))
        print(f"[extract] Extracted {file_count} regular files from {set_name}")

    # Materialize symlinks and hardlinks across multiple passes to resolve chains
    # (e.g. usr/lib/libc.so -> /lib/libc.so.12 -> libc.so.12.221).
    remaining = deferred_links
    for pass_num in range(1, 10):
        next_remaining: list[tuple[str, str, bool]] = []
        resolved_this_pass = 0
        for link_rel, target, is_hardlink in remaining:
            target_rel = resolve_link_target(link_rel, target, is_hardlink)
            if target_rel.startswith(".."):
                continue
            src_path = sysroot_dir / Path(*target_rel.split("/"))
            dst_path = sysroot_dir / Path(*link_rel.split("/"))

            if src_path.is_file():
                dst_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_path, dst_path)
                resolved_this_pass += 1
            elif src_path.is_dir():
                dst_path.parent.mkdir(parents=True, exist_ok=True)
                if dst_path.exists():
                    shutil.rmtree(dst_path)
                shutil.copytree(src_path, dst_path)
                resolved_this_pass += 1
            else:
                next_remaining.append((link_rel, target, is_hardlink))

        print(
            f"[links] Pass {pass_num}: resolved {resolved_this_pass}, "
            f"remaining {len(next_remaining)}"
        )
        remaining = next_remaining
        if not remaining or resolved_this_pass == 0:
            break

    # Verify critical NetBSD CRT / libc / header files exist
    required = [
        "usr/lib/crt0.o",
        "usr/lib/crti.o",
        "usr/lib/crtn.o",
        "usr/lib/crtbegin.o",
        "usr/lib/crtend.o",
        "usr/lib/libc.so",
        "usr/lib/libpthread.so",
        "usr/lib/libm.so",
        "usr/lib/libgcc.a",
        "usr/include/net/if_tun.h",
        "usr/include/sys/ioctl.h",
        "usr/include/sys/poll.h",
    ]
    missing = [p for p in required if not (sysroot_dir / Path(*p.split("/"))).exists()]
    if missing:
        print(f"[error] Missing expected sysroot files: {missing}", file=sys.stderr)
        sys.exit(1)

    print(f"[ok] NetBSD evbppc sysroot is ready at: {sysroot_dir}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Setup NetBSD evbppc sysroot")
    parser.add_argument(
        "--version",
        default=DEFAULT_VERSION,
        help=f"NetBSD release version to download (default: {DEFAULT_VERSION}; e.g. 10.0, 10.2, 11.1)",
    )
    parser.add_argument(
        "--clean-downloads",
        action="store_true",
        help="Remove downloaded .tgz sets after extraction to save disk space",
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    base_dir = repo_root / ".sysroot"
    downloads_dir = base_dir / f"downloads-{args.version}"
    sysroot_dir = base_dir / f"netbsd-{args.version}-evbppc"

    for set_name in SETS:
        download_file_from_mirrors(
            candidate_urls(args.version, set_name), downloads_dir / set_name
        )

    extract_sets(downloads_dir, sysroot_dir)

    if args.clean_downloads and downloads_dir.exists():
        shutil.rmtree(downloads_dir)
        print("[clean] Removed downloaded archives")


if __name__ == "__main__":
    main()
