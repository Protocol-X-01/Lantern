#!/usr/bin/env python3
"""Build downloadable Lantern binaries for the current OS and architecture."""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import subprocess
import tarfile
import time
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"


def target_name() -> str:
    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine)
    os_name = {"linux": "linux", "darwin": "darwin", "windows": "windows"}.get(system)
    if not arch or not os_name:
        raise SystemExit(f"unsupported platform {system}/{machine}")
    return f"{os_name}-{arch}"


def exe_name(name: str) -> str:
    return f"{name}.exe" if platform.system() == "Windows" else name


def go_build(output: Path, package: str) -> None:
    env = os.environ.copy()
    env["CGO_ENABLED"] = "0"
    subprocess.run(
        ["go", "build", "-buildvcs=false", "-trimpath", "-o", str(output), package],
        cwd=ROOT,
        check=True,
        env=env,
    )


def smoke(pack: Path) -> None:
    sentinel = pack / exe_name("lantern-sentinel")
    env = os.environ.copy()
    env.update(
        {
            "LANTERN_HMAC_KEY": "ci-hmac-key-0123456789abcdef0123456789abcdef",
            "LANTERN_GATEWAY_TOKEN": "ci-gateway-token-0123456789abcdef0123456789",
            "LANTERN_SHADOW": "true",
            "LANTERN_ENFORCE": "false",
            "LANTERN_LISTEN": "127.0.0.1:18080",
        }
    )
    proc = subprocess.Popen([str(sentinel)], cwd=pack, env=env)
    try:
        deadline = time.time() + 10
        last_error = None
        while time.time() < deadline:
            try:
                with urllib.request.urlopen("http://127.0.0.1:18080/healthz", timeout=1) as resp:
                    if resp.status == 204:
                        return
            except Exception as exc:  # noqa: BLE001 - retry until the listener is up
                last_error = exc
                time.sleep(0.2)
        raise SystemExit(f"sentinel health check failed: {last_error}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def archive(pack: Path, slug: str) -> Path:
    DIST.mkdir(exist_ok=True)
    if platform.system() == "Windows":
        out = DIST / f"{pack.name}.zip"
        if out.exists():
            out.unlink()
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for path in sorted(pack.rglob("*")):
                zf.write(path, path.relative_to(pack.parent))
    else:
        out = DIST / f"{pack.name}.tar.gz"
        if out.exists():
            out.unlink()
        with tarfile.open(out, "w:gz") as tf:
            tf.add(pack, arcname=pack.name)
    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    (DIST / f"{out.name}.sha256").write_text(f"{digest}  {out.name}\n", encoding="ascii")
    print(f"wrote {out} ({slug})")
    return out


def main() -> int:
    version = os.environ.get("RELEASE_VERSION", "dev").lstrip("v")
    slug = target_name()
    pack = DIST / f"lantern-{version}-{slug}"
    if pack.exists():
        shutil.rmtree(pack)
    pack.mkdir(parents=True)
    go_build(pack / exe_name("lantern-sentinel"), "./cmd/sentinel")
    go_build(pack / exe_name("lantern-demo"), "./cmd/demo-service")
    for filename in ("LICENSE", "NOTICE", "README.md"):
        shutil.copy2(ROOT / filename, pack / filename)
    (pack / "DOWNLOAD.txt").write_text(
        "Lantern downloadable binaries\n"
        "lantern-sentinel is the scoring gateway. lantern-demo is the synthetic origin.\n"
        "The Docker Compose demo remains the supported local evaluation path.\n"
        "Set LANTERN_HMAC_KEY and LANTERN_GATEWAY_TOKEN before starting Sentinel. Previous MIRAGE_* names still work.\n",
        encoding="utf-8",
    )
    smoke(pack)
    archive(pack, slug)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
