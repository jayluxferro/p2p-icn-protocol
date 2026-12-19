#!/usr/bin/env python3
"""Reproducible physical NVIDIA Jetson Nano B01 (ARM Cortex-A57) benchmark orchestrator.

Cross-compiles static linux/arm64 binaries (`levis-verify`, `levis-secbench`) from `../levis-go`,
deploys them to the Jetson Nano over SSH and to the gateway peer VM (`CBE-Playground`), verifies
all 8 golden `.bin` fixtures natively, runs the on-device Cortex-A57 AEAD vs. JSON HMAC
microbenchmark, and measures cross-host BinarySecureChannel TCP + native Pion DTLS 1.2 PSK
(AES-128-GCM & AES-128-CCM_8) handshakes and encrypted RTTs.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import time

REPO_ROOT = Path(__file__).resolve().parents[1]
GO_REPO = REPO_ROOT.parent / "levis-go"


def run(cmd: list[str], env: dict[str, str] | None = None, cwd: Path | None = None) -> str:
    return subprocess.check_output(cmd, text=True, env=env, cwd=cwd)


def main() -> None:
    ap = argparse.ArgumentParser(description="Physical Jetson Nano B01 Levis hardware evaluation")
    ap.add_argument("--jetson", default="jetson@192.168.55.1", help="SSH target for Jetson Nano")
    ap.add_argument("--jetson-ip", default="192.168.55.1", help="Jetson IP reachable from peer VM")
    ap.add_argument("--vm", default="CBE-Playground", help="Parallels Linux gateway peer VM name")
    ap.add_argument("--go-bin", default=os.environ.get("GO_BIN", "go"), help="Go >=1.25 binary")
    ap.add_argument("--iters", type=int, default=200, help="Cross-host RTT iterations per payload size")
    ap.add_argument("--hs-iters", type=int, default=50, help="DTLS handshake iterations")
    ap.add_argument("--micro-iters", type=int, default=2000, help="On-device Cortex-A57 microbench iters")
    ap.add_argument(
        "--output",
        default=str(REPO_ROOT / "artifacts" / f"physical-jetson-eval-{time.strftime('%Y-%m-%d')}.json"),
    )
    args = ap.parse_args()

    def ssh_jetson(cmd: str) -> str:
        return run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", args.jetson, cmd])

    def prl_secbench(*sb_args: str) -> str:
        return run(["prlctl", "exec", args.vm, "/tmp/levis-ap/levis-secbench", *sb_args])

    # 1. Cross-compile static ARM64 binaries
    bin_dir = REPO_ROOT / "tmp" / "arm64-bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": "arm64"}
    run([args.go_bin, "build", "-o", str(bin_dir / "levis-verify"), "./cmd/levis-verify"], env=env, cwd=GO_REPO)
    run([args.go_bin, "build", "-o", str(bin_dir / "levis-secbench"), "./cmd/levis-secbench"], env=env, cwd=GO_REPO)

    # 2. Deploy binaries + fixtures to Jetson and secbench to peer VM
    ssh_jetson("mkdir -p /tmp/levis-jetson/fixtures")
    run(["scp", "-q", str(bin_dir / "levis-verify"), str(bin_dir / "levis-secbench"), f"{args.jetson}:/tmp/levis-jetson/"])
    fixtures_glob = sorted((REPO_ROOT / "fixtures").glob("*.bin"))
    run(["scp", "-q", *[str(p) for p in fixtures_glob], f"{args.jetson}:/tmp/levis-jetson/fixtures/"])

    with open(bin_dir / "levis-secbench", "rb") as f:
        subprocess.run(
            ["prlctl", "exec", args.vm, "sh", "-c", "mkdir -p /tmp/levis-ap && cat > /tmp/levis-ap/levis-secbench && chmod +x /tmp/levis-ap/levis-secbench"],
            stdin=f,
            check=True,
        )

    # 3. Verify fixtures & run on-device Cortex-A57 microbench
    fixtures = json.loads(ssh_jetson("cd /tmp/levis-jetson && ./levis-verify ./fixtures"))
    micro = json.loads(ssh_jetson(f"cd /tmp/levis-jetson && ./levis-secbench -mode microbench -iters {args.micro_iters}"))

    def run_xhost(server_args: str, client_args: list[str]) -> dict:
        ssh_jetson("pkill -x levis-secbench 2>/dev/null || true")
        srv = subprocess.Popen(
            ["ssh", "-o", "BatchMode=yes", args.jetson, f"cd /tmp/levis-jetson && ./levis-secbench {server_args}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(1.5)
        try:
            return json.loads(prl_secbench(*client_args))
        finally:
            srv.terminate()
            ssh_jetson("pkill -x levis-secbench 2>/dev/null || true")
            time.sleep(0.5)

    aead_xhost = run_xhost(
        "-mode aead-server -addr 0.0.0.0:5686",
        ["-mode", "aead-client", "-addr", f"{args.jetson_ip}:5686", "-iters", str(args.iters)],
    )
    dtls_gcm = run_xhost(
        "-mode dtls-server -suite gcm -addr 0.0.0.0:5687",
        ["-mode", "dtls-client", "-suite", "gcm", "-addr", f"{args.jetson_ip}:5687", "-hs-iters", str(args.hs_iters), "-iters", str(args.iters)],
    )
    dtls_ccm8 = run_xhost(
        "-mode dtls-server -suite ccm8 -addr 0.0.0.0:5688",
        ["-mode", "dtls-client", "-suite", "ccm8", "-addr", f"{args.jetson_ip}:5688", "-hs-iters", str(args.hs_iters), "-iters", str(args.iters)],
    )

    out = {
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "hardware": {
            "edge_node": "NVIDIA Jetson Nano B01 (4x ARM Cortex-A57, 4 GB LPDDR4, MAXN mode, L4T R32.7.3, Linux 4.9.299-tegra aarch64)",
            "gateway_peer": f"{args.vm} (Linux aarch64, static Go binary, Pion DTLS v3)",
            "link": f"USB-Ethernet ({args.jetson_ip} <-> {args.vm} via host bridge)",
        },
        "fixtures_verified_count": len(fixtures),
        "fixtures": fixtures,
        "jetson_aead_microbench": micro,
        "cross_host_aead_tcp": aead_xhost,
        "cross_host_dtls_gcm": dtls_gcm,
        "cross_host_dtls_ccm8": dtls_ccm8,
    }
    Path(args.output).write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
