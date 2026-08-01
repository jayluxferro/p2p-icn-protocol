"""Multi-device orchestration harness for P2P-ICN Levis benchmarks.

Automates deploying protocol code to target devices, running benchmark suites,
collecting results and pcaps, and aggregating into paper-ready tables.

Matches the original LiMP Technologies 2022 methodology:
  - 8 devices (2× Pi, 2× Nano, 2× Tegra, 2× Phone)
  - LAN and WiFi scenarios
  - Payload sweep: 0 to 1024 bytes (extended from original 0-100)
  - File transfer: 0.5 MB to 2 MB
  - Service discovery time + communication latency

Usage:
    python -m deploy.harness --profile lan --suite latency
    python -m deploy.harness --profile wifi --suite full
    python -m deploy.harness --devices pi-1,nano-1 --suite quick
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

try:
    import yaml  # pyyaml
except ImportError:  # pragma: no cover - actionable error at load time
    yaml = None  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Device Inventory
# ---------------------------------------------------------------------------

@dataclass
class Device:
    id: str
    hostname: str
    arch: str
    device_class: str
    cpu: str
    memory_mb: int
    os: str
    interfaces: list[str]
    roles: list[str]
    reachable: bool = False
    benchmark_ready: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> "Device":
        # Accept both `hostname` (canonical) and `host` (short form) keys.
        hostname = data.get("hostname") or data.get("host")
        if not hostname:
            raise ValueError(f"Device {data.get('id', '?')} missing hostname/host")
        return cls(
            id=data["id"],
            hostname=hostname,
            arch=data["arch"],
            device_class=data.get("class", "unknown"),
            cpu=data.get("cpu", "unknown"),
            memory_mb=data.get("memory_mb", 0),
            os=data.get("os", "unknown"),
            interfaces=data.get("interfaces", []),
            roles=data.get("roles", []),
        )


@dataclass
class HarnessConfig:
    devices: dict[str, Device]
    pairings: dict[str, list[tuple[str, str]]]
    benchmark: dict[str, Any]
    work_dir: str = "/tmp/levis-benchmark"
    repo_url: str = "https://github.com/jayluxferro/p2p-icn-protocol"
    repo_branch: str = "main"
    server_port: int = 5681
    ssh_user: str = "pi"
    ssh_timeout: int = 30
    parallel_pairs: int = 2
    results_dir: str = "artifacts/benchmarks"

    @classmethod
    def from_yaml(cls, path: str) -> "HarnessConfig":
        if yaml is None:
            raise SystemExit(
                "deploy/harness.py requires PyYAML. Install it with: "
                "uv sync  (or pip install pyyaml)"
            )
        with open(path) as f:
            data = yaml.safe_load(f)

        devices = {
            d["id"]: Device.from_dict(d)
            for d in data["devices"]
        }
        pairings = data.get("pairings", {})
        benchmark = data.get("benchmark", {})

        return cls(
            devices=devices,
            pairings=pairings,
            benchmark=benchmark,
        )

    def apply_profile(self, profile: str) -> None:
        """Overlay benchmark parameters from ``deploy/profiles/<profile>.yaml``.

        Profile files define the network-tuned benchmark parameters
        (iterations, warmup, payload sizes, file sizes, transport modes)
        for the selected network; inventory-level ``benchmark`` values act
        as fallback defaults.
        """
        profile_path = (
            Path(__file__).resolve().parent / "profiles" / f"{profile}.yaml"
        )
        if not profile_path.exists():
            return
        with open(profile_path) as f:
            profile_data = yaml.safe_load(f) or {}
        profile_bench = profile_data.get("benchmark", {}) or {}

        merged = {**self.benchmark, **profile_bench}
        if merged:
            self.benchmark = merged


# ---------------------------------------------------------------------------
# SSH Remote Execution
# ---------------------------------------------------------------------------

class RemoteDevice:
    """SSH wrapper for executing commands on a target device."""

    def __init__(self, device: Device, config: HarnessConfig):
        self.device = device
        self.config = config
        self._ssh_opts = [
            "ssh",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", f"ConnectTimeout={config.ssh_timeout}",
            "-o", "BatchMode=yes",
        ]

    def _target(self) -> str:
        return f"{self.config.ssh_user}@{self.device.hostname}"

    def check_reachable(self) -> bool:
        """Test if the device is reachable via SSH."""
        try:
            result = subprocess.run(
                [*self._ssh_opts, self._target(), "echo", "ok"],
                capture_output=True, text=True, timeout=self.config.ssh_timeout,
            )
            self.device.reachable = result.returncode == 0 and "ok" in result.stdout
            return self.device.reachable
        except Exception:
            self.device.reachable = False
            return False

    def run(self, command: str, timeout: int = 60) -> subprocess.CompletedProcess:
        """Execute a command on the remote device."""
        return subprocess.run(
            [*self._ssh_opts, self._target(), command],
            capture_output=True, text=True, timeout=timeout,
        )

    def copy_to(self, local_path: str, remote_path: str) -> bool:
        """Copy a file/directory to the remote device."""
        result = subprocess.run(
            [
                "scp", "-r",
                "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
                "-o", f"ConnectTimeout={self.config.ssh_timeout}",
                local_path,
                f"{self._target()}:{remote_path}",
            ],
            capture_output=True, text=True, timeout=60,
        )
        return result.returncode == 0

    def copy_from(self, remote_path: str, local_path: str) -> bool:
        """Copy a file/directory from the remote device."""
        Path(local_path).parent.mkdir(parents=True, exist_ok=True)
        result = subprocess.run(
            [
                "scp", "-r",
                "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
                f"{self._target()}:{remote_path}",
                local_path,
            ],
            capture_output=True, text=True, timeout=60,
        )
        return result.returncode == 0

    def deploy(self) -> bool:
        """Deploy protocol code to the device."""
        if not self.device.reachable:
            print(f"  [{self.device.id}] Not reachable, skipping deploy")
            return False

        work_dir = self.config.work_dir

        # Create work directory
        self.run(f"mkdir -p {work_dir}")

        # Clone/update repo
        clone_cmd = (
            f"cd {work_dir} && "
            f"(test -d p2p-icn-protocol/.git && "
            f"(cd p2p-icn-protocol && git pull --ff-only) || "
            f"git clone --depth 1 --branch {self.config.repo_branch} "
            f"{self.config.repo_url})"
        )
        result = self.run(clone_cmd, timeout=120)
        if result.returncode != 0:
            print(f"  [{self.device.id}] Clone failed: {result.stderr[:200]}")
            return False

        # Install dependencies
        install_cmd = (
            f"cd {work_dir}/p2p-icn-protocol && "
            f"pip install -e . 2>&1 | tail -5"
        )
        result = self.run(install_cmd, timeout=120)

        self.device.benchmark_ready = True
        print(f"  [{self.device.id}] Deployed successfully ({self.device.arch})")
        return True


# ---------------------------------------------------------------------------
# Benchmark Suite Runner
# ---------------------------------------------------------------------------

class BenchmarkSuite:
    """Runs benchmark suites across device pairs."""

    def __init__(self, config: HarnessConfig, profile: str = "lan"):
        self.config = config
        self.profile = profile
        self._remotes: dict[str, RemoteDevice] = {}

    def _get_remote(self, device_id: str) -> RemoteDevice:
        if device_id not in self._remotes:
            device = self.config.devices.get(device_id)
            if device is None:
                raise KeyError(f"Unknown device: {device_id}")
            self._remotes[device_id] = RemoteDevice(device, self.config)
        return self._remotes[device_id]

    def discover_devices(self) -> dict[str, bool]:
        """Check which devices are reachable. Returns status per device."""
        status: dict[str, bool] = {}
        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = {
                pool.submit(self._get_remote(did).check_reachable): did
                for did in self.config.devices
            }
            for future in as_completed(futures):
                did = futures[future]
                try:
                    status[did] = future.result()
                except Exception:
                    status[did] = False
        return status

    def deploy_all(self) -> None:
        """Deploy protocol code to all reachable devices."""
        reachable = [
            did for did, ok in self.discover_devices().items() if ok
        ]
        print(f"\nDeploying to {len(reachable)} reachable devices...")
        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = {
                pool.submit(self._get_remote(did).deploy): did
                for did in reachable
            }
            for future in as_completed(futures):
                did = futures[future]
                try:
                    future.result()
                except Exception as exc:
                    print(f"  [{did}] Deploy failed: {exc}")

    def run_pair(
        self,
        server_id: str,
        client_id: str,
        suite: str = "latency",
    ) -> dict[str, Any]:
        """Run a benchmark between a specific server-client pair.

        Returns a result dict matching the original CSV format + paper table.
        """
        server_device = self.config.devices[server_id]
        client_device = self.config.devices[client_id]
        server_remote = self._get_remote(server_id)
        client_remote = self._get_remote(client_id)

        if not (server_device.reachable and client_device.reachable):
            return {"error": f"Devices not both reachable: {server_id}, {client_id}"}

        pair_name = f"{server_id}-{client_id}"
        results_dir = f"{self.config.results_dir}/{self.profile}/{pair_name}"
        os.makedirs(results_dir, exist_ok=True)

        port = self.config.server_port
        server_addr = f"{server_device.hostname}:{port}"
        work_dir = self.config.work_dir

        print(f"\n  [{pair_name}] Starting benchmark...")

        # Start echo server on the server device
        print(f"  [{pair_name}] Starting server on {server_id}...")
        server_pid_cmd = (
            f"cd {work_dir}/p2p-icn-protocol && "
            f"nohup python -c \"from deploy.benchmark import _tcp_server_echo; "
            f"import threading, time; "
            f"stop = threading.Event(); "
            f"_tcp_server_echo(('0.0.0.0', {port}), stop)\" "
            f"> /tmp/levis-server.log 2>&1 & echo $!"
        )
        result = server_remote.run(server_pid_cmd)
        server_pid = result.stdout.strip()
        time.sleep(1)  # let server bind

        # Start pcap capture on server
        if self.config.benchmark.get("pcap_enabled", False):
            pcap_path = f"/tmp/{pair_name}.pcap"
            server_remote.run(
                f"nohup tcpdump -i any -w {pcap_path} port {port} &>/dev/null &"
            )

        # Run client benchmark
        print(f"  [{pair_name}] Running client on {client_id}...")
        payload_sizes = self.config.benchmark.get(
            "payload_sizes", [0, 16, 32, 64, 128, 256, 512, 1024]
        )
        iterations = self.config.benchmark.get(
            "iterations", self.config.benchmark.get("iterations_per_size", 10)
        )
        warmup = self.config.benchmark.get(
            "warmup", self.config.benchmark.get("warmup_iterations", 2)
        )

        client_results: list[float] = []
        for size in payload_sizes:
            client_cmd = (
                f"cd {work_dir}/p2p-icn-protocol && "
                f"python -c \""
                f"from deploy.benchmark import BenchmarkConfig, run_latency_benchmark; "
                f"import json; "
                f"c = BenchmarkConfig(server_addr='{server_device.hostname}', "
                f"server_port={port}, iterations={iterations}, warmup={warmup}, "
                f"payload_sizes=[{size}], device_id='{client_id}', peer_id='{server_id}'); "
                f"r = run_latency_benchmark(c); "
                f"print(json.dumps([s.latency_s for s in r if s.success]))\""
            )
            result = client_remote.run(client_cmd, timeout=60)
            try:
                latencies = json.loads(result.stdout.strip())
                client_results.extend(latencies)
            except json.JSONDecodeError:
                print(f"    [WARN] Failed to parse results for payload size {size}")

        # Kill server
        server_remote.run(f"kill {server_pid} 2>/dev/null || true")
        server_remote.run("pkill -f tcpdump 2>/dev/null || true")

        # Collect pcap
        if self.config.benchmark.get("pcap_enabled", False):
            pcap_path = f"/tmp/{pair_name}.pcap"
            server_remote.copy_from(pcap_path, f"{results_dir}/{pair_name}.pcap")

        # Save results matching original CSV format
        csv_path = f"{results_dir}/{pair_name}.csv"
        with open(csv_path, "w") as f:
            for i, lat in enumerate(client_results):
                f.write(f"{i}\t{lat:.9f}\n")

        # Return summary
        avg_lat = sum(client_results) / len(client_results) if client_results else 0
        return {
            "pair": pair_name,
            "server_arch": server_device.arch,
            "client_arch": client_device.arch,
            "sample_count": len(client_results),
            "avg_latency_ms": round(avg_lat * 1000, 3),
            "min_latency_ms": round(min(client_results) * 1000, 3) if client_results else None,
            "max_latency_ms": round(max(client_results) * 1000, 3) if client_results else None,
        }

    def run_suite(self, suite: str = "latency") -> list[dict]:
        """Run a benchmark suite across all configured device pairings."""
        pairings = self.config.pairings.get(self.profile, [])
        if not pairings:
            print(f"No pairings configured for profile '{self.profile}'")
            return []

        print(f"\n{'='*60}")
        print(f"Running '{suite}' suite: {len(pairings)} device pairs ({self.profile})")
        print(f"{'='*60}")

        results: list[dict] = []
        # Serial execution for stability; can parallelize with ThreadPoolExecutor
        # if devices don't share network bandwidth
        for server_id, client_id in pairings:
            try:
                result = self.run_pair(server_id, client_id, suite)
                results.append(result)
                print(f"  [{result.get('pair', '?')}] "
                      f"avg={result.get('avg_latency_ms', '?')} ms, "
                      f"n={result.get('sample_count', 0)}")
            except Exception as exc:
                print(f"  [{server_id}-{client_id}] Failed: {exc}")
                results.append({"pair": f"{server_id}-{client_id}", "error": str(exc)})

        return results

    def aggregate_results(self, results: list[dict], suite: str = "latency") -> dict:
        """Aggregate results into paper-ready comparison tables.

        Produces:
        - Per-pair latency table
        - Per-architecture summary
        - Comparison with CoAP/LiMP baselines (from original paper)
        """
        ok = [r for r in results if "error" not in r and r.get("avg_latency_ms")]

        # Per-pair table
        pair_table = sorted(ok, key=lambda r: r.get("avg_latency_ms", 999))

        # Per-architecture
        arch_groups: dict[str, list[float]] = {}
        for r in ok:
            key = f"{r['client_arch']}→{r['server_arch']}"
            arch_groups.setdefault(key, []).append(r["avg_latency_ms"])

        arch_summary = {}
        for arch, values in arch_groups.items():
            arch_summary[arch] = {
                "avg_ms": round(sum(values) / len(values), 3),
                "min_ms": round(min(values), 3),
                "max_ms": round(max(values), 3),
                "count": len(values),
            }

        # Comparison with original paper baselines
        baselines = {
            "CoAP-TCP": 12.0,
            "CoAP-UDP": 7.5,
            "LiMP-TCP": 10.7,
            "LiMP-UDP": 5.4,
            "Proposed Protocol": 8.5,  # original paper result
        }
        our_avg = sum(r["avg_latency_ms"] for r in ok) / len(ok) if ok else 0

        return {
            "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "profile": self.profile,
            "suite": suite,
            "pair_count": len(ok),
            "pair_table": pair_table,
            "arch_summary": arch_summary,
            "overall_avg_latency_ms": round(our_avg, 3),
            "comparison": {
                **baselines,
                "This Work": round(our_avg, 3),
            },
        }

    def run_stress_matrix(self, results_dir: str) -> Path:
        """Run the deterministic resilience stress matrix (controller-side).

        The stress suite needs no device pairings; it exercises the flow
        state machine and fragmentation against loss/reordering scenarios
        and lands in ``<results_dir>/<profile>/``.
        """
        out_dir = Path(results_dir) / self.profile
        out_dir.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now(UTC).strftime("%Y-%m-%dT%H%M%SZ")
        out_path = out_dir / f"stress-matrix-{timestamp}.json"
        bundle_dir = out_dir / "stress-bundle"

        env = dict(os.environ)
        src_dir = str(Path(__file__).resolve().parents[1] / "src")
        env["PYTHONPATH"] = (
            src_dir + os.pathsep + env["PYTHONPATH"]
            if env.get("PYTHONPATH")
            else src_dir
        )

        print(f"\nRunning resilience stress matrix...")
        result = subprocess.run(
            [
                sys.executable, "-m", "p2p_icn_protocol.resilience",
                "--mode", "stress",
                "--output", str(out_path),
                "--bundle-dir", str(bundle_dir),
            ],
            capture_output=True, text=True, timeout=900,
            env=env,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"Stress matrix failed: {result.stderr[-500:] or result.stdout[-500:]}"
            )

        print(f"  Stress matrix: {out_path}")
        print(f"  Bundle:        {bundle_dir}")
        return out_path


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Multi-device orchestration harness for P2P-ICN Levis benchmarks"
    )
    parser.add_argument("--config", default="deploy/devices.yaml",
                        help="Path to device inventory YAML")
    parser.add_argument("--profile", choices=("lan", "wifi", "loopback"),
                        default="lan", help="Network profile")
    parser.add_argument("--suite", choices=("latency", "discovery", "throughput", "stress", "full"),
                        default="latency", help="Benchmark suite to run")
    parser.add_argument("--devices", help="Comma-separated device IDs to run on")
    parser.add_argument("--deploy-only", action="store_true",
                        help="Only deploy code, don't run benchmarks")
    parser.add_argument("--discover-only", action="store_true",
                        help="Only check device reachability")
    parser.add_argument("--output-dir", default="artifacts/benchmarks",
                        help="Results output directory")
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)

    # The stress suite is controller-side and needs no device inventory.
    if args.suite == "stress":
        suite = BenchmarkSuite(
            HarnessConfig(devices={}, pairings={}, benchmark={}),
            profile=args.profile,
        )
        suite.run_stress_matrix(args.output_dir)
        return

    # Load config
    config_path = Path(__file__).resolve().parent.parent / args.config
    if not config_path.exists():
        print(f"Config not found: {config_path}")
        sys.exit(1)

    config = HarnessConfig.from_yaml(str(config_path))
    config.results_dir = args.output_dir
    config.apply_profile(args.profile)

    suite = BenchmarkSuite(config, profile=args.profile)

    # Discovery
    if args.discover_only:
        status = suite.discover_devices()
        print("\nDevice Reachability:")
        for did, ok in sorted(status.items()):
            print(f"  {did}: {'✓ reachable' if ok else '✗ unreachable'}")
        return

    # Deploy
    suite.deploy_all()

    if args.deploy_only:
        return

    # Run
    if args.devices:
        # Custom device subset
        device_list = args.devices.split(",")
        if len(device_list) >= 2:
            results = []
            for i, server_id in enumerate(device_list):
                for client_id in device_list[i+1:]:
                    try:
                        results.append(suite.run_pair(server_id, client_id, args.suite))
                    except Exception as exc:
                        print(f"  [{server_id}-{client_id}] Failed: {exc}")
        else:
            print("Need at least 2 devices for a benchmark")
            sys.exit(1)
    else:
        results = suite.run_suite(args.suite)

    # Aggregate and save
    aggregate = suite.aggregate_results(results, suite=args.suite)

    out_dir = Path(args.output_dir) / args.profile
    out_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(UTC).strftime("%Y-%m-%dT%H%M%SZ")
    out_path = out_dir / f"aggregate-{timestamp}.json"
    out_path.write_text(json.dumps(aggregate, indent=2) + "\n")

    # Also write the paper comparison table
    comparison_path = out_dir / f"comparison-{timestamp}.csv"
    with open(comparison_path, "w") as f:
        f.write("protocol,avg_latency_ms\n")
        for proto, lat in aggregate["comparison"].items():
            f.write(f"{proto},{lat}\n")

    # Per-pair CSV (matches original paper format)
    pairs_dir = out_dir / "pairs"
    pairs_dir.mkdir(parents=True, exist_ok=True)
    for row in aggregate["pair_table"]:
        pair_name = row["pair"]
        pair_path = pairs_dir / f"{pair_name}.csv"
        with open(pair_path, "w") as f:
            f.write(f"pair,avg_latency_ms,client_arch,server_arch\n")
            f.write(f"{pair_name},{row['avg_latency_ms']},{row['client_arch']},{row['server_arch']}\n")

    print(f"\n{'='*60}")
    print(f"Results saved to {out_dir}/")
    print(f"  Aggregate: {out_path}")
    print(f"  Comparison: {comparison_path}")
    print(f"  Per-pair:   {pairs_dir}/")
    print(f"\nOverall average latency: {aggregate['overall_avg_latency_ms']} ms")
    print(f"Protocol comparison:")
    for proto, lat in sorted(aggregate["comparison"].items(), key=lambda x: x[1]):
        marker = " ← this work" if proto == "This Work" else ""
        print(f"  {proto:<25} {lat:>6.1f} ms{marker}")


if __name__ == "__main__":
    main()
