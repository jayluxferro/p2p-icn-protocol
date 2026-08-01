"""Constrained-device resource profiler for Levis protocol.

Measures RAM, CPU, thread count, energy, and protocol throughput on target
IoT devices (Raspberry Pi, Jetson Nano, etc.) during benchmark runs.

Methodology:
- RAM: psutil (fallback: /proc/pid/status VmRSS)
- CPU: psutil.cpu_percent() (fallback: /proc/pid/stat utime+stime deltas)
- Threads: psutil.num_threads() (fallback: /proc/pid/status Threads:)
- Energy: sysfs power sensors where available (/sys/class/power_supply,
  /sys/bus/i2c/drivers/ina3221 on Jetson)
- Protocol: packets/sec, bytes/sec, latency percentiles
- Sampling: 1 Hz by default; the full time series is exported alongside
  the summary so paper figures can be regenerated.

Output aligns with the paper's constrained-device evidence requirements
(Table format: device, scenario, avg_RAM_MB, peak_RAM_MB, avg_CPU_pct,
avg_power_W, packets_per_sec, bytes_per_sec).

Usage:
    python -m deploy.profiler --pid 12345 --duration 60 --output profile.json
    python -m deploy.profiler --device pi-1 --profile lan --output artifacts/profiles/
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from statistics import fmean, median
from typing import Any

try:
    import psutil as _psutil
except ImportError:  # pragma: no cover - degraded /proc fallback
    _psutil = None


# ---------------------------------------------------------------------------
# Platform Detection
# ---------------------------------------------------------------------------

@dataclass
class PlatformInfo:
    """Detected platform capabilities for profiling."""
    arch: str
    os: str
    cpu_model: str
    cpu_cores: int
    total_ram_mb: float
    has_power_sensors: bool = False
    power_sensor_paths: list[str] = field(default_factory=list)
    has_ina3221: bool = False          # Jetson power monitor
    has_rpi_power: bool = False        # Raspberry Pi PMIC
    thermal_zones: list[str] = field(default_factory=list)


def detect_platform() -> PlatformInfo:
    """Detect the current platform's profiling capabilities."""
    import platform

    arch = platform.machine()
    os_name = platform.system().lower()

    # CPU info
    cpu_model = "unknown"
    cpu_cores = os.cpu_count() or 1
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if "model name" in line:
                    cpu_model = line.split(":")[1].strip()
                    break
                if "Model" in line:
                    cpu_model = line.split(":")[1].strip()
    except Exception:
        pass

    # RAM
    total_ram_mb = 0.0
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if "MemTotal" in line:
                    total_ram_mb = int(line.split()[1]) / 1024.0
                    break
    except Exception:
        pass

    # Power sensors
    has_ina3221 = os.path.exists("/sys/bus/i2c/drivers/ina3221")
    has_rpi_power = os.path.exists("/sys/class/power_supply")

    power_paths: list[str] = []
    if has_ina3221:
        # Jetson Nano/Tegra INA3221 channels
        for i in range(3):
            path = f"/sys/bus/i2c/drivers/ina3221/1-004{i}/hwmon"
            if os.path.exists(path):
                power_paths.append(path)

    # Thermal zones (Linux only)
    thermal_zones: list[str] = []
    try:
        for entry in os.listdir("/sys/class/thermal/"):
            if entry.startswith("thermal_zone"):
                thermal_zones.append(f"/sys/class/thermal/{entry}")
    except OSError:
        pass

    return PlatformInfo(
        arch=arch,
        os=os_name,
        cpu_model=cpu_model,
        cpu_cores=cpu_cores,
        total_ram_mb=total_ram_mb,
        has_power_sensors=bool(power_paths) or has_rpi_power,
        power_sensor_paths=power_paths,
        has_ina3221=has_ina3221,
        has_rpi_power=has_rpi_power,
        thermal_zones=thermal_zones,
    )


# ---------------------------------------------------------------------------
# Resource Samplers
# ---------------------------------------------------------------------------

class MemorySampler:
    """Samples process RSS from psutil, falling back to /proc/pid/status."""

    def __init__(self, pid: int):
        self.pid = pid
        self._samples: list[dict[str, float]] = []
        self._proc_path = f"/proc/{pid}"
        self._ps = _psutil.Process(pid) if _psutil is not None else None

    def sample(self) -> dict[str, float]:
        """Sample RSS (and VmSize/VmPeak where available)."""
        if self._ps is not None:
            try:
                rss = self._ps.memory_info().rss / (1024 * 1024)  # bytes → MB
                sample = {
                    "timestamp": time.time(),
                    "vm_rss_mb": round(rss, 3),
                    "vm_size_mb": -1,
                    "vm_peak_mb": -1,
                }
                self._samples.append(sample)
                return sample
            except (_psutil.NoSuchProcess, _psutil.AccessDenied):
                pass

        try:
            with open(f"{self._proc_path}/status") as f:
                content = f.read()

            vm_rss = 0.0
            vm_size = 0.0
            vm_peak = 0.0

            for line in content.splitlines():
                if line.startswith("VmRSS:"):
                    vm_rss = float(line.split()[1]) / 1024.0  # kB → MB
                elif line.startswith("VmSize:"):
                    vm_size = float(line.split()[1]) / 1024.0
                elif line.startswith("VmPeak:"):
                    vm_peak = float(line.split()[1]) / 1024.0

            sample = {
                "timestamp": time.time(),
                "vm_rss_mb": vm_rss,
                "vm_size_mb": vm_size,
                "vm_peak_mb": vm_peak,
            }
            self._samples.append(sample)
            return sample
        except Exception:
            return {"timestamp": time.time(), "vm_rss_mb": -1, "vm_size_mb": -1, "vm_peak_mb": -1}

    def summary(self) -> dict[str, float]:
        if not self._samples:
            return {}
        rss_vals = [s["vm_rss_mb"] for s in self._samples if s["vm_rss_mb"] >= 0]
        return {
            "avg_rss_mb": round(fmean(rss_vals), 2) if rss_vals else 0,
            "peak_rss_mb": round(max(rss_vals), 2) if rss_vals else 0,
            "min_rss_mb": round(min(rss_vals), 2) if rss_vals else 0,
        }


class CPUSampler:
    """Samples process CPU% via psutil, falling back to /proc/pid/stat."""

    def __init__(self, pid: int):
        self.pid = pid
        self._samples: list[float] = []
        self._ps = _psutil.Process(pid) if _psutil is not None else None
        self._prev_cpu_time = 0
        self._prev_wall_time = 0.0

    def sample(self) -> float:
        """Sample instantaneous CPU percent since the previous call."""
        if self._ps is not None:
            try:
                pct = self._ps.cpu_percent(interval=None)  # delta since last call
                if pct is not None:
                    self._samples.append(pct)
                    return pct
            except (_psutil.NoSuchProcess, _psutil.AccessDenied):
                pass

        try:
            with open(f"/proc/{self.pid}/stat") as f:
                fields = f.read().split()
            # Fields: utime(13) + stime(14) + cutime(15) + cstime(16)
            cpu_time = sum(int(fields[i]) for i in (13, 14, 15, 16))
            wall_time = time.time()

            if self._prev_wall_time > 0:
                cpu_pct = (cpu_time - self._prev_cpu_time) / (
                    (wall_time - self._prev_wall_time) * os.cpu_count()
                ) * 100
                self._samples.append(cpu_pct)

            self._prev_cpu_time = cpu_time
            self._prev_wall_time = wall_time
            return self._samples[-1] if self._samples else 0.0
        except Exception:
            return -1.0

    def summary(self) -> dict[str, float]:
        valid = [s for s in self._samples if s >= 0]
        if not valid:
            return {}
        return {
            "avg_cpu_pct": round(fmean(valid), 2),
            "peak_cpu_pct": round(max(valid), 2),
            "median_cpu_pct": round(median(valid), 2),
        }


class ThreadSampler:
    """Samples process thread count (constrained-device concurrency evidence)."""

    def __init__(self, pid: int):
        self.pid = pid
        self._samples: list[float] = []
        self._ps = _psutil.Process(pid) if _psutil is not None else None

    def sample(self) -> float:
        """Sample the current thread count (-1 if unavailable)."""
        if self._ps is not None:
            try:
                count = float(self._ps.num_threads())
                self._samples.append(count)
                return count
            except (_psutil.NoSuchProcess, _psutil.AccessDenied):
                pass

        try:
            with open(f"/proc/{self.pid}/status") as f:
                for line in f:
                    if line.startswith("Threads:"):
                        count = float(line.split()[1])
                        self._samples.append(count)
                        return count
            return -1.0
        except Exception:
            return -1.0

    def summary(self) -> dict[str, float]:
        valid = [s for s in self._samples if s >= 0]
        if not valid:
            return {}
        return {
            "avg_threads": round(fmean(valid), 2),
            "peak_threads": round(max(valid), 1),
            "min_threads": round(min(valid), 1),
        }


class PowerSampler:
    """Samples power consumption from platform sensors."""

    def __init__(self, platform: PlatformInfo):
        self.platform = platform
        self._samples: list[float] = []  # in watts
        self._available = platform.has_power_sensors

    def sample(self) -> float:
        """Read power sensors. Returns watts or -1 if unavailable."""
        if not self._available:
            return -1.0

        total_w = 0.0

        # Jetson INA3221
        if self.platform.has_ina3221:
            for path in self.platform.power_sensor_paths:
                try:
                    for fname in os.listdir(path):
                        if fname.endswith("_input"):
                            with open(os.path.join(path, fname)) as f:
                                val_mv = int(f.read().strip())
                            # Find corresponding current
                            curr_fname = fname.replace("in", "curr")
                            curr_path = os.path.join(path, curr_fname)
                            if os.path.exists(curr_path):
                                with open(curr_path) as f:
                                    val_ma = int(f.read().strip())
                                total_w += (val_mv / 1000.0) * (val_ma / 1000.0)
                except Exception:
                    pass

        self._samples.append(total_w if total_w > 0 else -1.0)
        return self._samples[-1]

    def summary(self) -> dict[str, float]:
        valid = [s for s in self._samples if s >= 0]
        if not valid:
            return {"power_available": False}
        return {
            "power_available": True,
            "avg_power_w": round(fmean(valid), 3),
            "peak_power_w": round(max(valid), 3),
            "total_energy_j": round(fmean(valid) * len(self._samples), 3),
        }


class ThermalSampler:
    """Samples device temperature."""

    def __init__(self, platform: PlatformInfo):
        self._zones = platform.thermal_zones
        self._samples: dict[str, list[float]] = {z: [] for z in self._zones}

    def sample(self) -> dict[str, float]:
        temps: dict[str, float] = {}
        for zone in self._zones:
            try:
                with open(f"{zone}/temp") as f:
                    temp_mc = int(f.read().strip())
                temp_c = temp_mc / 1000.0
                temps[os.path.basename(zone)] = temp_c
                self._samples[zone].append(temp_c)
            except Exception:
                pass
        return temps

    def summary(self) -> dict[str, float]:
        result: dict[str, float] = {}
        for zone, values in self._samples.items():
            if values:
                name = os.path.basename(zone)
                result[f"{name}_avg_c"] = round(fmean(values), 1)
                result[f"{name}_peak_c"] = round(max(values), 1)
        return result


# ---------------------------------------------------------------------------
# Protocol Throughput Monitor
# ---------------------------------------------------------------------------

class ProtocolMonitor:
    """Tracks protocol-level metrics during benchmark runs."""

    def __init__(self):
        self._timestamps: deque[float] = deque(maxlen=1000)
        self._packet_counts: deque[int] = deque(maxlen=1000)
        self._byte_counts: deque[int] = deque(maxlen=1000)
        self._latencies_us: deque[float] = deque(maxlen=10000)
        self._errors: deque[str] = deque(maxlen=100)
        self._start_time: float | None = None

    def start(self) -> None:
        self._start_time = time.time()

    def record_packet(self, wire_bytes: int, latency_us: float = 0.0) -> None:
        self._timestamps.append(time.time())
        self._packet_counts.append(len(self._packet_counts) + 1)
        self._byte_counts.append(wire_bytes)
        if latency_us > 0:
            self._latencies_us.append(latency_us)

    def record_error(self, error: str) -> None:
        self._errors.append(f"{time.time()}: {error}")

    def summary(self) -> dict[str, Any]:
        if not self._timestamps:
            return {}

        duration = self._timestamps[-1] - (self._start_time or self._timestamps[0])
        total_packets = len(self._packet_counts)
        total_bytes = sum(self._byte_counts)
        pps = total_packets / duration if duration > 0 else 0
        bps = total_bytes / duration if duration > 0 else 0

        latency_summary: dict[str, float] = {}
        if self._latencies_us:
            sorted_lat = sorted(self._latencies_us)
            n = len(sorted_lat)
            latency_summary = {
                "avg_latency_us": round(fmean(sorted_lat), 1),
                "p50_latency_us": round(sorted_lat[n // 2], 1),
                "p95_latency_us": round(sorted_lat[int(n * 0.95)], 1),
                "p99_latency_us": round(sorted_lat[min(int(n * 0.99), n - 1)], 1),
                "min_latency_us": round(min(sorted_lat), 1),
                "max_latency_us": round(max(sorted_lat), 1),
            }

        return {
            "duration_s": round(duration, 2),
            "total_packets": total_packets,
            "total_bytes": total_bytes,
            "packets_per_second": round(pps, 1),
            "bytes_per_second": round(bps, 1),
            "error_count": len(self._errors),
            **latency_summary,
        }


# ---------------------------------------------------------------------------
# Profiler Runner
# ---------------------------------------------------------------------------

@dataclass
class ProfileResult:
    """Complete resource profile of a benchmark run."""
    device_id: str
    platform: PlatformInfo
    duration_s: float
    memory: dict[str, float]
    cpu: dict[str, float]
    threads: dict[str, float] = field(default_factory=dict)
    power: dict[str, float] = field(default_factory=dict)
    thermal: dict[str, float] = field(default_factory=dict)
    protocol: dict[str, Any] = field(default_factory=dict)
    time_series: list[dict[str, Any]] = field(default_factory=list)
    generated_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


class DeviceProfiler:
    """Orchestrates resource profiling during protocol benchmarks.

    Samples RSS, CPU%, thread count, power, and temperature at
    ``sample_interval`` seconds (default 1 Hz). Every sample is retained in
    ``time_series`` and exported alongside the summary.
    """

    def __init__(self, pid: int, device_id: str = "unknown",
                 sample_interval: float = 1.0):
        self.pid = pid
        self.device_id = device_id
        self.sample_interval = sample_interval
        self.platform = detect_platform()
        self.memory = MemorySampler(pid)
        self.cpu = CPUSampler(pid)
        self.threads = ThreadSampler(pid)
        self.power = PowerSampler(self.platform)
        self.thermal = ThermalSampler(self.platform)
        self.protocol = ProtocolMonitor()
        self._running = False
        self.time_series: list[dict[str, Any]] = []

    def start(self) -> None:
        """Begin background sampling."""
        self._running = True
        self.protocol.start()

    def sample(self) -> dict[str, Any]:
        """Take one sample of all metrics and record it in the time series."""
        mem = self.memory.sample()
        cpu_pct = self.cpu.sample()
        thread_count = self.threads.sample()
        power_w = self.power.sample()
        temps = self.thermal.sample()
        sample = {
            "timestamp": time.time(),
            "memory": mem,
            "cpu_pct": cpu_pct,
            "thread_count": thread_count,
            "power_w": power_w,
            "thermal": temps,
        }
        self.time_series.append(sample)
        return sample

    def stop(self) -> ProfileResult:
        """Stop sampling and produce a summary profile."""
        self._running = False
        return ProfileResult(
            device_id=self.device_id,
            platform=self.platform,
            duration_s=(time.time() - (self.protocol._start_time or time.time())),
            memory=self.memory.summary(),
            cpu=self.cpu.summary(),
            threads=self.threads.summary(),
            power=self.power.summary(),
            thermal=self.thermal.summary(),
            protocol=self.protocol.summary(),
        )

    def run_for(self, duration: float) -> ProfileResult:
        """Sample periodically for a fixed duration, then stop."""
        self.start()
        end_time = time.time() + duration
        sample_count = 0

        while time.time() < end_time and self._running:
            self.sample()
            sample_count += 1
            time.sleep(self.sample_interval)

        result = self.stop()
        result.time_series = self.time_series
        print(f"  Collected {sample_count} samples over {duration:.1f}s")
        return result


# ---------------------------------------------------------------------------
# Paper-Format Export
# ---------------------------------------------------------------------------

def export_profile(result: ProfileResult, output_path: str) -> Path:
    """Export a profile result to JSON matching the paper's table format."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    payload = {
        "generated_at": result.generated_at,
        "device_id": result.device_id,
        "platform": {
            "arch": result.platform.arch,
            "os": result.platform.os,
            "cpu_model": result.platform.cpu_model,
            "cpu_cores": result.platform.cpu_cores,
            "total_ram_mb": result.platform.total_ram_mb,
            "has_power_sensors": result.platform.has_power_sensors,
        },
        "duration_s": result.duration_s,
        "memory": result.memory,
        "cpu": result.cpu,
        "threads": result.threads,
        "power": result.power,
        "thermal": result.thermal,
        "protocol": result.protocol,
        # Full 1 Hz time series (per-sample memory/cpu/threads/power/temp)
        "time_series": result.time_series,
        # Paper-ready summary row
        "paper_table_row": {
            "device": result.device_id,
            "arch": result.platform.arch,
            "avg_ram_mb": result.memory.get("avg_rss_mb", "N/A"),
            "peak_ram_mb": result.memory.get("peak_rss_mb", "N/A"),
            "avg_cpu_pct": result.cpu.get("avg_cpu_pct", "N/A"),
            "avg_threads": result.threads.get("avg_threads", "N/A"),
            "avg_power_w": result.power.get("avg_power_w", "N/A"),
            "packets_per_sec": result.protocol.get("packets_per_second", "N/A"),
            "bytes_per_sec": result.protocol.get("bytes_per_second", "N/A"),
            "avg_latency_us": result.protocol.get("avg_latency_us", "N/A"),
            "thermal_peak_c": result.thermal.get(
                next(iter(result.thermal), "").replace("_avg_c", "_peak_c"),
                "N/A",
            ) if result.thermal else "N/A",
        },
    }

    out.write_text(json.dumps(payload, indent=2) + "\n")
    return out


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def find_levis_pid() -> int | None:
    """Find a running Levis process by name."""
    try:
        result = subprocess.run(
            ["pgrep", "-f", "levis"],
            capture_output=True, text=True,
        )
        if result.stdout.strip():
            return int(result.stdout.strip().split("\n")[0])
    except Exception:
        pass
    return None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Resource profiler for Levis protocol on constrained devices"
    )
    parser.add_argument("--pid", type=int, help="Process ID to profile")
    parser.add_argument("--duration", type=float, default=60.0,
                        help="Profiling duration in seconds")
    parser.add_argument("--device", help="Device ID (from devices.yaml)")
    parser.add_argument("--profile", choices=("lan", "wifi", "loopback"),
                        help="Network profile for labeling")
    parser.add_argument("--output", default="artifacts/profiles/profile.json",
                        help="Output JSON path")
    parser.add_argument("--interval", type=float, default=1.0,
                        help="Sampling interval in seconds (default 1 Hz)")
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)

    pid = args.pid or find_levis_pid()
    if pid is None:
        print("Error: No Levis process found. Start the protocol first or pass --pid.")
        sys.exit(1)

    device_id = args.device or os.uname().nodename

    print(f"Profiling PID {pid} on {device_id} for {args.duration:.0f}s...")
    print(f"  Platform: {detect_platform().cpu_model} ({detect_platform().arch})")
    print(f"  RAM: {detect_platform().total_ram_mb:.0f} MB  Cores: {detect_platform().cpu_cores}")
    print(f"  Power sensors: {'yes' if detect_platform().has_power_sensors else 'no'}")

    profiler = DeviceProfiler(pid, device_id=device_id,
                              sample_interval=args.interval)
    result = profiler.run_for(args.duration)

    out_path = export_profile(result, args.output)
    print(f"\nProfile saved: {out_path}")

    # Print summary
    row = json.loads(out_path.read_text())["paper_table_row"]
    print(f"\nPaper Table Row:")
    print(f"  Device:       {row['device']}")
    print(f"  Arch:         {row['arch']}")
    print(f"  Avg RAM:      {row['avg_ram_mb']} MB")
    print(f"  Peak RAM:     {row['peak_ram_mb']} MB")
    print(f"  Avg CPU:      {row['avg_cpu_pct']}%")
    print(f"  Avg Threads:  {row['avg_threads']}")
    print(f"  Avg Power:    {row['avg_power_w']} W")
    print(f"  Throughput:   {row['packets_per_sec']} pkt/s, {row['bytes_per_sec']} B/s")
    print(f"  Avg Latency:  {row['avg_latency_us']} µs")
    if row.get("thermal_peak_c"):
        print(f"  Peak Temp:    {row['thermal_peak_c']}°C")


if __name__ == "__main__":
    main()
