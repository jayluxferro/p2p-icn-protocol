#!/usr/bin/env python3
"""Reusable uploader, microbenchmark runner, and controller for Pycom LoPy4 + Pysense (ESP32).

Requires pyserial (`uv run --with pyserial python firmware/lopy4/flash_and_run.py ...`).
Note: Pycom Pysense PIC16LF1459 USB-serial bridge requires BOTH DTR=True and RTS=True at 115200 8N1.
"""

from __future__ import annotations

import argparse
import base64
from pathlib import Path
import time

import serial

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]


def open_serial(port: str, baud: int = 115200) -> serial.Serial:
    s = serial.Serial(port, baud, timeout=0.3)
    s.dtr = True
    s.rts = True
    time.sleep(0.2)
    return s


def enter_raw_repl(s: serial.Serial) -> None:
    s.write(b"\x03\x03")
    time.sleep(0.3)
    s.read(4096)
    s.write(b"\x01")
    time.sleep(0.3)
    s.read(4096)


def exec_raw(s: serial.Serial, code: str, wait: float = 10.0) -> tuple[str, str]:
    s.write(code.encode("utf-8") + b"\x04")
    out = b""
    t0 = time.time()
    while time.time() - t0 < wait:
        chunk = s.read(4096)
        if chunk:
            out += chunk
            if out.count(b"\x04") >= 2:
                break
        else:
            time.sleep(0.05)
    parts = out.split(b"\x04")
    stdout = parts[0].lstrip(b"OK").decode("utf-8", "replace")
    stderr = parts[1].decode("utf-8", "replace") if len(parts) > 1 else ""
    return stdout, stderr


def upload_file(s: serial.Serial, local_path: Path, remote_path: str) -> None:
    data = local_path.read_bytes()
    b64 = base64.b64encode(data).decode("ascii")
    exec_raw(s, f'f = open("{remote_path}", "wb")\n')
    for i in range(0, len(b64), 512):
        chunk = b64[i : i + 512]
        _, err = exec_raw(s, f'import ubinascii; f.write(ubinascii.a2b_base64("{chunk}"))\n', wait=5.0)
        if err.strip():
            raise RuntimeError(f"Upload failed on {remote_path}: {err}")
    out, err = exec_raw(s, f'f.close(); import os; print("{remote_path}", os.stat("{remote_path}")[6])\n')
    print("UPLOADED:", out.strip(), err.strip())


def run_microbench(s: serial.Serial) -> None:
    fixture_b64 = base64.b64encode((REPO_ROOT / "fixtures" / "packet-request.bin").read_bytes()).decode("ascii")
    code = f'''
import gc, sys, time, ubinascii, uhashlib
sys.modules.pop("levis_mpy", None)
from levis_mpy import blake2b224, internet_checksum16, encode_levis, decode_levis, MSG_REQUEST

fix = ubinascii.a2b_base64("{fixture_b64}")
h, mt, sq, sl, pl = decode_levis(fix, parse_json=True)
re_enc = encode_levis(h, mt, sq, pl, sl)
print("FIXTURE_MATCH:", re_enc == fix, "LEN:", len(fix))

gc.collect()
t0 = time.ticks_us()
for _ in range(5):
    hh = blake2b224("ndn/local/sensor/temperature")
t_blake = time.ticks_diff(time.ticks_us(), t0) / 5.0

raw_pl = b"1|35.68C;38.0%|" + b"x" * 49
pkt = encode_levis(hh, MSG_REQUEST, 1, raw_pl)

gc.collect()
t0 = time.ticks_us()
for _ in range(200):
    internet_checksum16(pkt[:37])
t_csum = time.ticks_diff(time.ticks_us(), t0) / 200.0

gc.collect()
t0 = time.ticks_us()
for _ in range(200):
    uhashlib.sha256(pkt[:37]).digest()
t_sha = time.ticks_diff(time.ticks_us(), t0) / 200.0

gc.collect()
t0 = time.ticks_us()
for _ in range(200):
    w = encode_levis(hh, MSG_REQUEST, 1, raw_pl)
t_enc = time.ticks_diff(time.ticks_us(), t0) / 200.0

gc.collect()
t0 = time.ticks_us()
for _ in range(200):
    decode_levis(w, parse_json=False)
t_dec = time.ticks_diff(time.ticks_us(), t0) / 200.0

gc.collect()
print("ESP32_BENCH blake2b_us=%.2f csum_us=%.2f sha256_us=%.2f enc_us=%.2f dec_us=%.2f mem_free=%d" % (
    t_blake, t_csum, t_sha, t_enc, t_dec, gc.mem_free()
))
'''
    out, err = exec_raw(s, code, wait=20.0)
    print(out.strip())
    if err.strip():
        print("STDERR:", err.strip())


def start_node(s: serial.Serial, ssid: str, password: str, broker: str) -> None:
    s.write(b"\x02")  # normal REPL
    time.sleep(0.2)
    s.read(4096)
    cmd = (
        'from network import WLAN; import time, sys; '
        'w=WLAN(mode=WLAN.STA); w.disconnect(); time.sleep_ms(500); '
        'sys.modules.pop("node_app", None); import node_app; '
        f'node_app.run_udp_node("{ssid}", "{password}", broker_ip="{broker}")\r\n'
    )
    s.write(cmd.encode("utf-8"))
    buf = ""
    t0 = time.time()
    while time.time() - t0 < 20.0:
        c = s.read(1024)
        if c:
            buf += c.decode("utf-8", "replace")
            if "NODE_READY" in buf or "Traceback" in buf:
                time.sleep(0.4)
                buf += s.read(1024).decode("utf-8", "replace")
                break
        else:
            time.sleep(0.1)
    print(buf.strip())


def stop_node(s: serial.Serial) -> None:
    s.write(b"\x03\x03")
    time.sleep(0.3)
    s.read(4096)
    s.write(b"from network import WLAN; WLAN(mode=WLAN.STA).disconnect(); print('LOPY4_IDLE')\r\n")
    time.sleep(0.8)
    print(s.read(2048).decode("utf-8", "replace").strip())


def main() -> None:
    ap = argparse.ArgumentParser(description="Pycom LoPy4 + Pysense firmware uploader and controller")
    ap.add_argument("--port", default="/dev/cu.usbmodemPy110bc01")
    ap.add_argument("--ssid", default="Levis-Testbed")
    ap.add_argument("--password", default="LevisTestbed2026")
    ap.add_argument("--broker", default="10.99.0.1")
    ap.add_argument("--upload", action="store_true", help="Upload levis_mpy.py and node_app.py to /flash/lib/")
    ap.add_argument("--bench", action="store_true", help="Run on-device ESP32 fixture and codec microbenchmark")
    ap.add_argument("--start", action="store_true", help="Connect to Wi-Fi and start multi-protocol sensor node")
    ap.add_argument("--stop", action="store_true", help="Interrupt running node and disconnect Wi-Fi")
    args = ap.parse_args()

    s = open_serial(args.port)
    try:
        if args.stop:
            stop_node(s)
            return
        if args.upload or args.bench:
            enter_raw_repl(s)
        if args.upload:
            upload_file(s, HERE / "levis_mpy.py", "/flash/lib/levis_mpy.py")
            upload_file(s, HERE / "node_app.py", "/flash/lib/node_app.py")
        if args.bench:
            run_microbench(s)
        if args.start:
            start_node(s, args.ssid, args.password, args.broker)
    finally:
        s.close()


if __name__ == "__main__":
    main()
