#!/usr/bin/env node
/**
 * Container-to-container TypeScript/Node.js client benchmark against a Levis TCP server.
 */
import net from "node:net";
import { readFileSync } from "node:fs";
import { encodePacket, decodePacket } from "/workspace/levis-ts-client/dist/codec.js";
import { AuthenticatedChannel } from "/workspace/levis-ts-client/dist/auth.js";
import { buildRequest } from "/workspace/levis-ts-client/dist/builder.js";
import { MessageType } from "/workspace/levis-ts-client/dist/types.js";

const DEFAULT_SECRET = "levis-container-bench-secret";
const DEFAULT_CHANNEL = "lan-a";

function readProcRssMb() {
  let rss = 0;
  let hwm = 0;
  try {
    const text = readFileSync("/proc/self/status", "utf8");
    for (const line of text.split("\n")) {
      if (line.startsWith("VmRSS:")) rss = Number(line.trim().split(/\s+/)[1]) / 1024;
      if (line.startsWith("VmHWM:")) hwm = Number(line.trim().split(/\s+/)[1]) / 1024;
    }
  } catch {
    // ignore
  }
  return { rss, hwm };
}

function makeFramedConn(host, port) {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host, port }, () => {
      sock.setNoDelay(true);
      resolve(sock);
    });
    sock.on("error", reject);
  });
}

class FrameReader {
  constructor(sock) {
    this.buf = Buffer.alloc(0);
    this.waiters = [];
    sock.on("data", (chunk) => {
      this.buf = Buffer.concat([this.buf, chunk]);
      this.drain();
    });
  }
  drain() {
    while (this.waiters.length > 0 && this.buf.length >= 4) {
      const len = this.buf.readUInt32BE(0);
      if (this.buf.length < 4 + len) break;
      const frame = this.buf.subarray(4, 4 + len);
      this.buf = this.buf.subarray(4 + len);
      const resolve = this.waiters.shift();
      resolve(new Uint8Array(frame));
    }
  }
  nextFrame() {
    return new Promise((resolve) => {
      this.waiters.push(resolve);
      this.drain();
    });
  }
}

function sendFrame(sock, bytes) {
  const hdr = Buffer.allocUnsafe(4);
  hdr.writeUInt32BE(bytes.length, 0);
  sock.write(Buffer.concat([hdr, Buffer.from(bytes)]));
}

function pct(sorted, p) {
  return sorted[Math.floor((sorted.length - 1) * p)];
}

async function main() {
  const args = process.argv.slice(2);
  const getArg = (flag, def) => {
    const idx = args.indexOf(flag);
    return idx >= 0 ? args[idx + 1] : def;
  };
  const host = getArg("--host", "127.0.0.1");
  const port = Number(getArg("--port", "5681"));
  const auth = args.includes("--auth");
  const iterations = Number(getArg("--iterations", "200"));
  const sizes = getArg("--sizes", "0,64,256,512,1024").split(",").map(Number);

  const sock = await makeFramedConn(host, port);
  const reader = new FrameReader(sock);
  const ch = auth
    ? new AuthenticatedChannel({ secret: DEFAULT_SECRET, channelId: DEFAULT_CHANNEL, replayWindowSize: 64 })
    : null;
  const td = new TextDecoder();
  const results = [];

  for (const sz of sizes) {
    const data = "x".repeat(sz);
    for (let w = 0; w < 5; w++) {
      const req = await buildRequest("ndn/local/sensor", w + 1, data, `tsw-${sz}-${w}`);
      const wire = ch ? ch.encode(req) : encodePacket(req);
      sendFrame(sock, wire);
      const reply = await reader.nextFrame();
      if (ch) ch.decode(reply);
      else decodePacket(reply);
    }

    const samples = [];
    let wireBytes = 0;
    for (let i = 0; i < iterations; i++) {
      const req = await buildRequest("ndn/local/sensor", i + 1, data, `ts-${sz}-${i}`);
      const t0 = process.hrtime.bigint();
      const wire = ch ? ch.encode(req) : encodePacket(req);
      wireBytes = wire.length;
      sendFrame(sock, wire);
      const reply = await reader.nextFrame();
      const resp = ch ? ch.decode(reply) : decodePacket(reply);
      const dtMs = Number(process.hrtime.bigint() - t0) / 1e6;
      if (resp.msgType !== MessageType.Response) throw new Error("unexpected msgType");
      const parsed = JSON.parse(td.decode(resp.optionalData));
      if (parsed.data !== data) throw new Error("payload mismatch");
      samples.push(dtMs);
    }

    samples.sort((a, b) => a - b);
    const mean = samples.reduce((a, b) => a + b, 0) / samples.length;
    results.push({
      payload_bytes: sz,
      wire_bytes: wireBytes,
      iterations,
      mean_ms: Math.round(mean * 10000) / 10000,
      p50_ms: Math.round(pct(samples, 0.5) * 10000) / 10000,
      p95_ms: Math.round(pct(samples, 0.95) * 10000) / 10000,
      min_ms: Math.round(samples[0] * 10000) / 10000,
      max_ms: Math.round(samples[samples.length - 1] * 10000) / 10000,
    });
  }

  sock.end();
  const { rss, hwm } = readProcRssMb();
  process.stdout.write(
    JSON.stringify(
      {
        runtime: "typescript-node",
        target: `${host}:${port}`,
        auth,
        rss_mb: Math.round(rss * 1000) / 1000,
        peak_mb: Math.round(hwm * 1000) / 1000,
        results,
      },
      null,
      2,
    ) + "\n",
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
