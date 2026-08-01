# Transport benchmark summary

- Generated at: 2026-07-31T22:53:27.830155Z
- Iterations per sample/mode: 5000
- Channel identifier: lan-a
- Scope: Microbenchmark of local Levis packet serialization and authenticated-envelope overhead; not a live LAN/Wi-Fi transport run.
- Security boundary: Authenticated modes measure HMAC envelope overhead with bounded nonce replay tracking, but do not replace full key exchange or session security.

## Headline comparisons

- Adding the authenticated envelope to Levis binary increases average wire size by 336.18 bytes and average round-trip codec cost by 174.74%.

## Mode summary

| Mode | Avg wire bytes | Avg round-trip ns | Round-trip msg/s |
| --- | ---: | ---: | ---: |
| Levis binary | 198.4 | 5344.94 | 187092.77 |
| Authenticated Levis | 534.58 | 14684.57 | 68098.67 |

## Interpretation

- These numbers are host-local codec measurements that quantify Levis serialization and authenticated-envelope overhead; they are not end-to-end network throughput or latency claims.
- The authenticated channel introduces a reproducible integrity/anti-replay overhead that should be budgeted explicitly when the protocol is lifted into a real transport stack.

## Localhost TCP loopback

- Iterations per sample/mode: 50
- Scope: Localhost TCP echo benchmark that measures real socket round-trip transport for pre-encoded Levis packet wires on 127.0.0.1.
- Security boundary: These loopback measurements include local kernel/socket overhead and packet validation on receive, but they are still single-host results rather than LAN/Wi-Fi deployment claims.
- Authenticated Levis reaches 13083035.08 B/s on average across the bounded localhost round-trip runs.

| Mode | Avg round-trip ns | p50 ns | p95 ns | Throughput B/s |
| --- | ---: | ---: | ---: | ---: |
| Levis binary | 109016.52 | 110262.6 | 134294.11 | 3890758.53 |
| Authenticated Levis | 101073.83 | 98295.7 | 118345.73 | 13083035.08 |
