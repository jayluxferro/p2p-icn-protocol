# P2P-ICN Stress Manuscript Summary

- generated_at: `2026-07-31T22:53:27.231253+00:00`
- completed scenarios: `3`
- timed out scenarios: `1`
- rejected scenarios: `4`
- max consecutive losses tolerated: `2`
- average completed latency ticks: `6.0`
- max completed latency ticks: `10`
- average completed packet count: `4.0`
- average JSON packet bytes: `139.25`
- average binary packet bytes: `74.75`
- average binary reduction ratio: `0.4684`

## Loss sweep table

| loss budget | outcome | completion latency | response latency | packet count |
| --- | --- | --- | --- | --- |
| 0 | completed | 2 | 1 | 3 |
| 1 | completed | 6 | 5 | 4 |
| 2 | completed | 10 | 9 | 5 |
| 3 | timed_out | — | — | 4 |

## Transport framing profile

Representative packet encodings compare canonical JSON against the Levis binary frame. This is byte-size evidence from the simulator scaffold, not a live LAN/Wi-Fi benchmark.

| kind | JSON bytes | binary bytes | bytes saved | binary reduction |
| --- | --- | --- | --- | --- |
| discovery | 119 | 53 | 66 | 55.46% |
| request | 155 | 90 | 65 | 41.94% |
| response | 152 | 86 | 66 | 43.42% |
| ack | 131 | 70 | 61 | 46.56% |

### Loss-budget wire totals

| loss budget | outcome | JSON wire bytes | binary wire bytes | bytes saved | binary reduction |
| --- | --- | --- | --- | --- | --- |
| 0 | completed | 438 | 246 | 192 | 43.84% |
| 1 | completed | 593 | 336 | 257 | 43.34% |
| 2 | completed | 748 | 426 | 322 | 43.05% |
| 3 | timed_out | 620 | 360 | 260 | 41.94% |
