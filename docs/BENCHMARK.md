# Benchmark

Measured on AMD Ryzen 5 5600H with Radeon Graphics, Python 3.14.10, cryptography 51.0.1, 2026-12-20. Run `.venv/bin/python tools/bench.py --write` to measure your own machine.

## Cryptography (one core)

| Operation | Per second | Time each |
|---|---:|---:|
| ECDSA P-256 sign | 33,932 | 29 µs |
| ECDSA P-256 verify | 13,177 | 76 µs |
| Cheap pre-check (unknown sender dropped before any crypto) | 1,164,963 | 0.9 µs |

The pre-check is about **88x cheaper** than one signature check. That ratio is why flood protection runs the cheap checks first.

The simulated receiver is given a budget of 400 verifications per second. That stands in for a small embedded CPU that is also doing other work. This laptop is far faster, so the budget is a modelling choice, not a measurement of any real V2X module.

## Simulator tick (target: under 100 ms, the tick length)

| Defences | Flood (frames/s) | Mean | 99th percentile | Worst |
|---|---:|---:|---:|---:|
| No security | 0 | 0.4 ms | 0.5 ms | 0.5 ms |
| No security | 2,500 | 19.9 ms | 31.7 ms | 32.9 ms |
| Signatures only | 0 | 1.0 ms | 1.1 ms | 1.2 ms |
| Signatures only | 2,500 | 2.1 ms | 2.9 ms | 3.0 ms |
| TrustLayer | 0 | 1.2 ms | 1.5 ms | 14.2 ms |
| TrustLayer | 2,500 | 3.2 ms | 4.0 ms | 4.5 ms |

Tick time is the wall-clock time to move six cars, sign frames and run the enabled receiver checks (up to the 400/s verification budget) for one 100 ms step, as measured by this script.
