# Single-thread benchmark

Intel Core i7-11850H, Ubuntu 24.04, AVX-512 enabled. Each profile was measured
three times after one warmup, with one OpenMP thread pinned to one physical
core. Malicious runs use fresh randomness and rejection batches of eight, as
in the default benchmark. Correctness checks passed for all three size-two
quorums in every profile.

Times are in milliseconds. PreProc and BlindEval are per server; malicious
BlindEval includes request verification.

| Algorithm | `qp200` | `qf200` | `partial200` | `plain1024` | `semi_partial60` | `semi_plain62` |
|---|---:|---:|---:|---:|---:|---:|
| Setup | 0.041 | 0.025 | 0.024 | 0.029 | 0.001 | 0.001 |
| KeyGen | 22.994 | 19.349 | 27.332 | 35.306 | 1.653 | 1.670 |
| PreProc | 31.888 | 29.371 | 37.328 | 41.779 | 5.182 | 5.425 |
| Request | 4309.544 | 6425.136 | 5533.202 | 5205.282 | 89.279 | 97.862 |
| BlindEval | 2333.333 | 2036.587 | 2145.256 | 2053.091 | 0.057 | 0.063 |
| Finalize | 1038.588 | 866.576 | 728.616 | 728.553 | 0.034 | 0.036 |
| Eval | 67.667 | 61.067 | 100.559 | 106.737 | 81.979 | 85.838 |

For the primary 56-bit malicious profiles, relative to an eight-thread rerun
of the same code on the same machine:

| Profile | Request: 1 thread / 8 threads (s) | Slowdown | BlindEval per server: 1 thread / 8 threads (s) | Slowdown |
|---|---:|---:|---:|---:|
| Partial | 4.310 / 1.489 | 2.89x | 2.333 / 1.174 | 1.99x |
| Plain | 6.425 / 2.461 | 2.61x | 2.037 / 1.444 | 1.41x |

The ratios use the accompanying rerun, not the earlier eight-thread
measurements in the paper. With fresh randomness, the number of rejection
batches varies; one single-thread Plain request used four batches. The host
was not isolated from other workloads, so the ratios are indicative.
