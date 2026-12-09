# T-LeOPaRd Artifact

Artifact for **T-LeOPaRd: Efficient Threshold Oblivious PRFs from Lattices**.
It contains parameter-selection scripts and C implementations of 2-out-of-3
T-LeOPaRd, with and without zero-knowledge proofs.

| Benchmark ID | Setting | Mode | Modulus | Correctness (kappa) | Uses per server and epoch (K) |
|---|---|---|---|---:|---:|
| `qp200` | Malicious | Partial | 2^56 - 27 | 23 | 200 |
| `qf200` | Malicious | Plain | 2^56 - 27 | 23 | 200 |
| `partial200` | Malicious | Partial | 2^64 - 59 | 30 | 200 |
| `plain1024` | Malicious | Plain | 2^64 - 59 | 29 | 1024 |
| `semi_partial60` | Semi-honest | Partial | 2^60 - 107 | 32 | 1024 |
| `semi_plain62` | Semi-honest | Plain | 2^62 - 171 | 32 | 1024 |

All profiles use ternary key components and 22-bit key commitments.
The semi-honest profiles run without proofs and pack coefficients at
the actual modulus bit width.

## Requirements

Linux x86-64 with AVX2, AES-NI, and AVX-512F/BW/DQ/VL. The proof and arithmetic
dependencies are included. Build on the target machine. On Ubuntu:

```sh
sudo apt install build-essential cmake python3 libgmp-dev libmpfr-dev util-linux procps
```

## Benchmark

```sh
./run.sh
```

The script builds and runs the six profiles above. It discards one warmup and
reports the arithmetic mean of three runs per profile, checking that Finalize
matches Eval. Malicious runs use fresh randomness, eight gadget digits and a
rejection batch of eight; all attempts count. The semi-honest runs check three
quorums with the same epoch and time one online request. The malicious regression checks
are not timed as benchmark runs. Override the defaults with, for example,
`RUNS=5 OMP_NUM_THREADS=8 ./run.sh`.

Raw measurements and `summary.{csv,json,md}` are saved in
`results/<timestamp>/`. The summary includes the time and communication of
each algorithm and breakdowns for malicious Request and BlindEval. Request
counts one message including the client commitment. BlindEval counts one
online server; malicious runs include independent request verification.
PreProc is per server and per epoch, before amortization. KB means 1024 bytes.

For the [single-thread experiment](SINGLE-THREAD.md), run
`OMP_NUM_THREADS=1 OMP_THREAD_LIMIT=1 ./run.sh`. SIMD remains enabled.

## Parameters

The benchmark uses the included parameter headers. SageMath is required
only to recompute the parameter screens or regenerate the server headers:

```sh
make paper-parameters
make proof-parameters
```

`make table-parameters` recomputes the ternary-share protocol rows of
both parameter tables. `make semi-honest-parameters` computes just the
semi-honest table. The other table rows are protocol parameter estimates.

Protocol tools are in `src/protocol/`, parameter scripts in `parameters/`,
and the proof and arithmetic backends in `src/lazer/` and `third_party/`.
