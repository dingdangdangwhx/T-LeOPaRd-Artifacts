"""Regenerate the ternary protocol rows of Tables 2 and 3; run with sage -python."""
import argparse
import json
import sys
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache
from multiprocessing import get_context

from compute import DIMENSIONS, RF, TARGET_RHF, at_bits, pi, sqrt
from semi_honest_ternary import SECURITY, candidate, commitment, screened_cost
from study56 import measured_malicious


def with_sizes(row):
    m, ell, d, h, bits = (row[k] for k in ("m", "ell", "d", "h", "logq"))
    ck = commitment(m, d)
    return {
        **row,
        "component_distribution": "iid ternary",
        "commitment": ck,
        "sizes_KiB": {
            "pk": (3 * ck["rows"] * d * ck["q"].bit_length() + 8 * 32) / 8192,
            "server_preprocessing": 2 * (m + ell) * d * bits / 8192,
            "server_online": h * d * bits / 8192,
            "client_matrix": h * m * d * bits / 8192,
        },
    }


@lru_cache(None)
def binary_rank(bits, q):
    # Start from the reference client rank and check the implemented binary law.
    ell = DIMENSIONS.rank(TARGET_RHF[128], 64, bits, 1, True)
    while screened_cost(ell * 64, "0.5", q, (0, 1)) < SECURITY:
        ell += 1
    return ell


def search(mode, kappa, K, model, initial_bits):
    # An initial modulus comes from the uniform-reference table; the screen
    # below recalculates the requirements and checks the preceding byte size.
    for bits in range(initial_bits, initial_bits + 32, 8):
        reference = at_bits(mode, kappa, K, bits, model)
        ell = binary_rank(bits, reference["q"])
        for m in range(reference["m"], reference["m"] + 24):
            row = at_bits(mode, kappa, K, bits, model, (m, ell))
            if not row["passes"]:
                break
            reduced_sd = RF(row["s0"]) / sqrt(2 * RF(pi))
            key_bits = screened_cost(m * row["d"], str(reduced_sd), row["q"], (-1, 1))
            epoch_bits = screened_cost(m * row["d"], str(row["sigma_es"]), row["q"], (-1, 1))
            if min(key_bits, epoch_bits) < SECURITY:
                continue
            # With unchanged query/reuse limits, even the smallest geometry
            # must fail the correctness screen at the preceding byte size.
            prev = at_bits(mode, kappa, K, bits - 8, model, (1, 1))
            if prev["passes"]:
                raise ValueError(f"need to examine smaller moduli for {mode} kappa={kappa}")
            return {
                **with_sizes(row),
                "measured_profile": False,
                "previous_byte_aligned_required_logq_at_rank_one": prev["required_logq"],
                "min_legacy_cost_bits": dict(key=key_bits, epoch=epoch_bits,
                                             client=screened_cost(ell * 64, "0.5", row["q"], (0, 1))),
            }
    raise ValueError(f"no candidate passed for {model} {mode} kappa={kappa}")


def table_rows(settings, include_measured):
    for model in settings:
        for mode in ("POPRF", "OPRF"):
            for kappa in (16, 64):
                plain = mode == "OPRF"
                if model == "malicious":
                    K = 2**32 if plain and kappa == 64 else 1024
                    bits = 56 if kappa == 16 else 120 if plain else 104
                else:
                    K = 1
                    bits = 40 if kappa == 16 else 112 if plain else 88
                print(f"screening {model} {mode} kappa={kappa} K={K}", file=sys.stderr, flush=True)
                yield search(mode, kappa, K, model, bits)
        if not include_measured:
            continue
        if model == "malicious":
            measured_rows = measured_malicious(56) + measured_malicious(64)
        else:
            measured_rows = [candidate(mode, bits, ranks)["ternary"]
                             for mode, bits, ranks in (("POPRF", 56, (32, 35)), ("OPRF", 64, (37, 40)))]
        for measured in measured_rows:
            yield {**with_sizes(measured), "measured_profile": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--setting", choices=("malicious", "semi-honest-one-time"))
    parser.add_argument("--candidates-only", action="store_true")
    args = parser.parse_args()
    include_measured = not args.candidates_only
    if args.setting:
        rows = list(table_rows([args.setting], include_measured))
    else:
        with ProcessPoolExecutor(max_workers=2, mp_context=get_context("spawn")) as pool:
            jobs = [pool.submit(calculate_table, model, include_measured)
                    for model in ("malicious", "semi-honest-one-time")]
            rows = [row for job in jobs for row in job.result()]
    print(json.dumps({
        "scope": "Byte-aligned protocol estimates, not new proof parameters or benchmarks. "
                 "Communication is packed payload only; the client column counts Cx only.",
        "rows": sorted(rows,
                       key=lambda row: (row["model"], row["mode"] != "POPRF", row["kappa"])),
    }, indent=2))


def calculate_table(model, include_measured):
    return list(table_rows([model], include_measured))


if __name__ == "__main__":
    main()
