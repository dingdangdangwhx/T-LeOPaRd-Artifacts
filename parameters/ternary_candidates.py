"""Regenerate the ternary protocol rows of Tables 2 and 3; run with sage -python."""
import argparse
import json
import sys
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache
from multiprocessing import get_context

from compute import DIMENSIONS, RF, TARGET_RHF, at_bits, pi, sqrt
from semi_honest_ternary import EPOCH_LIMIT, SECURITY, commitment, screened_cost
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
    malicious = model == "malicious"
    step = 8 if malicious else 1
    for bits in range(initial_bits, initial_bits + 32, step):
        if not malicious and not at_bits(mode, kappa, K, bits, model, (1, 1))["passes"]:
            continue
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
            prev = at_bits(mode, kappa, K, bits - step, model, (1, 1))
            if malicious and prev["passes"]:
                raise ValueError(f"need to examine smaller moduli for {mode} kappa={kappa}")
            prev_key = ("previous_byte_aligned_required_logq_at_rank_one" if malicious
                        else "previous_bit_required_logq_at_rank_one")
            return {
                **with_sizes(row),
                "measured_profile": False,
                prev_key: prev["required_logq"],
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
                    bits = 56 if kappa == 16 else 120 if plain else 104
                else:
                    bits = 40 if kappa == 16 else 108 if plain else 88
                K = EPOCH_LIMIT if model == "semi-honest" else 1024
                print(f"screening {model} {mode} kappa={kappa} K={K}", file=sys.stderr, flush=True)
                yield search(mode, kappa, K, model, bits)
        if not include_measured:
            continue
        if model == "malicious":
            measured_rows = measured_malicious(56) + measured_malicious(64)
        else:
            measured_rows = [search(mode, 32, EPOCH_LIMIT, model, 56)
                             for mode in ("POPRF", "OPRF")]
        for measured in measured_rows:
            yield {**with_sizes(measured), "measured_profile": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--setting", choices=("malicious", "semi-honest"))
    parser.add_argument("--candidates-only", action="store_true")
    parser.add_argument("--partial-k200", action="store_true",
                        help="screen the supplemental semi-honest Partial profile only")
    args = parser.parse_args()
    include_measured = not args.candidates_only
    if args.partial_k200:
        if args.setting or args.candidates_only:
            parser.error("--partial-k200 cannot be combined with table options")
        rows = [{**search("POPRF", 32, 200, "semi-honest", 54), "measured_profile": True}]
    elif args.setting:
        rows = list(table_rows([args.setting], include_measured))
    else:
        with ProcessPoolExecutor(max_workers=2, mp_context=get_context("spawn")) as pool:
            jobs = [pool.submit(calculate_table, model, include_measured)
                    for model in ("malicious", "semi-honest")]
            rows = [row for job in jobs for row in job.result()]
    print(json.dumps({
        "scope": "Protocol parameters; only malicious moduli are byte-aligned. "
                 "Communication is packed payload only; the client column counts Cx only.",
        "rows": sorted(rows,
                       key=lambda row: (row["model"], row["mode"] != "POPRF", row["kappa"])),
    }, indent=2))


def calculate_table(model, include_measured):
    return list(table_rows([model], include_measured))


if __name__ == "__main__":
    main()
