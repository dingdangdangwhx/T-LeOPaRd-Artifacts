"""Compare one-use, kappa=32 semi-honest profiles; run with sage -python."""
import contextlib
import io
import json
import math
from functools import lru_cache

from compute import RF, at_bits, pi, sqrt
from ternary_screen import cost

COM_Q = 4194301
COM_RANK = 16
SECURITY = 128


@lru_cache(None)
def screened_cost(n, sd, q, secret):
    with contextlib.redirect_stdout(io.StringIO()):
        estimates = cost(n, RF(sd), q, secret)
    return min(v for model in estimates.values() for v in model.values())


def commitment(m, d):
    # Use the same opening envelope as the aggregate-capable commitment.
    opening_sq = 4 * (2 * COM_RANK + m) * d
    alphabet = 2 * math.isqrt(4 * m * d) + 1
    scale = COM_Q // alphabet
    distance = min(scale, COM_Q - (alphabet - 1) * scale)
    error = math.ceil(math.sqrt((2 * COM_RANK * d + 1) * opening_sq))
    binding_delta = 2 ** (math.log2(2 * math.sqrt(opening_sq)) ** 2 /
                          (4 * COM_RANK * d * math.log2(COM_Q)))
    hiding_bits = screened_cost(COM_RANK * d, "0.5", COM_Q, (0, 1))
    if not (2 * error < distance and binding_delta < 1.0044 and hiding_bits >= SECURITY):
        raise ValueError(f"rank-{COM_RANK} commitment at q_c={COM_Q} does not pass for m={m}")
    return dict(q=COM_Q, rank=COM_RANK, rows=COM_RANK + m, alphabet=alphabet,
                scale=scale, distance=distance, extraction_error_bound=error,
                binding_delta=binding_delta, hiding_bits=hiding_bits)


def candidate(mode, bits, ranks):
    model = "semi-honest-one-time"
    baseline = at_bits(mode, 32, 1, bits, model, ranks)
    m, ell, d = baseline["m"], baseline["ell"], baseline["d"]
    q = baseline["q"]
    client_bits = screened_cost(ell * d, "0.5", q, (0, 1))
    if client_bits < SECURITY:
        raise ValueError(f"{mode}: binary client rank does not pass the cost screen")
    rank_screens = []
    for rank in range(m, m + 16):
        row = at_bits(mode, 32, 1, bits, model, (rank, ell))
        reduced_sd = RF(row["s0"]) / sqrt(2 * RF(pi))
        key_bits = screened_cost(rank * d, str(reduced_sd), q, (-1, 1))
        epoch_bits = screened_cost(rank * d, str(row["sigma_es"]), q, (-1, 1))
        rank_screens.append(dict(m=rank, key_bits=key_bits, epoch_bits=epoch_bits))
        if min(key_bits, epoch_bits) >= SECURITY and row["passes"]:
            break
    else:
        raise ValueError(f"{mode}: no screened ternary key rank found")
    m = row["m"]
    ck = commitment(m, d)
    old_bytes = 3 * (ell + 2 * baseline["m"]) * d * bits // 8 + 32
    new_bytes = 3 * ck["rows"] * d * ck["q"].bit_length() // 8 + 32
    previous = at_bits(mode, 32, 1, bits - 8, model, (m, ell))
    assert not previous["passes"]
    return dict(mode=mode, baseline=baseline, ternary=row,
                previous_byte_aligned=previous, ternary_rank_screens=rank_screens,
                commitment=ck, min_legacy_cost_bits=dict(key=key_bits, epoch=epoch_bits, client=client_bits),
                uniform_pk_bytes=old_bytes, ternary_pk_bytes=new_bytes)


if __name__ == "__main__":
    print(json.dumps({
        "scope": "128-bit legacy cost screens, not a security proof; fixed client ranks and byte-aligned modulus.",
        "profiles": [candidate("POPRF", 56, (32, 35)), candidate("OPRF", 64, (37, 40))],
    }, indent=2))
