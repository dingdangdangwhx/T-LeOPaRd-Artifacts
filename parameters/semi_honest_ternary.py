"""Ternary key commitment and concrete cost checks for the parameter search."""
import contextlib
import io
import math
from functools import lru_cache

from compute import RF
from ternary_screen import cost

COM_Q = 4194301
COM_RANK = 16
SECURITY = 128
EPOCH_LIMIT = 1024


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
