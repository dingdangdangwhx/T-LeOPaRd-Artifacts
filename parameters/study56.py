import json
import sys
from compute import RF, at_bits, sqrt, pi
from ternary_screen import cost

def measured_malicious(bits):
    if bits == 56:
        rows = [at_bits(mode, 23, 200, 56, "malicious", (34, 35), two_bundles=True)
                for mode in ("POPRF", "OPRF")]
    elif bits == 64:
        rows = [at_bits(mode, kappa, K, 64, "malicious", (39, 40),
                        two_bundles=two, closed_form=True)
                for mode, kappa, K, two in (("POPRF", 30, 200, False), ("OPRF", 29, 1024, True))]
        assert [(row["B_s"], row["digit_base"], row["B_1"]) for row in rows] == [
            (2012, 710, 2017820), (2012, 1419, 8058497)]
    else:
        raise ValueError("expected a measured modulus: 56 or 64")
    assert all(row["passes"] for row in rows)
    return rows


def main():
    if sys.argv[1:] not in ([], ["--q64"]):
        raise SystemExit("expected --q64 or no arguments")
    rows = measured_malicious(64 if sys.argv[1:] else 56)
    r = rows[-1]
    common = ("q", "m", "ell", "s0", "sigma_es")
    assert all(all(row[key] == r[key] for key in common) for row in rows)
    costs = {name: cost(dim * 64, sd, r["q"], secret) for name, dim, sd, secret in [
        ("key", r["m"], RF(r["s0"]) / sqrt(2 * RF(pi)), (-1, 1)),
        ("epoch", r["m"], RF(r["sigma_es"]), (-1, 1)),
        ("client", r["ell"], RF(".5"), (0, 1))]}
    assert all(min(min(v.values()) for v in item.values()) >= 128 for item in costs.values())
    print(json.dumps(dict(protocol=rows, legacy_costs=costs), indent=2))


if __name__ == "__main__":
    main()
