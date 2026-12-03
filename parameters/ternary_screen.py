"""Run with sage -python. Classical small-secret screens, not a reduction proof."""
from compute import lattice_estimator, log

def cost(n, sd, q, secret):
    est = lattice_estimator()
    alpha = est.alphaf(est.sigmaf(sd), q)
    return {name: {a: float(log(v["rop"], 2)) for a, v in
                   est.estimate_lwe(n, alpha, q, secret_distribution=secret,
                                    reduction_cost_model=model).items() if "rop" in v}
            for name, model in (("sieve", est.BKZ.sieve), ("enum", est.BKZ.enum))}

