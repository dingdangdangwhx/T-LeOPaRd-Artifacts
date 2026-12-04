"""Extraction CRS: trapdoor entries have coefficient magnitude at most one."""
import contextlib, io, json, os, sys
root=os.path.dirname(os.path.realpath(__file__))
load(os.path.join(root,'../third_party/estimator.py'))
q,qc,k,m,d=2**56-27,4194301,16,34,64
if '--q64' in sys.argv:
    q,m=2**64-59,39
open_sq=4*(2*k+m)*d
key_sq=4*m*d
component_open_sq=(2*k+m)*d
component_key_sq=m*d
kb=floor(sqrt(key_sq))
alphabet=2*kb+1
mu=qc//alphabet
assert is_prime(qc) and is_prime(q)
order=Mod(qc,2*d).multiplicative_order()
assert order==32 and (16*sqrt(d))**d<qc**order
err=ceil(sqrt((2*k*d+1)*open_sq))
# Centers from -kb through kb, including the gap across the modulus.
distance=min(mu,qc-(alphabet-1)*mu)
assert 2*err<distance
component_err=ceil(sqrt((2*k*d+1)*component_open_sq))
assert floor(sqrt(component_key_sq)) <= kb and 2*component_err < distance
delta=2**(log(2*sqrt(open_sq),2)**2/(4*k*d*log(qc,2)))
assert delta<1.0044
cost={}
for lbl,model in [('enum',BKZ.enum),('sieve',BKZ.sieve)]:
    with contextlib.redirect_stdout(io.StringIO()):
        est=estimate_lwe(k*d,alphaf(sigmaf(RR('0.5')),qc),qc,
                         secret_distribution=(0,1),reduction_cost_model=model)
    cost[lbl]={str(a):float(log(v['rop'],2)) for a,v in est.items() if 'rop' in v}
    assert cost[lbl] and min(cost[lbl].values())>=128
print(json.dumps(dict(q=int(q),qc=int(qc),rank=int(k),message_rank=int(m),
     encoding_alphabet=int(alphabet),scale=int(mu),distance=int(distance),
     max_bundle_key_l2_squared=int(key_sq),accepted_key_linf=int(kb),
     max_bundle_opening_l2_squared=int(open_sq),decode_error_bound=int(err),
     component_key_l2_squared=int(component_key_sq),component_opening_l2_squared=int(component_open_sq),
     component_decode_error_bound=int(component_err),collision_screen_delta=float(delta),cost=cost,
     scope="The online argument constrains one aggregate opening per assigned bundle at the max-bundle bounds. Extraction distance assumes the unit-bounded trapdoor; estimator checks are not a composed security proof."),indent=2))
