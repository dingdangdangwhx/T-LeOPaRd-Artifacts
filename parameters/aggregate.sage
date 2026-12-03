import sys

from t_leopard.proof_bounds import noise_budgets, RF
profile=sys.argv[1]
choices={'qp200':('POPRF',23,200,True),'qf200':('OPRF',23,200,True)}
mode,kappa,sessions,bundles=choices[profile]
name='_params'
d, fixed_q = 64, 2**56-27
qc,k,m,ell=4194301,16,34,35
C=k+m
m1,l=2*k+2*m+m+ell+2,0
n=[2*k+m,m,m+ell,1,1]
unit=RF("1.55")*sqrt(2*RF(pi))
from compute import at_bits
row = at_bits(mode,int(kappa),int(sessions),56,'malicious',(m,ell),two_bundles=bundles)
assert row['passes'] and row['q']==fixed_q and row['es_sampler_log']==3
online_log=row['online_sampler_log']
bounds=noise_budgets(8*unit,2^online_log*unit,m+ell,1,d)
B=[2*sqrt((2*k+m)*d),2*sqrt(m*d),2*bounds.preprocessing,bounds.digit_low,bounds.digit_high]
if '--sampler' in sys.argv:
    print('#pragma once')
    if bundles: print('#define LEOPARD_TWO_CERTIFIED_BUNDLES 1')
    for label,value in [('LEOPARD_EPOCH_LIMIT',sessions),('LEOPARD_KAPPA',kappa),('LEOPARD_ROUND_P',4),('NIZK2_GAUSSIAN_ERRORS',1),
            ('NIZK2_ES_LOG2STDEV',3),('NIZK2_ESP_LOG2STDEV',online_log),
            ('NIZK2_DECOMP_BASE',bounds.digit_base),('NIZK2_DECOMP_LEN',2),
            ('NIZK2_COMPONENT_BS',bounds.preprocessing),('NIZK2_ACCEPTED_BS',2*bounds.preprocessing),
            ('NIZK2_DIGIT_LOW',bounds.digit_low),('NIZK2_DIGIT_HIGH',bounds.digit_high),
            ('NIZK2_ACCEPTED_B1',bounds.online)]:
        print('#define %s %d'%(label,value))
    sys.exit()
alpha=ceil(sqrt(sum(b*b for b in B)))
nbin,nprime=0,0
# Use the registered commitment encoding in both layouts.
alphabet=2*floor(2*sqrt(m*d))+1
mu=qc//alphabet
# Conservative even before the driver re-centers the sum modulo qc.
honest_raw=k*d*(qc//2)*2+2+2*mu+2*(qc//2)
honest_u=ceil(honest_raw/qc)
Bprime=0
B.append(ceil(honest_u*sqrt(C*d)))
n.append(C)
statistical_security=130
verbose,code,loaded,codegen_err=1,1,1,0
load('lnp-tbox-codegen.sage')
assert not codegen_err and eknow < mpf(2)**(-128)
U=ceil(honest_u*sqrt(C*d))
raw=ceil(sqrt(k*d)*(qc//2)*B[0]+B[0]+mu*floor(B[1])+2*(qc//2))
assert 2*(2*140*ceil(sqrt(d)))*(raw+qc*U) < fixed_q
assert 2*sqrt(2*k*d+1)*B[0] < mu and alphabet==187
print('// Parsed coefficient bounds: key_linf=%d; quotient_linf=%d; honest_quotient_linf=%d.'%(floor(B[1]),U,honest_u))
print('static const lin_params_t params = {{ .tbox_params = _params, .ns1_indices = %d }};'%m1)
