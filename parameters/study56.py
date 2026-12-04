import json
import sys
from compute import RF, at_bits, sqrt, pi
from ternary_screen import cost

rows=[at_bits(mode,23,200,56,'malicious',(34,35),two_bundles=True)
      for mode in ('POPRF','OPRF')]
if sys.argv[1:] == ['--q64']:
    rows=[at_bits(mode,k,K,64,'malicious',(39,40),two_bundles=two,closed_form=True)
          for mode,k,K,two in [('POPRF',30,200,False),('OPRF',29,1024,True)]]
    assert [(x['B_s'], x['digit_base'], x['B_1']) for x in rows] == [
        (2012,710,2017820), (2012,1419,8058497)]
elif sys.argv[1:]:
    raise SystemExit("expected --q64 or no arguments")
r=rows[-1]
assert all((x['q'],x['m'],x['ell'],x['s0'],x['sigma_es']) ==
           (r['q'],r['m'],r['ell'],r['s0'],r['sigma_es']) for x in rows)
costs={name: cost(dim*64,sd,r['q'],secret) for name,dim,sd,secret in [
    ('key',r['m'],RF(r['s0'])/sqrt(2*RF(pi)),(-1,1)),
    ('epoch',r['m'],RF(r['sigma_es']),(-1,1)),
    ('client',r['ell'],RF('.5'),(0,1))]}
print(json.dumps(dict(protocol=rows,legacy_costs=costs),indent=2))
assert all(min(min(v.values()) for v in item.values()) >= 128 for item in costs.values())
assert all(row['passes'] for row in rows)
