#include "../src/protocol/nizk2.c"

int main(void) {
  polyring_srcptr ring=params->tbox_params->tbox->ring;
  polyvec_t expected,actual;
  polyvec_alloc(expected,ring,1);
  polyvec_alloc(actual,ring,1);
  polyvec_t digits,lo,hi;
  polyvec_alloc(digits,ring,2);
  polyvec_get_subvec(lo,digits,0,1,1);
  polyvec_get_subvec(hi,digits,1,1,1);
  int64_t raw[D]={0};
  raw[0]=(int64_t)DECOMP_BASE*NIZK2_DIGIT_HIGH;
  polyvec_set_coeffvec_i64(expected,raw); decompose_es_prime(digits,expected);
  if(!within_l2(lo,NIZK2_DIGIT_LOW) || !within_l2(hi,NIZK2_DIGIT_HIGH)) return 1;
  raw[0]+=DECOMP_BASE;
  polyvec_set_coeffvec_i64(expected,raw); decompose_es_prime(digits,expected);
  if(within_l2(hi,NIZK2_DIGIT_HIGH)) return 1;
  polyvec_free(digits);
  polyvec_set_zero(expected);
  int_set_i64(poly_get_coeff(polyvec_get_elem(expected,0),0),-12);
  if(!within_l2(expected,12) || within_l2(expected,11)) { fputs("boundary failed\n",stderr); return 1; }
  uint8_t seed[32]={0};
  for(unsigned i=0;i<256;i++) {
    seed[0]=i;
    polyvec_grandom(expected,0,seed,0);
    if(within_l2(expected,12)) continue;
    polyvec_grandom(expected,0,seed,1);
    if(!within_l2(expected,12)) continue;
    sample_bounded_gaussian(actual,seed,0,12);
    if(!polyvec_eq(actual,expected)) { fputs("retry mismatch\n",stderr); return 1; }
    polyvec_free(expected); polyvec_free(actual); return 0;
  }
  fputs("no test seed crossed the threshold\n",stderr);
  return 1;
}
