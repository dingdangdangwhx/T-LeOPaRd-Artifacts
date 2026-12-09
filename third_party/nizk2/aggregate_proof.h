#include <errno.h>
#include <sys/random.h>

static void nizk2_private_seed(uint8_t seed[32]) {
  for (unsigned off=0;off<32;) {
    ssize_t n=getrandom(seed+off,32-off,0);
    if(n<0 && errno==EINTR) continue;
    if(n<=0) abort();
    off+=(unsigned)n;
  }
}

enum { ONLINE_ROWS=M+N+H, NORM_BLOCKS=6 };
typedef struct {
  polymat_t quotient;
  polyvec_t constant;
  polymat_ptr norms[NORM_BLOCKS];
  polyvec_ptr offsets[NORM_BLOCKS];
  spolymat_ptr *quad;
  spolyvec_ptr *lin;
  poly_ptr *t;
  unsigned offset;
} aggregate_statement;

static void aggregate_init(aggregate_statement *st,polymat_t A,polyvec_t t) {
  lnp_tbox_params_srcptr cfg=params->tbox_params;
  polyring_srcptr ring=cfg->tbox->ring;
  const unsigned lambda=cfg->quad_eval->lambda;
  const unsigned lengths[]={WIT_KEY_OFF,N,M+N,H,H};
  const unsigned offsets[]={0,WIT_KEY_OFF,WIT_ES_OFF,WIT_DIGIT_OFF,WIT_DIGIT_OFF+H};
  if(cfg->nbin ||
#if LEOPARD_LOGQ == 64
     cfg->nprime!=COM_ROWS || cfg->Z!=5 ||
#else
     cfg->nprime!=0 || cfg->Z!=NORM_BLOCKS || cfg->n[5]!=COM_ROWS ||
#endif
     cfg->tbox->m1-cfg->Z!=WIT_ROWS || cfg->tbox->l) abort();
  int_srcptr q=polyring_get_mod(ring);
  INT_T(qc,q->nlimbs); INT_T(inv,q->nlimbs);
  int_set_i64(qc,NIZK2_COM_Q); int_invmod(inv,qc,q);
  polymat_alloc(st->quotient,ring,COM_ROWS,WIT_ROWS); polymat_set_zero(st->quotient);
  polyvec_alloc(st->constant,ring,COM_ROWS);
  // Compute only occupied entries of qc^-1 * [D | Id | mu*Id | 0].
  for(unsigned i=0;i<COM_ROWS;i++) {
    for(unsigned j=0;j<COM_RANK;j++)
      poly_scale(polymat_get_elem(st->quotient,i,j),inv,polymat_get_elem(A,i,j));
    int_set(poly_get_coeff(polymat_get_elem(st->quotient,i,COM_RANK+i),0),inv);
    if(i>=COM_RANK) {
      unsigned j=WIT_KEY_OFF+i-COM_RANK;
      poly_scale(polymat_get_elem(st->quotient,i,j),inv,polymat_get_elem(A,i,j));
    }
    poly_scale(polyvec_get_elem(st->constant,i),inv,polyvec_get_elem(t,i));
  }
  for(unsigned i=0;i<5;i++) {
    st->offsets[i]=NULL;
    if(cfg->n[i]!=lengths[i]) abort();
    st->norms[i]=malloc(sizeof(polymat_t)); if(!st->norms[i]) abort();
    polymat_alloc(st->norms[i],ring,lengths[i],WIT_ROWS);
    polymat_set_zero(st->norms[i]);
    for(unsigned j=0;j<lengths[i];j++)
      int_set_i64(poly_get_coeff(polymat_get_elem(st->norms[i],j,offsets[i]+j),0),1);
  }
  st->norms[5]=st->quotient; st->offsets[5]=st->constant;
  st->offset=QUADEQ_INPUT_OFF;
  const unsigned size=st->offset+ONLINE_ROWS;
  st->quad=calloc(size,sizeof(*st->quad)); st->lin=calloc(size,sizeof(*st->lin));
  st->t=calloc(size,sizeof(*st->t)); if(!st->quad||!st->lin||!st->t) abort();
  for(unsigned i=0;i<ONLINE_ROWS;i++) {
    unsigned z=st->offset+i;
    spolyvec_ptr v=st->lin[z]=malloc(sizeof(spolyvec_t));
    if(!v) abort();
    spolyvec_alloc(v,ring,2*WIT_ROWS,N+2);
    for(unsigned j=0;j<N;j++) {
      poly_ptr a=polymat_get_elem(A,COM_ROWS+i,WIT_KEY_OFF+j);
      poly_fromcrt(a); poly_set(spolyvec_insert_elem(v,2*(WIT_KEY_OFF+j)),a);
    }
    poly_set_one(spolyvec_insert_elem(v,2*(WIT_ES_OFF+i)));
    if(i>=M+N) {
      poly_ptr digit=spolyvec_insert_elem(v,2*(WIT_ES_OFF+i+H));
      poly_set_zero(digit);
      int_set_i64(poly_get_coeff(digit,0),DECOMP_BASE);
    }
    spolyvec_sort(v); st->t[z]=polyvec_get_elem(t,COM_ROWS+i);
  }
}
static void aggregate_clear(aggregate_statement *st) {
  for(unsigned i=0;i<5;i++) { polymat_free(st->norms[i]); free(st->norms[i]); }
  for(unsigned i=st->offset;i<st->offset+ONLINE_ROWS;i++) {
    spolyvec_free(st->lin[i]); free(st->lin[i]);
  }
  free(st->quad); free(st->lin); free(st->t);
  polymat_free(st->quotient); polyvec_free(st->constant);
}
static size_t mixed_prover(uint8_t *proof,polyvec_t s,polymat_t A,polyvec_t t,
                           const uint8_t pp[32]) {
  aggregate_statement st;
  lnp_prover_state_t p;
  uint8_t seed[32]; size_t len=0;
  aggregate_init(&st,A,t);
  lnp_prover_init(p,pp,params->tbox_params);
#if LEOPARD_LOGQ == 64
  lnp_prover_set_statement_arp(p,st.quotient,NULL,st.constant);
  lnp_prover_set_statement_l2(p,st.norms,NULL,NULL);
#else
  lnp_prover_set_statement_l2(p,st.norms,NULL,st.offsets);
#endif
  lnp_prover_set_statement_quadeqs(p,st.quad,st.lin,st.t,ONLINE_ROWS);
  lnp_prover_set_witness(p,s,NULL); nizk2_private_seed(seed);
  lnp_prover_prove(p,proof,&len,seed);
  lnp_prover_clear(p); aggregate_clear(&st); return len;
}
static int mixed_verifier(const uint8_t *proof,polymat_t A,polyvec_t t,
                          const uint8_t pp[32]) {
  aggregate_statement st;
  lnp_verifier_state_t v;
  aggregate_init(&st,A,t); lnp_verifier_init(v,pp,params->tbox_params);
#if LEOPARD_LOGQ == 64
  lnp_verifier_set_statement_arp(v,st.quotient,NULL,st.constant);
  lnp_verifier_set_statement_l2(v,st.norms,NULL,NULL);
#else
  lnp_verifier_set_statement_l2(v,st.norms,NULL,st.offsets);
#endif
  lnp_verifier_set_statement_quadeqs(v,st.quad,st.lin,st.t,ONLINE_ROWS);
  int ok=lnp_verifier_verify(v,proof,NULL);
  lnp_verifier_clear(v); aggregate_clear(&st); return ok;
}
