/* Proof-free protocol benchmark: shared client fast path and RNS arithmetic. */
#include "nizk1.c"
#include "gaussian_lnp.h"
#include "wire.h"

enum { SH_COMPONENTS = 3, SH_SERVERS = 3 };
static const unsigned int holder_masks[SH_COMPONENTS] = {3,5,6};
enum { EPOCH_BYTES = 8, REQUEST_HEADER = 24, REPLY_HEADER = 28 };

static double now_sec(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC,&t);
  return (double)t.tv_sec + 1e-9*(double)t.tv_nsec;
}

static void canonical(polx *v, size_t count) {
  leopard_coeff *coeffs = checked_malloc(count*N*sizeof(*coeffs),"canonical coefficients");
  export_polx_coeffs(coeffs,v,count);
  import_polx_coeffs(v,coeffs,count);
  free(coeffs);
}

static void binary_vector(polx *out, size_t count) {
  poly *small = alloc_polyvec(count);
  uint8_t *bits = checked_malloc((count*N+7)/8,"binary coins");
  randombytes(bits,(count*N+7)/8);
  for(size_t i=0;i<count;i++)
    for(size_t j=0;j<N;j++) {
      size_t index=i*N+j;
      small[i].vec->c[j]=(bits[index/8]>>(index%8))&1;
    }
  polxvec_frompolyvec(out,small,count);
  free(bits);
  free(small);
}

static void ternary_vector(polx *out, size_t count) {
  poly *small = alloc_polyvec(count);
  uint8_t coins[256];
  size_t j = 0;
  while(j<count*N) {
    randombytes(coins,sizeof(coins));
    for(size_t i=0;i<sizeof(coins) && j<count*N;i++) {
      if(coins[i]==255) continue;
      small[j/N].vec->c[j%N]=(int)(coins[i]%3)-1;
      j++;
    }
  }
  polxvec_frompolyvec(out,small,count);
  free(small);
}

static void commitment_matrix(polx *out, size_t count, const uint8_t seed[32]) {
  shake128incctx ctx;
  uint8_t bytes[3*128];
  leopard_coeff *coeffs=checked_malloc(count*N*sizeof(*coeffs),"commitment matrix");
  shake128_inc_init(&ctx);
  absorb_bytes(&ctx,"T-LeOPaRd-semi-key-commit",25);
  absorb_bytes(&ctx,seed,32);
  shake128_inc_finalize(&ctx);
  size_t j=0;
  while(j<count*N) {
    shake128_inc_squeeze(bytes,sizeof(bytes),&ctx);
    for(size_t i=0;i<sizeof(bytes) && j<count*N;i+=3) {
      uint32_t x=(uint32_t)bytes[i]|(uint32_t)bytes[i+1]<<8|(uint32_t)bytes[i+2]<<16;
      x&=(1u<<NIZK2_COM_BITS)-1;
      if(x>=NIZK2_COM_Q) continue;
      coeffs[j++]=(leopard_coeff)x-NIZK2_COM_Q/2;
    }
  }
  import_polx_coeffs(out,coeffs,count);
  free(coeffs);
}

static void gaussian_vector(polx *out, size_t count, unsigned int level,
                            const uint8_t *fixed_seed) {
  uint8_t seed[16];
  int64_t *coeffs=checked_malloc(count*N*sizeof(*coeffs),"Gaussian coefficients");
  if(fixed_seed != NULL) memcpy(seed,fixed_seed,sizeof(seed));
  else randombytes(seed,sizeof(seed));
  gaussian_lnp_i64(coeffs,count*N,seed,0,level);
  polxvec_fromint64vec(out,count,1,coeffs);
  free(coeffs);
}

static void matrix_vector(polx *out, const polx *matrix, const polx *v,
                          size_t rows, size_t cols) {
  for(size_t i=0;i<rows;i++)
    polxvec_sprod(out+i,matrix+i*cols,v,cols);
}

static void pack_centered(uint8_t *out, const leopard_coeff *x, size_t n,
                          uint64_t q, unsigned int bits) {
  uint64_t residues[n];
  for(size_t i=0;i<n;i++)
    residues[i]=(uint64_t)x[i]+(x[i]<0 ? q : UINT64_C(0));
  leopard_pack_u64_offsets(out,residues,n,bits);
}

static size_t pack_polys(uint8_t *out, const polx *in, size_t rank) {
  leopard_coeff coeffs[rank*N];
  export_polx_coeffs(coeffs,in,rank);
  pack_centered(out,coeffs,rank*N,LEOPARD_MOD_Q,LOGQ);
  return leopard_packed_payload_bytes(rank*N,LOGQ);
}

static int unpack_polys(polx *out, const uint8_t *in, size_t rank) {
  uint64_t residues[rank*N];
  leopard_coeff coeffs[rank*N];
  leopard_unpack_u64_offsets(residues,rank*N,LOGQ,in);
  for(size_t i=0;i<rank*N;i++) {
    const uint64_t a=residues[i];
    if(a>=LEOPARD_MOD_Q) return 1;
    coeffs[i]=(leopard_coeff)(a>LEOPARD_MOD_Q/2 ? (__int128)a-LEOPARD_MOD_Q : a);
  }
  import_polx_coeffs(out,coeffs,rank);
  return 0;
}

static int check_full_width_product(void) {
  leopard_coeff a[N], b[N], actual[N], expected[N]={0};
  polx pa[1], pb[1], product[1];
  uint8_t packet[N*LOGQ/8];
  for(size_t i=0;i<N;i++) {
    const int64_t positive=(int64_t)(LEOPARD_MOD_Q/2);
    a[i]=(i%2 ? -positive : positive)-(int64_t)i;
    if(a[i]<-positive) a[i]+=2*(int64_t)i;
    b[i]=(i%3 ? positive : -positive)/2+(int64_t)(17*i);
  }
  for(size_t i=0;i<N;i++)
    for(size_t j=0;j<N;j++) {
      const size_t k=(i+j)%N;
      const __int128 term=(__int128)a[i]*b[j];
      expected[k]=scalar_modq(expected[k]+(i+j<N ? term : -term));
    }
  import_polx_coeffs(pa,a,1);
  import_polx_coeffs(pb,b,1);
  polx_mul(product,pa,pb);
  if(pack_polys(packet,product,1)!=sizeof(packet) || unpack_polys(product,packet,1))
    return 0;
  export_polx_coeffs(actual,product,1);
  return !memcmp(actual,expected,sizeof(actual));
}

static int check_eval_product(const polx *product, const polx *bx, const polx *master,
                              size_t m) {
  __int128 expected[N]={0};
  leopard_coeff a[N], k[N], actual[N];
  for(size_t r=0;r<m;r++) {
    export_polx_coeffs(a,bx+r,1);
    export_polx_coeffs(k,master+r,1);
    for(size_t j=0;j<N;j++) {
      if(k[j]<-SH_COMPONENTS || k[j]>SH_COMPONENTS) return 0;
      for(size_t i=0;i<N;i++) {
        __int128 term=(__int128)a[i]*k[j];
        if(i+j<N) expected[i+j]+=term;
        else expected[i+j-N]-=term;
      }
    }
  }
  export_polx_coeffs(actual,product,1);
  for(size_t i=0;i<N;i++)
    if(actual[i]!=scalar_modq(expected[i])) return 0;
  return 1;
}

static void output_hash(uint8_t out[32], const polx *z, const uint8_t tag[16],
                        const uint8_t bits[80], const uint8_t pk_hash[32]) {
  uint8_t rounded[64];
  shake128incctx ctx;
  leopard_round_polx_p(rounded,z);
  shake128_inc_init(&ctx);
  absorb_bytes(&ctx,"T-LeOPaRd-proof-free-output",26);
  absorb_bytes(&ctx,tag,16);
  absorb_bytes(&ctx,bits,80);
  absorb_bytes(&ctx,rounded,sizeof(rounded));
  absorb_bytes(&ctx,pk_hash,32);
  shake128_inc_finalize(&ctx);
  shake128_inc_squeeze(out,32,&ctx);
}

static void offset_and_eval_noise(polx *offset, polx *eval_noise,
                                  const uint8_t pk_hash[32],
                                  const uint8_t secret[16],
                                  const uint8_t tag[16], const uint8_t bits[80]) {
  shake128incctx ctx;
  uint8_t seed[16], bytes[QBYTES];
  leopard_coeff coeffs[64];
  const unsigned __int128 q=((unsigned __int128)1<<LOGQ)-QOFF;
  shake128_inc_init(&ctx);
  absorb_bytes(&ctx,"T-LeOPaRd-ROpk",14);
  absorb_bytes(&ctx,pk_hash,32);
  absorb_bytes(&ctx,tag,16);
  absorb_bytes(&ctx,bits,80);
  shake128_inc_finalize(&ctx);
  for(size_t i=0;i<N;i++) {
    unsigned __int128 value;
    do {
      value=0;
      shake128_inc_squeeze(bytes,sizeof(bytes),&ctx);
      for(size_t j=0;j<sizeof(bytes);j++) value|=(unsigned __int128)bytes[j]<<(8*j);
      value&=(((unsigned __int128)1<<LOGQ)-1);
    } while(value>=q);
    coeffs[i]=(leopard_coeff)(value>q/2 ? (__int128)value-(__int128)q : (__int128)value);
  }
  import_polx_coeffs(offset,coeffs,1);
  if(eval_noise==NULL) return;
  shake128_inc_init(&ctx);
  absorb_bytes(&ctx,"T-LeOPaRd-ROE",13);
  absorb_bytes(&ctx,secret,16);
  absorb_bytes(&ctx,tag,16);
  absorb_bytes(&ctx,bits,80);
  shake128_inc_finalize(&ctx);
  shake128_inc_squeeze(seed,sizeof(seed),&ctx);
  gaussian_vector(eval_noise,1,SH_ONLINE_LOG,seed);
}

static int run_once(size_t run, int report) {
  const size_t m=DEMO_M, ell=UMC_ELL, rows=m+ell, rank=NIZK2_COM_RANK;
  const size_t com_rows=rank+m;
  const size_t cx_bytes=m*N*LOGQ/8, cr_bytes=(UMC_N+rows)*N*10/8;
  const size_t vk_bytes=rows*N*LOGQ/8;
  uint8_t publications[SH_SERVERS][EPOCH_BYTES+2*vk_bytes];
  uint8_t request[REQUEST_HEADER+cx_bytes+cr_bytes];
  uint8_t replies[SH_SERVERS][REPLY_HEADER+N*LOGQ/8];
  const unsigned int quorums[3]={5,3,6};
  leopard_pp pp;
  leopard_preq_data pre_public={0};
  leopard_pre_state_data pre={0};
  leopard_nizk1_fast_public_profile fast={0}, measured_fast={0};
  uint8_t secret[16], seed_hash[32], pk_hash[32], tag[16], bits[80];
  uint8_t input[10]={0x5a,0xc3,0x19,0x80,0x27,0x71,0x04,0xbe,0xd2,0x61};
  const uint8_t tag_bytes[]="POPRF-tag-00001";
  polx *keys=alloc_polxvec(3*m), *commit=alloc_polxvec(com_rows);
  polx *master=alloc_polxvec(m), *A=alloc_polxvec(com_rows*rank);
  polx *r=alloc_polxvec(rank), *e=alloc_polxvec(com_rows);
  polx *vk=alloc_polxvec(3*3*rows), *es=alloc_polxvec(3*3*rows);
  polx *ar=alloc_polxvec(m*rows), *ar_t=alloc_polxvec(m*rows);
  polx *cx=alloc_polxvec(m), *bx=alloc_polxvec(m), *mask=alloc_polxvec(rows);
  polx *key_sum=alloc_polxvec(m), *vsum=alloc_polxvec(rows), *esum=alloc_polxvec(rows);
  polx z[1], offset[1], eval_noise[1], eps[1], u[1], usum[1], epssum[1], tmp[1], exact[1];
  double times[7]={0}, server_times[2]={0}, started;
  unsigned int epoch_uses[SH_SERVERS]={0};
  int rc=1;

  started=now_sec();
  randombytes((uint8_t *)&pp,sizeof(pp));
  times[0]=now_sec()-started;

  started=now_sec();
  randombytes(secret,sizeof(secret));
  shake128(seed_hash,sizeof(seed_hash),secret,sizeof(secret));
  commitment_matrix(A,com_rows*rank,pp.nizk2_pp);
  shake128incctx hash;
  shake128_inc_init(&hash);
  absorb_bytes(&hash,"T-LeOPaRd-PK",12);
  polxvec_setzero(master,m);
  for(size_t c=0;c<3;c++) {
    polx *key=keys+c*m;
    ternary_vector(key,m);
    binary_vector(r,rank);
    binary_vector(e,com_rows);
    matrix_vector(commit,A,r,com_rows,rank);
    polxvec_add(commit,commit,e,com_rows);
    for(size_t i=0;i<m;i++) {
      polx_scale_add(commit+rank+i,key+i,SH_COM_SCALE);
      polx_add(master+i,master+i,key+i);
    }
    /* The integer row products fit below q/2 before reduction modulo q_c. */
    leopard_coeff coeffs[com_rows*N];
    uint64_t residues[com_rows*N];
    uint8_t packed[com_rows*N*NIZK2_COM_BITS/8];
    export_polx_coeffs(coeffs,commit,com_rows);
    for(size_t i=0;i<com_rows*N;i++) {
      leopard_coeff v=coeffs[i]%NIZK2_COM_Q;
      residues[i]=(uint64_t)(v<0 ? v+NIZK2_COM_Q : v);
    }
    leopard_pack_u64_offsets(packed,residues,com_rows*N,NIZK2_COM_BITS);
    absorb_bytes(&hash,packed,sizeof(packed));
  }
  absorb_bytes(&hash,seed_hash,sizeof(seed_hash));
  shake128_inc_finalize(&hash);
  shake128_inc_squeeze(pk_hash,sizeof(pk_hash),&hash);
  times[1]=now_sec()-started;

  /* All three quorum checks reuse the same published epoch. */
  uint8_t epoch[8]={0,0,0,0,0,0,0,1};
  uint8_t material[sizeof("T-LeOPaRd-epoch-v1")-1+32+8], seed[16];
  memcpy(material,"T-LeOPaRd-epoch-v1",sizeof(material)-40);
  memcpy(material+sizeof(material)-40,pk_hash,32);
  memcpy(material+sizeof(material)-8,epoch,8);
  started=now_sec();
  for(size_t server=0;server<SH_SERVERS;server++) {
    shake128(seed,16,material,sizeof(material));
    leopard_public_almostuniform(ar,m*rows,seed,NONCE_AR_BASE,leopard_public_threads());
    canonical(ar,m*rows);
    for(size_t i=0;i<rows;i++)
      for(size_t k=0;k<m;k++) polxvec_copy(ar_t+i*m+k,ar+k*rows+i,1);
    memcpy(publications[server],epoch,EPOCH_BYTES);
    size_t off=EPOCH_BYTES;
    for(size_t c=0;c<3;c++) if(holder_masks[c]&(1u<<server)) {
      size_t index=(server*3+c)*rows;
      gaussian_vector(es+index,rows,3,NULL);
      matrix_vector(vk+index,ar_t,keys+c*m,rows,m);
      for(size_t i=0;i<rows;i++) polx_add(vk+index+i,vk+index+i,es+index+i);
      off+=pack_polys(publications[server]+off,vk+index,rows);
    }
    if(off!=sizeof(publications[server])) goto cleanup;
  }
  times[2]=(now_sec()-started)/SH_SERVERS;
  /* Preprocessing publications are decoded once and cached by the client. */
  for(size_t server=0;server<SH_SERVERS;server++) {
    size_t off=EPOCH_BYTES;
    for(size_t c=0;c<3;c++) if(holder_masks[c]&(1u<<server)) {
      if(unpack_polys(vk+(server*3+c)*rows,publications[server]+off,rows)) goto cleanup;
      off+=vk_bytes;
    }
  }

  for(size_t qi=0;qi<3;qi++) {
    input[9]=(uint8_t)(0x61+qi);
    uint8_t finalized[32], evaluated[32], repeated[32];
    started=now_sec();
    shake128(seed,16,material,sizeof(material));
    leopard_client_epoch(seed,1);
    leopard_pre_state_data_clear(&pre);
    leopard_preq_data_clear(&pre_public);
    if(leopard_nizk1_preproc_client_data(&pre_public,&pre,&pp,1)) goto cleanup;
    leopard_tag_hash(tag,tag_bytes,sizeof(tag_bytes)-1);
    leopard_expand_input_bits(bits,input);
    if(leopard_fast_public_compute_preprocessed(&fast,&pre,0,tag,bits,NULL,cx)) goto cleanup;
    memcpy(request,epoch,EPOCH_BYTES);
    memcpy(request+EPOCH_BYTES,tag,sizeof(tag));
    if(pack_polys(request+REQUEST_HEADER,cx,m)!=cx_bytes ||
       pre.cr_rows!=UMC_N+rows) goto cleanup;
    pack_centered(request+REQUEST_HEADER+cx_bytes,pre.cr_coeffs,pre.cr_rows*N,UMC_MODP,10);
    import_polx_coeffs(mask,pre.rhat_coeffs,rows);
    double request_time=now_sec()-started;

    polxvec_setzero(usum,1); polxvec_setzero(epssum,1);
    polxvec_setzero(vsum,rows); polxvec_setzero(esum,rows);
    size_t active=0;
    for(size_t server=0;server<3;server++) if(quorums[qi]&(1u<<server)) {
      started=now_sec();
      if(epoch_uses[server]>=SH_EPOCH_LIMIT) goto cleanup;
      if(unpack_polys(cx,request+REQUEST_HEADER,m)) goto cleanup;
      polxvec_setzero(key_sum,m);
      for(size_t c=0;c<3;c++) {
        unsigned int intersection=quorums[qi]&holder_masks[c];
        unsigned int owner=31u-(unsigned int)__builtin_clz(intersection);
        if(owner!=server) continue;
        for(size_t k=0;k<m;k++) polx_add(key_sum+k,key_sum+k,keys+c*m+k);
      }
      gaussian_vector(eps,1,SH_ONLINE_LOG,NULL);
      polxvec_sprod(u,cx,key_sum,m);
      polx_add(u,u,eps);
      memcpy(replies[server],request,REQUEST_HEADER);
      memset(replies[server]+REQUEST_HEADER,0,REPLY_HEADER-REQUEST_HEADER);
      replies[server][REQUEST_HEADER]=(uint8_t)server;
      pack_polys(replies[server]+REPLY_HEADER,u,1);
      epoch_uses[server]++;
      double elapsed=now_sec()-started;
      if(qi==0) server_times[active]=elapsed;
      active++;
      polx_add(epssum,epssum,eps);
    }
    if(active!=2) goto cleanup;

    started=now_sec();
    for(size_t server=0;server<SH_SERVERS;server++) if(quorums[qi]&(1u<<server)) {
      if(unpack_polys(u,replies[server]+REPLY_HEADER,1)) goto cleanup;
      polx_add(usum,usum,u);
    }
    for(size_t c=0;c<3;c++) {
      unsigned int intersection=quorums[qi]&holder_masks[c];
      unsigned int owner=31u-(unsigned int)__builtin_clz(intersection);
      size_t index=(owner*3+c)*rows;
      for(size_t k=0;k<rows;k++) polx_add(vsum+k,vsum+k,vk+index+k);
    }
    polxvec_sprod(tmp,mask,vsum,rows);
    polx_sub(z,usum,tmp);
    offset_and_eval_noise(offset,NULL,pk_hash,NULL,tag,bits);
    polx_add(z,z,offset);
    output_hash(finalized,z,tag,bits,pk_hash);
    double finalize_time=now_sec()-started;

    started=now_sec();
    if(leopard_compute_bxt_fast(bx,tag,bits)) goto cleanup;
    canonical(bx,m);
    polxvec_sprod(exact,bx,master,m);
    offset_and_eval_noise(offset,eval_noise,pk_hash,secret,tag,bits);
    polx_add(tmp,exact,offset); polx_add(tmp,tmp,eval_noise);
    output_hash(evaluated,tmp,tag,bits,pk_hash);
    double eval_time=now_sec()-started;
    if(qi==0 && !check_eval_product(exact,bx,master,m)) {
      fprintf(stderr,"short-key evaluation product mismatch\n");
      goto cleanup;
    }
    offset_and_eval_noise(offset,eval_noise,pk_hash,secret,tag,bits);
    polx_add(tmp,exact,offset); polx_add(tmp,tmp,eval_noise);
    output_hash(repeated,tmp,tag,bits,pk_hash);
    /* Check cancellation before rounding, separately from output agreement. */
    for(size_t c=0;c<3;c++) {
      unsigned int intersection=quorums[qi]&holder_masks[c];
      unsigned int owner=31u-(unsigned int)__builtin_clz(intersection);
      size_t index=(owner*3+c)*rows;
      for(size_t k=0;k<rows;k++) polx_add(esum+k,esum+k,es+index+k);
    }
    polxvec_sprod(tmp,mask,esum,rows);
    polx_sub(tmp,epssum,tmp); polx_add(tmp,tmp,exact); polx_add(tmp,tmp,offset);
    leopard_coeff actual[N], expected[N];
    export_polx_coeffs(actual,z,1); export_polx_coeffs(expected,tmp,1);
    if(memcmp(actual,expected,sizeof(actual))) {
      fprintf(stderr,"exact cancellation mismatch quorum=%u\n",quorums[qi]);
      goto cleanup;
    }
    if(memcmp(finalized,evaluated,32)||memcmp(evaluated,repeated,32)) {
      fprintf(stderr,"rounding/output mismatch quorum=%u\n",quorums[qi]);
      goto cleanup;
    }
    if(qi==0) {
      times[3]=request_time;
      measured_fast=fast;
      times[4]=(server_times[0]+server_times[1])/2;
      times[5]=finalize_time; times[6]=eval_time;
    }
  }
  for(size_t server=0;server<SH_SERVERS;server++)
    if(epoch_uses[server]!=2) goto cleanup;
  if(report) {
    printf("{\"run\":%zu,\"logq\":%d,\"m\":%zu,\"ell\":%zu,\"p\":%d,\"sigma_es\":12.4,\"sigma_online\":%.1f,\"correctness\":\"PASS\",\"quorums\":3,\"proofs_executed\":0,\"key_components\":\"ternary\",\"epoch_limit\":%d,\"epoch_uses_per_server\":%u,\"seconds\":[",
           run,LOGQ,m,ell,LEOPARD_ROUND_P,1.55*(1u<<SH_ONLINE_LOG),SH_EPOCH_LIMIT,epoch_uses[0]);
    for(size_t i=0;i<7;i++) printf("%s%.9f",i?",":"",times[i]);
    printf("],\"request_breakdown\":[%.9f,%.9f,%.9f,%.9f,%.9f],\"request_parts\":[%zu,%zu,%d],\"bytes\":[48,%zu,%zu,%zu,%zu,0,0]}\n",
           measured_fast.total_sec,measured_fast.selector_material_sec,measured_fast.slot_load_sec,measured_fast.chain_sec,measured_fast.cx_sec,
           cx_bytes,cr_bytes,REQUEST_HEADER,
           3*com_rows*N*NIZK2_COM_BITS/8+32,
           sizeof(publications[0]),sizeof(request),sizeof(replies[0]));
    fflush(stdout);
  }
  rc=0;
cleanup:
  leopard_preq_data_clear(&pre_public); leopard_pre_state_data_clear(&pre);
  free(esum); free(vsum); free(key_sum); free(mask); free(bx); free(cx);
  free(ar_t); free(ar); free(es); free(vk); free(e); free(r); free(A);
  free(master); free(commit); free(keys);
  if(rc) fprintf(stderr,"proof-free correctness check failed (run %zu)\n",run);
  return rc;
}

int main(int argc, char **argv) {
  size_t runs=argc>1 ? strtoul(argv[1],NULL,10) : 3;
  if(runs==0 || runs>1000 || LEOPARD_ROUND_P!=4) return 1;
  if(!check_full_width_product()) {
    fprintf(stderr,"full-width negacyclic multiplication or codec mismatch\n");
    return 1;
  }
  for(size_t i=0;i<=runs;i++) if(run_once(i,i!=0)) return 1;
  return 0;
}
