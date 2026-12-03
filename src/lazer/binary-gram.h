/* Exact public coefficients for <P*w+f, P*w+f-ones>. */
#ifdef _OPENMP
#include <omp.h>
#endif
static void binary_affine_gram(spolymat_t R2, spolyvec_t r1,
    polymat_ptr Ps, polymat_ptr Pm, polyvec_ptr f, polyvec_ptr fm1,
    polymat_ptr oPs, polymat_ptr oPm, polyvec_ptr of,
    unsigned int m1, unsigned int l, unsigned int Z, unsigned int nr,
    polyring_srcptr ring) {
  unsigned int nc=m1+l, na=0;
  unsigned int *active=malloc(nc*sizeof(*active));
  poly_ptr *values=calloc(nc*nr,sizeof(*values)), *autos=calloc(nc*nr,sizeof(*autos));
  if(!active || !values || !autos) abort();
  for(unsigned int c=0;c<nc;c++) {
    polymat_ptr mat=c<m1 ? Ps : Pm, aut=c<m1 ? oPs : oPm;
    if(!mat) continue;
    unsigned int col=c<m1 ? c : c-m1, used=0;
    for(unsigned int r=0;r<nr;r++) {
      poly_ptr x=polymat_get_elem(mat,r,col);
      if(__lnp_public_poly_is_zero(x)) continue;
      values[c*nr+r]=x; autos[c*nr+r]=polymat_get_elem(aut,r,col);
      _tocrt(x); _tocrt(autos[c*nr+r]); used=1;
    }
    if(used) active[na++]=c;
  }
  for(unsigned int r=0;r<nr;r++) {
    _tocrt(polyvec_get_elem(fm1,r));
    if(f) _tocrt(polyvec_get_elem(of,r));
  }
  /* Auxiliary bit columns are sparse. Do not allocate a polynomial for
   * column pairs with disjoint public row supports. */
  unsigned int *ja=malloc(na*na*sizeof(*ja)), *jb=malloc(na*na*sizeof(*jb));
  unsigned int nj=0;
  if(!ja || !jb) abort();
  for(unsigned int a=0;a<na;a++) for(unsigned int b=0;b<na;b++) {
    for(unsigned int r=0;r<nr;r++)
      if(values[active[a]*nr+r] && values[active[b]*nr+r]) {
        ja[nj]=a; jb[nj++]=b; break;
      }
  }
  polyvec_t gram,left,right;
  polyvec_alloc(gram,ring,nj); polyvec_alloc(left,ring,na); polyvec_alloc(right,ring,na);
  polyvec_set_zero(gram); polyvec_set_zero(left); polyvec_set_zero(right);
#ifdef _OPENMP
#pragma omp parallel for schedule(static) if(nj>=1024 && !omp_in_parallel())
#endif
  for(unsigned int j=0;j<nj;j++) {
    unsigned int c=active[ja[j]], cc=active[jb[j]];
    poly_ptr dst=polyvec_get_elem(gram,j);
    for(unsigned int r=0;r<nr;r++) if(values[c*nr+r] && values[cc*nr+r])
      poly_addmul(dst,autos[c*nr+r],values[cc*nr+r],1);
  }
#ifdef _OPENMP
#pragma omp parallel for schedule(static) if(na>=32 && !omp_in_parallel())
#endif
  for(unsigned int a=0;a<na;a++) {
    unsigned int c=active[a];
    for(unsigned int r=0;r<nr;r++) if(values[c*nr+r]) {
      poly_addmul(polyvec_get_elem(left,a),autos[c*nr+r],polyvec_get_elem(fm1,r),1);
      if(f) poly_addmul(polyvec_get_elem(right,a),polyvec_get_elem(of,r),values[c*nr+r],1);
    }
  }
  for(unsigned int j=0;j<nj;j++) {
    unsigned int c=active[ja[j]], cc=active[jb[j]];
    unsigned int pc=c<m1 ? c : c+Z, qc=cc<m1 ? cc : cc+Z;
    poly_ptr val=polyvec_get_elem(gram,j);
    if(__lnp_public_poly_is_zero(val)) continue;
    unsigned int row,col;
    _diag(&row,&col,2*pc+1,2*qc);
    poly_set(spolymat_insert_elem(R2,row,col),val);
  }
  for(unsigned int a=0;a<na;a++) {
    unsigned int c=active[a], pc=c<m1 ? c : c+Z;
    poly_ptr val=polyvec_get_elem(left,a);
    if(!__lnp_public_poly_is_zero(val)) poly_set(spolyvec_insert_elem(r1,2*pc+1),val);
    val=polyvec_get_elem(right,a);
    if(!__lnp_public_poly_is_zero(val)) poly_set(spolyvec_insert_elem(r1,2*pc),val);
  }
  polyvec_free(right); polyvec_free(left); polyvec_free(gram);
  free(jb); free(ja);
  free(autos); free(values); free(active);
}
