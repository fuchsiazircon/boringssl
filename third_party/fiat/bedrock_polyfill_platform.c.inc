static inline br_word_t br_full_add(br_word_t x, br_word_t y, br_word_t carry, br_word_t* _sum) {
  br_word_t carry_out, sum;
  x = x+carry;
  carry_out = (br_word_t)(x<carry);
  sum = x+y;
  carry_out = carry_out+((br_word_t)(sum<y));
  *_sum = sum;
  return carry_out;
}

static inline br_word_t br_full_sub(br_word_t x, br_word_t y, br_word_t borrow, br_word_t* _diff) {
  br_word_t out_borrow, diff;
  out_borrow = (br_word_t)(x<y);
  diff = x-y;
  out_borrow = out_borrow+((br_word_t)(diff<borrow));
  diff = diff-borrow;
  *_diff = diff;
  return out_borrow;
}

static inline br_word_t br_full_mul(br_word_t a, br_word_t b, br_word_t* _low) {
  br_word_t high, hh, lh, hl, low, second_halfword_w_oflow, n, ll, M;
  n = ((br_word_t)0x1+((br_word_t)0x3f&(-(br_word_t)0x1>>27)))>>1;
  M = ((br_word_t)0x1<<n)-0x1;
  ll = (a&M)*(b&M);
  lh = (a&M)*(b>>n);
  hl = (a>>n)*(b&M);
  hh = (a>>n)*(b>>n);
  second_halfword_w_oflow = ((ll>>n)+(lh&M))+(hl&M);
  high = ((hh+(lh>>n))+(hl>>n))+(second_halfword_w_oflow>>n);
  low = (second_halfword_w_oflow<<n)+(ll&M);
  *_low = low;
  return high;
}

static inline br_word_t br_value_barrier(br_word_t a) {
  /*skip*/
  return a;
}

static inline br_word_t br_declassify(br_word_t a) {
  /*skip*/
  return a;
}

static inline br_word_t br_broadcast_odd(br_word_t x) {
  br_word_t y;
  x = br_value_barrier(x&(br_word_t)0x1);
  y = -x;
  return y;
}

static inline br_word_t br_broadcast_negative(br_word_t x) {
  br_word_t y;
  y = (br_word_t)((br_signed_t)x>>((br_word_t)0x3f&(-(br_word_t)0x1>>27)));
  y = br_value_barrier(y);
  return y;
}

static inline br_word_t br_broadcast_nonzero(br_word_t x) {
  br_word_t y;
  y = br_broadcast_negative(x|-x);
  return y;
}

static inline br_word_t br_cmov(br_word_t c, br_word_t vnz, br_word_t vz) {
  br_word_t r, m;
  m = br_broadcast_nonzero(c);
  r = (m&vnz)|(~m&vz);
  return r;
}
