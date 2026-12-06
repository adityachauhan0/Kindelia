// Several SHA3-256 at once.
//
// Winternitz spends 4,080 hashes on a signature, in 32 chains that share
// no byte, and a miner hashes a nonce that shares no byte with the next
// nonce. On x86-64 those hashes are done four at a time when the CPU has
// AVX2, and eight at a time when it has AVX-512. Each lane is Keccak-f[1600],
// the same 24 rounds as keccak(), and the digest is the digest hash_of
// returns for that message. arm64, and an x86-64 without those registers,
// hashes one message at a time: the bytes do not depend on the machine.

#include <string.h>

#if defined(__x86_64__)
#include <immintrin.h>

static const u64 WIDE_RC[24] = {
  0x0000000000000001, 0x0000000000008082, 0x800000000000808a,
  0x8000000080008000, 0x000000000000808b, 0x0000000080000001,
  0x8000000080008081, 0x8000000000008009, 0x000000000000008a,
  0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
  0x000000008000808b, 0x800000000000008b, 0x8000000000008089,
  0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
  0x000000000000800a, 0x800000008000000a, 0x8000000080008081,
  0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
};

#define X4(a, b)    _mm256_xor_si256((a), (b))
#define ROL4(x, n)  _mm256_or_si256(_mm256_slli_epi64((x), (n)), \
                                    _mm256_srli_epi64((x), 64 - (n)))
#define ANDN4(a, b) _mm256_andnot_si256((a), (b))
#define SET4(x)     _mm256_set1_epi64x((long long)(x))
#define X8(a, b)    _mm512_xor_si512((a), (b))
#define ROL8(x, n)  _mm512_or_si512(_mm512_slli_epi64((x), (n)), \
                                    _mm512_srli_epi64((x), 64 - (n)))
#define ANDN8(a, b) _mm512_andnot_si512((a), (b))
#define SET8(x)     _mm512_set1_epi64((long long)(x))

// Rho then pi, the same walk as keccak(): lane 0 stays, and each other
// lane is rotated by the offset of that step. The offsets are literals,
// which is what the shift instructions require.
#define RHO4(A, B, t)                                                      \
  do {                                                                     \
    (B)[0] = (A)[0];                                                       \
    (t)    = (A)[1];                                                       \
    (B)[10] = ROL4((t), 1);  (t) = (A)[10];                                \
    (B)[7]  = ROL4((t), 3);  (t) = (A)[7];                                 \
    (B)[11] = ROL4((t), 6);  (t) = (A)[11];                                \
    (B)[17] = ROL4((t), 10); (t) = (A)[17];                                \
    (B)[18] = ROL4((t), 15); (t) = (A)[18];                                \
    (B)[3]  = ROL4((t), 21); (t) = (A)[3];                                 \
    (B)[5]  = ROL4((t), 28); (t) = (A)[5];                                 \
    (B)[16] = ROL4((t), 36); (t) = (A)[16];                                \
    (B)[8]  = ROL4((t), 45); (t) = (A)[8];                                 \
    (B)[21] = ROL4((t), 55); (t) = (A)[21];                                \
    (B)[24] = ROL4((t), 2);  (t) = (A)[24];                                \
    (B)[4]  = ROL4((t), 14); (t) = (A)[4];                                 \
    (B)[15] = ROL4((t), 27); (t) = (A)[15];                                \
    (B)[23] = ROL4((t), 41); (t) = (A)[23];                                \
    (B)[19] = ROL4((t), 56); (t) = (A)[19];                                \
    (B)[13] = ROL4((t), 8);  (t) = (A)[13];                                \
    (B)[12] = ROL4((t), 25); (t) = (A)[12];                                \
    (B)[2]  = ROL4((t), 43); (t) = (A)[2];                                 \
    (B)[20] = ROL4((t), 62); (t) = (A)[20];                                \
    (B)[14] = ROL4((t), 18); (t) = (A)[14];                                \
    (B)[22] = ROL4((t), 39); (t) = (A)[22];                                \
    (B)[9]  = ROL4((t), 61); (t) = (A)[9];                                 \
    (B)[6]  = ROL4((t), 20); (t) = (A)[6];                                 \
    (B)[1]  = ROL4((t), 44); (t) = (A)[1];                                 \
  } while (0)

#define RHO8(A, B, t)                                                      \
  do {                                                                     \
    (B)[0] = (A)[0];                                                       \
    (t)    = (A)[1];                                                       \
    (B)[10] = ROL8((t), 1);  (t) = (A)[10];                                \
    (B)[7]  = ROL8((t), 3);  (t) = (A)[7];                                 \
    (B)[11] = ROL8((t), 6);  (t) = (A)[11];                                \
    (B)[17] = ROL8((t), 10); (t) = (A)[17];                                \
    (B)[18] = ROL8((t), 15); (t) = (A)[18];                                \
    (B)[3]  = ROL8((t), 21); (t) = (A)[3];                                 \
    (B)[5]  = ROL8((t), 28); (t) = (A)[5];                                 \
    (B)[16] = ROL8((t), 36); (t) = (A)[16];                                \
    (B)[8]  = ROL8((t), 45); (t) = (A)[8];                                 \
    (B)[21] = ROL8((t), 55); (t) = (A)[21];                                \
    (B)[24] = ROL8((t), 2);  (t) = (A)[24];                                \
    (B)[4]  = ROL8((t), 14); (t) = (A)[4];                                 \
    (B)[15] = ROL8((t), 27); (t) = (A)[15];                                \
    (B)[23] = ROL8((t), 41); (t) = (A)[23];                                \
    (B)[19] = ROL8((t), 56); (t) = (A)[19];                                \
    (B)[13] = ROL8((t), 8);  (t) = (A)[13];                                \
    (B)[12] = ROL8((t), 25); (t) = (A)[12];                                \
    (B)[2]  = ROL8((t), 43); (t) = (A)[2];                                 \
    (B)[20] = ROL8((t), 62); (t) = (A)[20];                                \
    (B)[14] = ROL8((t), 18); (t) = (A)[14];                                \
    (B)[22] = ROL8((t), 39); (t) = (A)[22];                                \
    (B)[9]  = ROL8((t), 61); (t) = (A)[9];                                 \
    (B)[6]  = ROL8((t), 20); (t) = (A)[6];                                 \
    (B)[1]  = ROL8((t), 44); (t) = (A)[1];                                 \
  } while (0)

__attribute__((target("avx2")))
static void keccak4(__m256i A[25]) {
  for (u32 round = 0; round < 24; round++) {
    __m256i C0 = X4(X4(X4(X4(A[0], A[5]), A[10]), A[15]), A[20]);
    __m256i C1 = X4(X4(X4(X4(A[1], A[6]), A[11]), A[16]), A[21]);
    __m256i C2 = X4(X4(X4(X4(A[2], A[7]), A[12]), A[17]), A[22]);
    __m256i C3 = X4(X4(X4(X4(A[3], A[8]), A[13]), A[18]), A[23]);
    __m256i C4 = X4(X4(X4(X4(A[4], A[9]), A[14]), A[19]), A[24]);
    __m256i D0 = X4(C4, ROL4(C1, 1));
    __m256i D1 = X4(C0, ROL4(C2, 1));
    __m256i D2 = X4(C1, ROL4(C3, 1));
    __m256i D3 = X4(C2, ROL4(C4, 1));
    __m256i D4 = X4(C3, ROL4(C0, 1));
    __m256i D[5] = {D0, D1, D2, D3, D4};
    for (u32 x = 0; x < 5; x++) {
      for (u32 y = 0; y < 25; y += 5) {
        A[y + x] = X4(A[y + x], D[x]);
      }
    }
    __m256i B[25], t;
    RHO4(A, B, t);
    for (u32 i = 0; i < 25; i++) {
      A[i] = B[i];
    }
    for (u32 y = 0; y < 25; y += 5) {
      __m256i c0 = A[y], c1 = A[y + 1], c2 = A[y + 2], c3 = A[y + 3];
      __m256i c4 = A[y + 4];
      A[y]     = X4(c0, ANDN4(c1, c2));
      A[y + 1] = X4(c1, ANDN4(c2, c3));
      A[y + 2] = X4(c2, ANDN4(c3, c4));
      A[y + 3] = X4(c3, ANDN4(c4, c0));
      A[y + 4] = X4(c4, ANDN4(c0, c1));
    }
    A[0] = X4(A[0], SET4(WIDE_RC[round]));
  }
}

__attribute__((target("avx512f")))
static void keccak8(__m512i A[25]) {
  for (u32 round = 0; round < 24; round++) {
    __m512i C0 = X8(X8(X8(X8(A[0], A[5]), A[10]), A[15]), A[20]);
    __m512i C1 = X8(X8(X8(X8(A[1], A[6]), A[11]), A[16]), A[21]);
    __m512i C2 = X8(X8(X8(X8(A[2], A[7]), A[12]), A[17]), A[22]);
    __m512i C3 = X8(X8(X8(X8(A[3], A[8]), A[13]), A[18]), A[23]);
    __m512i C4 = X8(X8(X8(X8(A[4], A[9]), A[14]), A[19]), A[24]);
    __m512i D0 = X8(C4, ROL8(C1, 1));
    __m512i D1 = X8(C0, ROL8(C2, 1));
    __m512i D2 = X8(C1, ROL8(C3, 1));
    __m512i D3 = X8(C2, ROL8(C4, 1));
    __m512i D4 = X8(C3, ROL8(C0, 1));
    __m512i D[5] = {D0, D1, D2, D3, D4};
    for (u32 x = 0; x < 5; x++) {
      for (u32 y = 0; y < 25; y += 5) {
        A[y + x] = X8(A[y + x], D[x]);
      }
    }
    __m512i B[25], t;
    RHO8(A, B, t);
    for (u32 i = 0; i < 25; i++) {
      A[i] = B[i];
    }
    for (u32 y = 0; y < 25; y += 5) {
      __m512i c0 = A[y], c1 = A[y + 1], c2 = A[y + 2], c3 = A[y + 3];
      __m512i c4 = A[y + 4];
      A[y]     = X8(c0, ANDN8(c1, c2));
      A[y + 1] = X8(c1, ANDN8(c2, c3));
      A[y + 2] = X8(c2, ANDN8(c3, c4));
      A[y + 3] = X8(c3, ANDN8(c4, c0));
      A[y + 4] = X8(c4, ANDN8(c0, c1));
    }
    A[0] = X8(A[0], SET8(WIDE_RC[round]));
  }
}

// One absorb of a 136-byte frame into the rate. `frame` holds 4 or 8
// frames of 136 bytes, already padded when this is the last block.
__attribute__((target("avx2")))
static void xor_rate4(__m256i A[25], u8 frame[][136]) {
  for (u32 lane = 0; lane < 17; lane++) {
    u64 w[4];
    for (u32 s = 0; s < 4; s++) {
      memcpy(&w[s], frame[s] + 8 * lane, 8);
    }
    A[lane] = X4(A[lane], _mm256_loadu_si256((const __m256i*)w));
  }
}

__attribute__((target("avx512f")))
static void xor_rate8(__m512i A[25], u8 frame[][136]) {
  for (u32 lane = 0; lane < 17; lane++) {
    u64 w[8];
    for (u32 s = 0; s < 8; s++) {
      memcpy(&w[s], frame[s] + 8 * lane, 8);
    }
    A[lane] = X8(A[lane], _mm512_loadu_si512(w));
  }
}

__attribute__((target("avx2")))
static void store4(const __m256i A[25], Hash* out) {
  for (u32 lane = 0; lane < 4; lane++) {
    u64 w[4];
    _mm256_storeu_si256((__m256i*)w, A[lane]);
    for (u32 s = 0; s < 4; s++) {
      memcpy(out[s].byte + 8 * lane, &w[s], 8);
    }
  }
}

__attribute__((target("avx512f")))
static void store8(const __m512i A[25], Hash* out) {
  for (u32 lane = 0; lane < 4; lane++) {
    u64 w[8];
    _mm512_storeu_si512(w, A[lane]);
    for (u32 s = 0; s < 8; s++) {
      memcpy(out[s].byte + 8 * lane, &w[s], 8);
    }
  }
}

// SHA3-256 of four messages of `size` bytes. The sponge is the scalar one:
// full blocks of 136, then 0x06 after the message and 0x80 at the end of
// the rate.
__attribute__((target("avx2"), noinline))
static void hash_block4(const u8** msg, u64 size, Hash* out) {
  __m256i A[25];
  for (u32 i = 0; i < 25; i++) {
    A[i] = _mm256_setzero_si256();
  }
  u64 off = 0;
  while (off + 136 <= size) {
    u8 frame[4][136];
    for (u32 s = 0; s < 4; s++) {
      memcpy(frame[s], msg[s] + off, 136);
    }
    xor_rate4(A, frame);
    keccak4(A);
    off += 136;
  }
  u64 rem = size - off;
  u8 frame[4][136];
  memset(frame, 0, sizeof frame);
  for (u32 s = 0; s < 4; s++) {
    if (rem) {
      memcpy(frame[s], msg[s] + off, rem);
    }
    frame[s][rem] ^= 0x06;
    frame[s][135] ^= 0x80;
  }
  xor_rate4(A, frame);
  keccak4(A);
  store4(A, out);
}

__attribute__((target("avx512f"), noinline))
static void hash_block8(const u8** msg, u64 size, Hash* out) {
  __m512i A[25];
  for (u32 i = 0; i < 25; i++) {
    A[i] = _mm512_setzero_si512();
  }
  u64 off = 0;
  while (off + 136 <= size) {
    u8 frame[8][136];
    for (u32 s = 0; s < 8; s++) {
      memcpy(frame[s], msg[s] + off, 136);
    }
    xor_rate8(A, frame);
    keccak8(A);
    off += 136;
  }
  u64 rem = size - off;
  u8 frame[8][136];
  memset(frame, 0, sizeof frame);
  for (u32 s = 0; s < 8; s++) {
    if (rem) {
      memcpy(frame[s], msg[s] + off, rem);
    }
    frame[s][rem] ^= 0x06;
    frame[s][135] ^= 0x80;
  }
  xor_rate8(A, frame);
  keccak8(A);
  store8(A, out);
}

// `steps` hashes of four 32-byte messages. The state stays in the
// registers between hashes: only the rate is cleared, and the padding of
// a 32-byte message is the low byte of lane 4 and the high byte of lane 16.
__attribute__((target("avx2")))
static void chain4(u8 out[4][32], u32 steps) {
  __m256i A[25];
  for (u32 i = 0; i < 25; i++) {
    A[i] = _mm256_setzero_si256();
  }
  for (u32 lane = 0; lane < 4; lane++) {
    u64 w[4];
    for (u32 s = 0; s < 4; s++) {
      memcpy(&w[s], out[s] + 8 * lane, 8);
    }
    A[lane] = _mm256_loadu_si256((const __m256i*)w);
  }
  for (u32 n = 0; n < steps; n++) {
    for (u32 i = 4; i < 25; i++) {
      A[i] = _mm256_setzero_si256();
    }
    A[4]  = SET4(0x06);
    A[16] = SET4((u64)0x80 << 56);
    keccak4(A);
  }
  for (u32 lane = 0; lane < 4; lane++) {
    u64 w[4];
    _mm256_storeu_si256((__m256i*)w, A[lane]);
    for (u32 s = 0; s < 4; s++) {
      memcpy(out[s] + 8 * lane, &w[s], 8);
    }
  }
}

__attribute__((target("avx512f")))
static void chain8(u8 out[8][32], u32 steps) {
  __m512i A[25];
  for (u32 i = 0; i < 25; i++) {
    A[i] = _mm512_setzero_si512();
  }
  for (u32 lane = 0; lane < 4; lane++) {
    u64 w[8];
    for (u32 s = 0; s < 8; s++) {
      memcpy(&w[s], out[s] + 8 * lane, 8);
    }
    A[lane] = _mm512_loadu_si512(w);
  }
  for (u32 n = 0; n < steps; n++) {
    for (u32 i = 4; i < 25; i++) {
      A[i] = _mm512_setzero_si512();
    }
    A[4]  = SET8(0x06);
    A[16] = SET8((u64)0x80 << 56);
    keccak8(A);
  }
  for (u32 lane = 0; lane < 4; lane++) {
    u64 w[8];
    _mm512_storeu_si512(w, A[lane]);
    for (u32 s = 0; s < 8; s++) {
      memcpy(out[s] + 8 * lane, &w[s], 8);
    }
  }
}

// Hashes x[id[0 .. k)] `runs` times, k being 4 or 8. Called only where the
// CPU has the registers: noinline, so a machine without them never runs it.
__attribute__((target("avx2"), noinline))
static void chains_apply4(Hash* x, const u32* id, u32 runs) {
  u8 s[4][32];
  for (u32 j = 0; j < 4; j++) {
    memcpy(s[j], x[id[j]].byte, 32);
  }
  chain4(s, runs);
  for (u32 j = 0; j < 4; j++) {
    memcpy(x[id[j]].byte, s[j], 32);
  }
}

__attribute__((target("avx512f"), noinline))
static void chains_apply8(Hash* x, const u32* id, u32 runs) {
  u8 s[8][32];
  for (u32 j = 0; j < 8; j++) {
    memcpy(s[j], x[id[j]].byte, 32);
  }
  chain8(s, runs);
  for (u32 j = 0; j < 8; j++) {
    memcpy(x[id[j]].byte, s[j], 32);
  }
}

#endif

// How many independent hashes this CPU can do at once: 8, 4 or 1.
static int hash_wide(void) {
#if defined(__x86_64__)
  if (__builtin_cpu_supports("avx512f")) {
    return 8;
  }
  if (__builtin_cpu_supports("avx2")) {
    return 4;
  }
#endif
  return 1;
}

// The `want` indices of `left` (n of them, n <= 32) whose counts are the
// largest. A count of 0 is not taken.
static u32 take_longest(u32* left, u32 n, u32 want, u32* id) {
  u8 used[32] = {0};
  u32 k = 0;
  for (; k < want; k++) {
    u32 best = n;
    u32 bestv = 0;
    for (u32 i = 0; i < n; i++) {
      if (!used[i] && left[i] > bestv) {
        best  = i;
        bestv = left[i];
      }
    }
    if (best == n) {
      break;
    }
    used[best] = 1;
    id[k] = best;
  }
  return k;
}

// Hashes each of n (<= 32) 32-byte values `step[i]` times. The same bytes
// as doing that one value at a time. Chains of equal length run together;
// a shorter chain leaves the group when it is done, and is not hashed past
// its count.
static void hash_chains32(Hash* x, const u32* step, u32 n) {
  u32 left[32];
  int wide = hash_wide();
  for (u32 i = 0; i < n; i++) {
    left[i] = step[i];
  }
  if (wide < 4) {
    for (u32 i = 0; i < n; i++) {
      for (u32 r = 0; r < left[i]; r++) {
        x[i] = hash_of(x[i].byte, 32);
      }
    }
    return;
  }
  for (;;) {
    u32 pos = 0;
    for (u32 i = 0; i < n; i++) {
      pos += left[i] > 0;
    }
    if (!pos) {
      return;
    }
    u32 want = pos >= 8 && wide >= 8 ? 8 : pos >= 4 ? 4 : pos;
    u32 id[8];
    u32 k = take_longest(left, n, want, id);
    u32 runs = left[id[0]];
    for (u32 j = 1; j < k; j++) {
      if (left[id[j]] < runs) {
        runs = left[id[j]];
      }
    }
#if defined(__x86_64__)
    if (k == 8) {
      chains_apply8(x, id, runs);
    } else if (k == 4) {
      chains_apply4(x, id, runs);
    } else
#endif
    {
      for (u32 j = 0; j < k; j++) {
        for (u32 r = 0; r < runs; r++) {
          x[id[j]] = hash_of(x[id[j]].byte, 32);
        }
      }
    }
    for (u32 j = 0; j < k; j++) {
      left[id[j]] -= runs;
    }
  }
}

// Each of the n hashes, `step[i]` times. n may be any number; the chains
// do not depend on each other.
static void hash_chains(Hash* x, const u32* step, u32 n) {
  for (u32 base = 0; base < n; base += 32) {
    u32 m = n - base > 32 ? 32 : n - base;
    hash_chains32(x + base, step + base, m);
  }
}

// SHA3-256 of n messages of `size` bytes. n may be any number. The digest
// out[i] is hash_of(msg[i], size).
static void hash_many(const u8** msg, u64 size, Hash* out, u32 n) {
  u32 i = 0;
  int wide = hash_wide();
#if defined(__x86_64__)
  if (wide >= 8) {
    for (; i + 8 <= n; i += 8) {
      hash_block8(msg + i, size, out + i);
    }
  }
  if (wide >= 4) {
    for (; i + 4 <= n; i += 4) {
      hash_block4(msg + i, size, out + i);
    }
  }
#else
  (void)wide;
#endif
  for (; i < n; i++) {
    out[i] = hash_of(msg[i], size);
  }
}
