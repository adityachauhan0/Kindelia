// Sign
// ====
//
// A Winternitz one-time signature over SHA3-256, 8 bits a chain, with no
// checksum: only a digest whose 32 bytes sum to 4,080 is ever signed, so
// no digest can be turned into another by hashing forward. SPEC.md,
// section 4.
//
//   secret            32 bytes
//   part i            H(secret | i), i in 0 .. 31
//   top i             H^255(part i)
//   key               H(top 0 | .. | top 31)
//   sign of d         H^d[i](part i), for each byte d[i] of the digest
//   key that signed   H(H^(255 - d[i])(sign i) ..)
//
// Signing and checking hash 4,080 times each along the chains. A secret
// signs once: two signatures give a forger, for each chain, the lower of
// two digits.

// Types
// -----

typedef struct {
  u8 byte[1024];
} Sign;

// Constants
// ---------

// What the bytes of a signed digest sum to: half of 32 * 255.
#define SIGN_SUM 4080

// Sign
// ----

// The sum of a digest's 32 bytes.
static u32 hash_sum(Hash digest) {
  u32 sum = 0;
  for (u32 i = 0; i < 32; i++) {
    sum += digest.byte[i];
  }
  return sum;
}

// The 32 parts of a secret, each H(secret | i). One hash of 33 bytes, and
// the 32 of them share no byte, so they are hashed together.
static void sign_parts(Hash secret, Hash* part) {
  u8 seed[32][33];
  const u8* msg[32];
  for (u32 i = 0; i < 32; i++) {
    memcpy(seed[i], secret.byte, 32);
    seed[i][32] = (u8)i;
    msg[i] = seed[i];
  }
  hash_many(msg, 33, part, 32);
}

// The key of a secret: what an account holds, to know its next signature.
// Each chain is 255 hashes and shares no byte with the others.
static Hash sign_key(Hash secret) {
  Hash part[32];
  u32  step[32];
  u8   tops[1024];
  sign_parts(secret, part);
  for (u32 i = 0; i < 32; i++) {
    step[i] = 255;
  }
  hash_chains(part, step, 32);
  for (u32 i = 0; i < 32; i++) {
    memcpy(tops + 32 * i, part[i].byte, 32);
  }
  return hash_of(tops, 1024);
}

// The signature of a digest, whose bytes must sum to SIGN_SUM. Chain i is
// hashed digest[i] times, and no further: a short chain is not the long one.
static Sign sign_make(Hash secret, Hash digest) {
  Sign s;
  Hash link[32];
  u32  step[32];
  sign_parts(secret, link);
  for (u32 i = 0; i < 32; i++) {
    step[i] = digest.byte[i];
  }
  hash_chains(link, step, 32);
  for (u32 i = 0; i < 32; i++) {
    memcpy(s.byte + 32 * i, link[i].byte, 32);
  }
  return s;
}

// The key whose secret made s for this digest, if a secret did. Chain i
// is hashed 255 - digest[i] times, which with the signature's own hashes
// is 255, the length sign_key hashed.
static Hash sign_open(const Sign* s, Hash digest) {
  Hash link[32];
  u32  step[32];
  u8   tops[1024];
  for (u32 i = 0; i < 32; i++) {
    memcpy(link[i].byte, s->byte + 32 * i, 32);
    step[i] = 255 - digest.byte[i];
  }
  hash_chains(link, step, 32);
  for (u32 i = 0; i < 32; i++) {
    memcpy(tops + 32 * i, link[i].byte, 32);
  }
  return hash_of(tops, 1024);
}
