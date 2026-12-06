// Tx
// ==
//
// A transaction: a program that an account pays to run once. Its fields,
// its bytes, its digest, its name and when it is valid: SPEC.md,
// section 7.
//
//   Tx = (from, next, fees, work, size, salt, body, sign)
//
//   from   the account that pays, and whose key the signature opens to
//   next   the key of that account's next signature: a key signs once
//   fees   what the miner gets, whatever the body does
//   work   the most work the body may count
//   size   the most bytes it may add: its own, and 16 per cell that the
//          state and the Book grow by
//   salt   any number: the signer picks one that makes the digest's bytes
//          sum to 4,080, the only kind of digest that is signed
//   body   a NanoBend file, whose last definition is the main to run
//   sign   the signature of the digest: the hash of the network's two
//          numbers and all the fields before, so a Tx of one network is
//          none on another
//
// Bytes: from 32 | next 32 | fees 8 | work 8 | size 8 | salt 8 | the body's
// length 8 | body | sign 1,024. A Tx's name is the hash of those bytes.
//
// A node opens a signature once (tx_key): the key that it opened to is
// remembered by the Tx's name, and who has a Tx applied gives that key
// with it. If it is the account's key, the signature is not opened again;
// any other key costs an opening, never a verdict (tx_signed).

// Types
// -----

// The body is not owned: it lies in the bytes that the Tx was read from,
// and `hash` is the hash of those bytes: only a Tx that was read has it.
typedef struct {
  Hash      from;
  Hash      next;
  u64       fees;
  u64       work;
  u64       size;
  u64       salt;
  const u8* body;
  u64       body_size;
  Sign      sign;
  Hash      hash;
} Tx;

// What a signature opened to: its Tx's hash, and the key.
typedef struct {
  Hash hash;
  Hash key;
} Opened;

// Constants
// ---------

// The bytes of a Tx with an empty body.
#define TX_BYTES 1128

// The openings that are remembered: a megabyte, the Txs of 16 pools.
#define OPENS (1 << 14)

// Globals
// -------

// The network that this process is of: the second it started, and the
// log2 of its first difficulty.
static u64 START;
static u32 LEVEL;

// Each at the place that its Tx's hash names, until another is opened
// over it.
static Opened OPENED[OPENS];

// Tx
// --

static u64 tx_bytes(const Tx* tx) {
  return TX_BYTES + tx->body_size;
}

// Pushes the fields that are signed: all but the signature.
static void tx_push_head(Bytes* b, const Tx* tx) {
  bytes_push_hash(b, tx->from);
  bytes_push_hash(b, tx->next);
  bytes_push_u64(b, tx->fees);
  bytes_push_u64(b, tx->work);
  bytes_push_u64(b, tx->size);
  bytes_push_u64(b, tx->salt);
  bytes_push_u64(b, tx->body_size);
  bytes_push(b, tx->body, tx->body_size);
}

static void tx_push(Bytes* b, const Tx* tx) {
  tx_push_head(b, tx);
  bytes_push(b, tx->sign.byte, sizeof tx->sign.byte);
}

// Reads a Tx: whether the bytes held one.
static u32 tx_read(Reader* r, Tx* tx) {
  const u8* data = r->data;
  tx->from      = reader_hash(r);
  tx->next      = reader_hash(r);
  tx->fees      = reader_u64(r);
  tx->work      = reader_u64(r);
  tx->size      = reader_u64(r);
  tx->salt      = reader_u64(r);
  tx->body_size = reader_u64(r);
  tx->body      = reader_take(r, tx->body_size);
  const u8* sign = reader_take(r, sizeof tx->sign.byte);
  if (r->bad) {
    return 0;
  }
  memcpy(tx->sign.byte, sign, sizeof tx->sign.byte);
  tx->hash = hash_of(data, r->data - data);
  return 1;
}

static Hash tx_digest(const Tx* tx) {
  Bytes b = {0};
  bytes_push_u64(&b, START);
  bytes_push_u64(&b, LEVEL);
  tx_push_head(&b, tx);
  Hash h = hash_of(b.data, b.size);
  bytes_free(&b);
  return h;
}

// The key that a read Tx's signature opens to. A node opens a signature
// once: the key is remembered by the Tx's hash, which is of all its bytes,
// the signature's too. The same bytes heard again cost that hash and a
// table read, taken or refused alike; any other bytes are opened.
static Hash tx_key(const Tx* tx) {
  Opened* o = &OPENED[hash_numb(tx->hash, 0) % OPENS];
  if (!hash_same(o->hash, tx->hash)) {
    o->key  = sign_open(&tx->sign, tx_digest(tx));
    o->hash = tx->hash;
  }
  return o->key;
}

// Where the salt sits in the bytes tx_digest hashes: START, LEVEL, then
// the head through `size`, which is 8+8+32+32+8+8+8.
#define SALT_AT 104

// Signs tx with a secret: finds the salt, about 1,000 tries. The tries
// share every byte but the salt, and the smallest salt whose digest sums
// to SIGN_SUM is the one the tries would find one at a time, so several
// are hashed together and the first of them is kept.
static void tx_sign(Tx* tx, Hash secret) {
  Hash digest = tx_digest(tx);
  int  wide   = hash_wide();
  if (wide >= 4) {
    Bytes b = {0};
    bytes_push_u64(&b, START);
    bytes_push_u64(&b, LEVEL);
    tx_push_head(&b, tx);
    u32 width = (u32)wide;
    u8* copy  = b.size >= SALT_AT + 8 ? malloc(width * b.size) : NULL;
    if (copy && hash_same(hash_of(b.data, b.size), digest)) {
      const u8* msg[8];
      Hash      out[8];
      for (;;) {
        u32 hit = width;
        for (u32 k = 0; k < width; k++) {
          u8* dst  = copy + (u64)k * b.size;
          u64 salt = tx->salt + k;
          memcpy(dst, b.data, b.size);
          memcpy(dst + SALT_AT, &salt, 8);
          msg[k] = dst;
        }
        hash_many(msg, b.size, out, width);
        for (u32 k = 0; k < width; k++) {
          if (hash_sum(out[k]) == SIGN_SUM) {
            hit    = k;
            digest = out[k];
            break;
          }
        }
        if (hit < width) {
          tx->salt += hit;
          break;
        }
        tx->salt += width;
        memcpy(b.data + SALT_AT, &tx->salt, 8);
      }
      free(copy);
      bytes_free(&b);
      tx->sign = sign_make(secret, digest);
      return;
    }
    free(copy);
    bytes_free(&b);
  }
  while (hash_sum(digest) != SIGN_SUM) {
    tx->salt++;
    digest = tx_digest(tx);
  }
  tx->sign = sign_make(secret, digest);
}

// Whether tx is signed by the secret of `key`: `kept`, what its giver
// keeps as the opening of its signature, saves the opening if it is `key`.
static u32 tx_signed(const Tx* tx, Hash kept, Hash key) {
  Hash digest = tx_digest(tx);
  if (hash_sum(digest) != SIGN_SUM) {
    return 0;
  }
  return hash_same(kept, key)
      || hash_same(sign_open(&tx->sign, digest), key);
}
