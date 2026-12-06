#!/usr/bin/env python3
"""Before/after benchmark of the wide SHA3-256 paths.

Builds clang/kindelia.c at -O2 from this repo (after) and from the main
snapshot passed as argv[1] (before). Realistic workloads are the miner and
one payment submission. The hash-only sweeps are marked SYNTHETIC: they
call the same permutation, but they are not a node.
"""
import glob, json, os, shutil, signal, statistics, subprocess, sys, tempfile, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
NEW_SRC = os.path.abspath(os.path.join(HERE, "..", "clang", "kindelia.c"))
OLD_SRC = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else "/tmp/k-perf/clang/kindelia.c"
OUT = os.path.abspath(sys.argv[2]) if len(sys.argv) > 2 else "/tmp/perf-out"
os.makedirs(OUT, exist_ok=True)
LOG = open(os.path.join(OUT, "bench-raw.txt"), "w", buffering=1)

def log(msg):
    print(msg, flush=True)
    LOG.write(msg + "\n")

def build(src, dest):
    subprocess.check_call(["clang", "-O2", "-o", dest, src])
    log(f"built {dest} from {src}")

BIN = tempfile.mkdtemp(prefix="perf-bin-")
OLD = os.path.join(BIN, "kindelia-main")
NEW = os.path.join(BIN, "kindelia-wide")
build(OLD_SRC, OLD)
build(NEW_SRC, NEW)

PORT = 50000

def alloc_ports():
    global PORT
    http, udp = PORT, PORT + 1
    PORT += 2
    return http, udp

def start(bin, d, net, mine=None, threads="1"):
    http, udp = alloc_ports()
    os.makedirs(d, exist_ok=True)
    cmd = [bin, "node", "--dir", d, "--net", net, "--port", str(udp),
           "--http", str(http), "--threads", threads]
    if mine:
        cmd += ["--mine", mine]
    def pin():
        try:
            os.sched_setaffinity(0, {0})
        except Exception:
            pass
    p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                         preexec_fn=pin)
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{http}/info", timeout=0.3)
            return p, http
        except Exception:
            if p.poll() is not None:
                err = p.stderr.read().decode()[:500]
                raise SystemExit(f"node exited: {err}")
            time.sleep(0.03)
    raise SystemExit("node did not listen")

def stop(p):
    if p.poll() is not None:
        return
    p.send_signal(signal.SIGTERM)
    try:
        p.wait(timeout=2)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()

def get(http, path):
    with urllib.request.urlopen(f"http://127.0.0.1:{http}{path}", timeout=3) as r:
        return json.load(r)

def post_tx(http, hexbody):
    req = urllib.request.Request(f"http://127.0.0.1:{http}/tx", data=hexbody.encode(), method="POST")
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.load(r)

def wallet_key(bin, wallet, http):
    return subprocess.check_output(
        [bin, "key", "--wallet", wallet, "--node", f"127.0.0.1:{http}"], text=True).strip()

def sent_hex(prefix):
    files = glob.glob(prefix + ".*.sent")
    text = open(files[0]).read().strip()
    return text.split(" ", 1)[1]

# ---------- correctness ----------
log("== correctness ==")
base = tempfile.mkdtemp(prefix="perf-corr-")
net = f"{int(time.time()) - 4000}:18"
p, http = start(OLD, base + "/c", net)
open(base + "/w", "w").write(os.urandom(32).hex() + "\n")
key = wallet_key(OLD, base + "/w", http)
key2 = wallet_key(NEW, base + "/w", http)
log(f"key old {key}")
log(f"key new {key2}")
log(f"KEY_MATCH {key == key2}")
stop(p)
p, http = start(OLD, base + "/c", net, mine=key)
t0 = time.time()
while time.time() - t0 < 20:
    if get(http, "/entry/" + key).get("coin", 0) > 10**6:
        break
    time.sleep(0.05)
else:
    raise SystemExit("funding failed")
stop(p)
p, http = start(OLD, base + "/c", net)
shutil.copy(base + "/w", base + "/wnew")
shutil.copy(base + "/w", base + "/wold")
out_new = subprocess.check_output(
    [NEW, "send", key, "0.001", "--wallet", base + "/wnew", "--node", f"127.0.0.1:{http}"],
    text=True, stderr=subprocess.STDOUT).strip()
stop(p)
hex_new = sent_hex(base + "/wnew")
p, http = start(OLD, base + "/c", net)
out_old = subprocess.check_output(
    [OLD, "send", key, "0.001", "--wallet", base + "/wold", "--node", f"127.0.0.1:{http}"],
    text=True, stderr=subprocess.STDOUT).strip()
hex_old = sent_hex(base + "/wold")
log(f"send new: {out_new}")
log(f"send old: {out_old}")
log(f"TX_HEX_EQUAL {hex_new == hex_old} bytes {len(hex_new)//2}")
stop(p)
p, http = start(OLD, base + "/c", net)
acc = post_tx(http, hex_new)
log(f"old node accepts new tx {acc}")
stop(p)
shutil.copytree(base + "/c", base + "/cnew")
p, http = start(NEW, base + "/cnew", net)
acc = post_tx(http, hex_old)
log(f"new node accepts old tx {acc}")
stop(p)
# new node mines the payment; old node reopens that chain
p, http = start(NEW, base + "/cnew", net, mine=key)
t0 = time.time()
while time.time() - t0 < 20:
    inf = get(http, "/info")
    best = inf.get("best") or {}
    if inf.get("pool", 1) == 0 and best.get("height", 0) >= 3:
        break
    time.sleep(0.05)
inf = get(http, "/info")
tip = inf["best"]["hash"]
coin = get(http, "/entry/" + key)["coin"]
log(f"new mined tip {tip} height {inf['best']['height']} coin {coin}")
stop(p)
shutil.copytree(base + "/cnew", base + "/cold")
p, http = start(OLD, base + "/cold", net)
inf = get(http, "/info")
coin2 = get(http, "/entry/" + key)["coin"]
log(f"old reopened tip {inf['best']['hash']} height {inf['best']['height']} coin {coin2}")
log(f"REOPEN_OLD_MATCH {inf['best']['hash'] == tip} COIN_MATCH {coin2 == coin}")
stop(p)
# the other way: a chain the old miner wrote, opened by the new node
p, http = start(OLD, base + "/cold", net, mine=key)
t0 = time.time()
h0 = get(http, "/info")["best"]["height"]
while time.time() - t0 < 15:
    if get(http, "/info")["best"]["height"] >= h0 + 2:
        break
    time.sleep(0.05)
tip = get(http, "/info")["best"]["hash"]
coin = get(http, "/entry/" + key)["coin"]
log(f"old mined further tip {tip} coin {coin}")
stop(p)
shutil.copytree(base + "/cold", base + "/cnewer")
p, http = start(NEW, base + "/cnewer", net)
inf = get(http, "/info")
coin2 = get(http, "/entry/" + key)["coin"]
log(f"new reopened tip {inf['best']['hash']} coin {coin2}")
log(f"REOPEN_NEW_MATCH {inf['best']['hash'] == tip} COIN_MATCH {coin2 == coin}")
stop(p)

# ---------- mining ----------
log("== mining (one thread, --net now:21, on-schedule difficulty ~2^21) ==")

def mine_run(bin, target=16, cap=45):
    d = tempfile.mkdtemp(prefix="perf-mine-")
    net = f"{int(time.time())}:21"
    p, http = start(bin, d + "/c", net)
    w = d + "/w"
    addr = wallet_key(bin, w, http)
    stop(p)
    p, http = start(bin, d + "/c", net, mine=addr)
    # wait until the first block exists, then start the clock
    deadline = time.time() + cap
    while time.time() < deadline:
        inf = get(http, "/info")
        if "best" in inf:
            break
        time.sleep(0.02)
    else:
        stop(p)
        raise SystemExit("no block")
    t0 = time.perf_counter()
    h0 = get(http, "/info")["best"]["height"]
    samples = [(0.0, h0)]
    h = h0
    while time.perf_counter() - t0 < cap and h < h0 + target:
        time.sleep(0.1)
        h = get(http, "/info")["best"]["height"]
        samples.append((time.perf_counter() - t0, h))
    dt = time.perf_counter() - t0
    h1 = get(http, "/info")["best"]["height"]
    diffs = []
    for height in range(h0 + 1, h1 + 1):
        b = get(http, f"/block/{height}")
        diffs.append(b["difficulty"])
    stop(p)
    shutil.rmtree(d, ignore_errors=True)
    work = sum(diffs)
    rate = work / dt if dt else 0
    return {"dt": dt, "h0": h0, "h1": h1, "blocks": h1 - h0,
            "work": work, "mhash": rate / 1e6, "samples": samples,
            "last_diff": diffs[-1] if diffs else None}

for name, bin in (("main", OLD), ("wide", NEW)):
    for rep in range(5):
        r = mine_run(bin)
        log(f"mine {name} rep {rep}  blocks {r['blocks']}  {r['dt']:.3f}s  "
            f"work {r['work']:.0f}  {r['mhash']:.3f} MH/s  last_diff {r['last_diff']}  "
            f"h {r['h0']}->{r['h1']}")
        # keep the per-sample curve of rep 0
        if rep == 0:
            curve = os.path.join(OUT, f"curve-{name}.txt")
            with open(curve, "w") as f:
                for t, h in r["samples"]:
                    f.write(f"{t:.3f} {h}\n")

# ---------- kindelia key, a real command that is one sign_key ----------
log("== kindelia key (process + one sign_key of 32*255 hashes) ==")
d = tempfile.mkdtemp(prefix="perf-key-")
net = f"{int(time.time())}:21"
p, http = start(OLD, d + "/c", net)
open(d + "/w", "w").write(os.urandom(32).hex() + "\n")
for name, bin in (("main", OLD), ("wide", NEW)):
    times = []
    for i in range(17):
        t0 = time.perf_counter()
        wallet_key(bin, d + "/w", http)
        times.append((time.perf_counter() - t0) * 1e3)
    times = times[1:]  # drop warmup
    times.sort()
    log(f"key {name} n {len(times)}  ms {', '.join(f'{t:.3f}' for t in times)}  "
        f"median {times[len(times)//2]:.3f}  min {times[0]:.3f}  max {times[-1]:.3f}")
stop(p)

# ---------- one payment into the pool, chain key still the first ----------
log("== first payment send, mining off (sign + node verify, no block wait) ==")
base = tempfile.mkdtemp(prefix="perf-send-")
net = f"{int(time.time()) - 8000}:16"
p, http = start(OLD, base + "/c", net)
open(base + "/w", "w").write(os.urandom(32).hex() + "\n")
addr = wallet_key(OLD, base + "/w", http)
stop(p)
p, http = start(OLD, base + "/c", net, mine=addr)
t0 = time.time()
while time.time() - t0 < 15:
    if get(http, "/entry/" + addr).get("coin", 0) > 10**6:
        break
    time.sleep(0.03)
stop(p)
for name, bin in (("main", OLD), ("wide", NEW)):
    times = []
    for i in range(7):
        shutil.rmtree(base + "/run", ignore_errors=True)
        shutil.copytree(base + "/c", base + "/run")
        w = base + f"/pay-{name}-{i}"
        shutil.copy(base + "/w", w)
        for f in glob.glob(w + ".*.sent"):
            os.remove(f)
        p, http = start(name == "main" and OLD or NEW, base + "/run", net)
        t0 = time.perf_counter()
        out = subprocess.check_output(
            [bin, "send", addr, "0.001", "--wallet", w, "--node", f"127.0.0.1:{http}"],
            text=True, stderr=subprocess.STDOUT)
        dt = (time.perf_counter() - t0) * 1e3
        stop(p)
        ok = out.startswith("sent ")
        times.append(dt)
        log(f"send {name} sample {i}  {dt:.3f} ms  ok {ok}  {out.strip()[:80]}")
    times.sort()
    log(f"send {name} median {times[len(times)//2]:.3f}  min {times[0]:.3f}  max {times[-1]:.3f}")

# ---------- SYNTHETIC scaling: same permutation, not a node ----------
log("== SYNTHETIC hash scaling (not a node; same SHA3 the client uses) ==")
src = r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
typedef uint8_t u8; typedef uint32_t u32; typedef uint64_t u64;
typedef struct { u8 byte[32]; } Hash;
static const u64 RC[24] = {
  0x0000000000000001ULL,0x0000000000008082ULL,0x800000000000808aULL,
  0x8000000080008000ULL,0x000000000000808bULL,0x0000000080000001ULL,
  0x8000000080008081ULL,0x8000000000008009ULL,0x000000000000008aULL,
  0x0000000000000088ULL,0x0000000080008009ULL,0x000000008000000aULL,
  0x000000008000808bULL,0x800000000000008bULL,0x8000000000008089ULL,
  0x8000000000008003ULL,0x8000000000008002ULL,0x8000000000000080ULL,
  0x000000000000800aULL,0x800000008000000aULL,0x8000000080008081ULL,
  0x8000000000008080ULL,0x0000000080000001ULL,0x8000000080008008ULL};
static const u32 TURN[24]={1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44};
static const u32 LANE[24]={10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1};
static u64 rol(u64 x,u32 n){return (x<<n)|(x>>(64-n));}
static void keccak(u64 lane[25]){
  u64 c[5];
  for(u32 round=0;round<24;round++){
    for(u32 x=0;x<5;x++) c[x]=lane[x]^lane[x+5]^lane[x+10]^lane[x+15]^lane[x+20];
    for(u32 x=0;x<5;x++){u64 d=c[(x+4)%5]^rol(c[(x+1)%5],1); for(u32 y=0;y<25;y+=5) lane[y+x]^=d;}
    u64 t=lane[1];
    for(u32 i=0;i<24;i++){u32 j=LANE[i]; u64 u=lane[j]; lane[j]=rol(t,TURN[i]); t=u;}
    for(u32 y=0;y<25;y+=5){for(u32 x=0;x<5;x++) c[x]=lane[y+x]; for(u32 x=0;x<5;x++) lane[y+x]^=~c[(x+1)%5]&c[(x+2)%5];}
    lane[0]^=RC[round];
  }
}
static Hash hash_of(const u8* data,u64 size){
  u64 lane[25]={0}; u8* st=(u8*)lane; Hash h;
  for(;size>=136;data+=136,size-=136){for(u32 i=0;i<136;i++) st[i]^=data[i]; keccak(lane);}
  for(u32 i=0;i<size;i++) st[i]^=data[i];
  st[size]^=0x06; st[135]^=0x80; keccak(lane);
  memcpy(h.byte,st,32); return h;
}
#include WIDE
static double sec(void){struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec+t.tv_nsec*1e-9;}
int main(void){
  u64 sizes[] = {32,40,300,2000};
  u32 counts[] = {1<<14, 1<<16, 1<<18};
  for (u32 si=0; si<4; si++){
    u64 size=sizes[si];
    u8* raw=calloc(8, size);
    const u8* msg[8];
    for (u32 s=0;s<8;s++){ msg[s]=raw+s*size; for(u64 i=0;i<size;i++) ((u8*)msg[s])[i]=(u8)(i*3+s); }
    Hash out[8];
    for (u32 ci=0; ci<3; ci++){
      u32 N=counts[ci];
      volatile u64 a=0;
      for (int rep=0; rep<5; rep++){
        double t0=sec();
        for (u32 i=0;i<N;i++){ Hash h=hash_of(msg[0], size); a+=h.byte[0]; }
        double ts=sec()-t0;
        t0=sec();
        for (u32 i=0;i<N;i+=8){ hash_block8((const u8**)msg, size, out); a+=out[i&7].byte[0]; }
        double tw=sec()-t0;
        printf("SYN size %llu N %u rep %d  scalar %.4fs %.1fns  wide %.4fs %.1fns  ratio %.2f\n",
          (unsigned long long)size, N, rep, ts, ts/N*1e9, tw, tw/N*1e9, ts/tw);
      }
      if (a==0) printf("sink\n");
    }
    free(raw);
  }
  return 0;
}
'''
cpath = os.path.join(BIN, "synth.c")
wide = os.path.abspath(os.path.join(HERE, "..", "clang", "wide.c"))
open(cpath, "w").write(src.replace("WIDE", '"' + wide + '"'))
bin_s = os.path.join(BIN, "synth")
subprocess.check_call(["clang", "-O2", "-o", bin_s, cpath])
synth = subprocess.check_output([bin_s], text=True)
log(synth.rstrip())
log("== done ==")
LOG.close()
