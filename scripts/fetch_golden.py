#!/usr/bin/env python3
"""Fetch golden Finney storage for gamma-go tests. Stdlib only.

xxh64 and blake2b-128 keys are computed here independently of the Go code.
"""
import hashlib, json, struct, sys, urllib.request

URL = "https://archive.chain.opentensor.ai"
BLOCK = "0xb91ff7e0482ef17197272c80f6e7562c85df9a59c26262b7aac5f097add11f3d"
P1, P2, P3, P4, P5 = 11400714785074694791, 14029467366897019727, 1609587929392839161, 9650029242287828579, 2870177450012600261
M = (1 << 64) - 1

def rotl(x, r): return ((x << r) | (x >> (64 - r))) & M
def rnd(acc, inp): acc = (acc + inp * P2) & M; acc = rotl(acc, 31); return (acc * P1) & M
def merge(acc, v): acc ^= rnd(0, v); return (acc * P1 + P4) & M

def xxh64(data, seed):
    n = len(data); i = 0
    if n >= 32:
        v1 = (seed + P1 + P2) & M; v2 = (seed + P2) & M; v3 = seed; v4 = (seed - P1) & M
        while i + 32 <= n:
            a, b, c, d = struct.unpack_from("<4Q", data, i)
            v1, v2, v3, v4 = rnd(v1, a), rnd(v2, b), rnd(v3, c), rnd(v4, d); i += 32
        h = (rotl(v1, 1) + rotl(v2, 7) + rotl(v3, 12) + rotl(v4, 18)) & M
        for v in (v1, v2, v3, v4): h = merge(h, v)
    else:
        h = (seed + P5) & M
    h = (h + n) & M
    while i + 8 <= n:
        (k,) = struct.unpack_from("<Q", data, i); h ^= rnd(0, k); h = (rotl(h, 27) * P1 + P4) & M; i += 8
    if i + 4 <= n:
        (k,) = struct.unpack_from("<I", data, i); h ^= (k * P1) & M; h = (rotl(h, 23) * P2 + P3) & M; i += 4
    while i < n:
        h ^= (data[i] * P5) & M; h = (rotl(h, 11) * P1) & M; i += 1
    h ^= h >> 33; h = (h * P2) & M; h ^= h >> 29; h = (h * P3) & M; h ^= h >> 32
    return h

def twox128(s): return struct.pack("<QQ", xxh64(s.encode(), 0), xxh64(s.encode(), 1))
def b2c(b): return hashlib.blake2b(b, digest_size=16).digest() + b
def prefix(item, pallet="SubtensorModule"): return twox128(pallet) + twox128(item)

def rpc(method, *params):
    req = urllib.request.Request(URL, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode(), {"content-type": "application/json"})
    out = json.load(urllib.request.urlopen(req, timeout=30))
    if "error" in out: raise RuntimeError(f"{method} failed: {out['error']}")
    return out["result"]

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
def ss58_pub(a):
    n = 0
    for c in a: n = n * 58 + B58.index(c)
    raw = n.to_bytes(35, "big")
    if hashlib.blake2b(b"SS58PRE" + raw[:33], digest_size=64).digest()[:2] != raw[33:]:
        raise ValueError(f"bad SS58 checksum: {a}")
    return raw[1:33]

SERVICE = ss58_pub("5DXSBCCKH5ENuyHFNaAvtaMfbhEEWpjSJB4rzc4mJfsc1uvJ")
SPENDER = ss58_pub("5DqzoP5g4xXkdfc7cxZhLJtmCvJayfXjcfYZvn9qvozATCiz")
assert twox128("SubtensorModule").hex() == "658faa385070e074c85bf6b568cf0555"

h = lambda b: "0x" + b.hex()
u16 = lambda n: struct.pack("<H", n)
keys = {
    "TaoUsdPrice": h(prefix("TaoUsdPrice")),
    "TaoUsdPriceOracle": h(prefix("TaoUsdPriceOracle")),
    "SubnetGammaEnabled(53)": h(prefix("SubnetGammaEnabled") + u16(53)),
    "SubnetGammaEnabled(118)": h(prefix("SubnetGammaEnabled") + u16(118)),
    "RegisteredSubnetCounter(53)": h(prefix("RegisteredSubnetCounter") + u16(53)),
    "Services(53,engy)": h(prefix("Services") + u16(53) + b2c(SERVICE)),
    "GammaSpent(53,engy,spender)": h(prefix("GammaSpent") + u16(53) + b2c(SERVICE) + b2c(SPENDER)),
}
out = {"block": BLOCK, "header": rpc("chain_getHeader", BLOCK)["number"], "keys": keys, "values": {}}
for name, k in keys.items():
    out["values"][name] = rpc("state_getStorage", k, BLOCK)
svc_prefix = h(prefix("Services") + u16(53))
out["services53_keys"] = rpc("state_getKeysPaged", svc_prefix, 50, None, BLOCK)
out["services53_values"] = rpc("state_queryStorageAt", out["services53_keys"], BLOCK)
spent_prefix = h(prefix("GammaSpent") + u16(53) + b2c(SERVICE))
out["spent_keys"] = rpc("state_getKeysPaged", spent_prefix, 1000, None, BLOCK)
out["spent_values"] = rpc("state_queryStorageAt", out["spent_keys"][:200], BLOCK)
out["deposit"] = rpc("state_call", "GammaRuntimeApi_get_gamma_deposit", h(u16(53) + SPENDER), BLOCK)
out["sim_mint_53_1tao"] = rpc("state_call", "GammaRuntimeApi_sim_mint_gamma", h(u16(53) + struct.pack("<Q", 10**9)), BLOCK)
out["sim_mint_118_1tao"] = rpc("state_call", "GammaRuntimeApi_sim_mint_gamma", h(u16(118) + struct.pack("<Q", 10**9)), BLOCK)
out["sim_mint_stake_53"] = rpc("state_call", "GammaRuntimeApi_sim_mint_gamma_with_stake", h(u16(53) + struct.pack("<Q", 10**10)), BLOCK)
out["runtime"] = rpc("state_getRuntimeVersion", BLOCK)
json.dump(out, sys.stdout, indent=1)
