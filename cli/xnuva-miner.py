#!/usr/bin/env python3
"""Standalone CPU miner: explicit, isolated Aurzola regtest Scrypt qualification."""
import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import struct
import subprocess
import sys
import time

GENESIS = "ea1e2b682394b7d10fc4efcf1dc01d78abd886bd93f6809db52119e4c5af6000"

def sha256d(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()

def compact(n):
    if n < 0:
        raise ValueError("negative compact size")
    if n < 253:
        return bytes([n])
    if n <= 65535:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xffffffff:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)

def vector(b):
    return compact(len(b)) + b

def target_from_bits(bits):
    value = int(bits, 16)
    size, mantissa = value >> 24, value & 0x7fffff
    if not mantissa or value & 0x800000 or size > 34:
        raise ValueError("invalid compact target")
    n = mantissa << (8*(size-3)) if size >= 3 else mantissa >> (8*(3-size))
    if not 0 < n <= (1 << 255)-1:
        raise ValueError("target outside regtest limit")
    return n

class RPC:
    def __init__(self, port, cookie):
        self.port, self.cookie = port, cookie
    def __call__(self, method, *args):
        # Loopback only. Re-read the local cookie on each call after restart.
        raw = self.cookie.read_bytes().strip()
        if not raw or b":" not in raw:
            raise ValueError("invalid RPC cookie")
        auth = base64.b64encode(raw).decode("ascii")
        body = json.dumps({"jsonrpc":"1.0","id":"miner","method":method,"params":args})
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            conn.request("POST", "/", body, {"Authorization":"Basic "+auth,
                                             "Content-Type":"application/json"})
            response = conn.getresponse()
            data = response.read(16*1024*1024+1)
            if len(data)>16*1024*1024:
                raise ValueError("oversized RPC response")
            if response.status in (401,403):
                raise RuntimeError("RPC authentication failed")
            result = json.loads(data)
            if result.get("error") is not None:
                raise RuntimeError("RPC "+method+" failed (code "+str(result["error"].get("code"))+")")
            return result["result"]
        finally:
            conn.close()

def check_chain(rpc):
    info = rpc("getblockchaininfo")
    if info["chain"] != "regtest" or rpc("getblockhash",0) != GENESIS:
        raise RuntimeError("not the qualified Aurzola regtest identity")
    if info["blocks"] != 0 or info["bestblockhash"] != GENESIS:
        raise RuntimeError("Scrypt fixture supports height 1 only; RandomX adapter is pending")

def build_template(t, script):
    if t["height"]!=1 or t["previousblockhash"]!=GENESIS:
        raise ValueError("unexpected height or parent")
    if t["transactions"] or t.get("recovery_outputs") or t.get("coinbaseaux"):
        raise ValueError("unsupported nonempty fixture template")
    if any(r.startswith("!") and r!="!segwit" for r in t["rules"]):
        raise ValueError("unknown mandatory template rule")
    if t.get("vbrequired",0) or t["noncerange"]!="00000000ffffffff":
        raise ValueError("unsupported template flags")
    target = target_from_bits(t["bits"])
    if target!=int(t["target"],16):
        raise ValueError("target mismatch")
    value=t["coinbasevalue"]
    if not isinstance(value,int) or not 0<=value<=4200000*100000000:
        raise ValueError("invalid reward")
    extra=secrets.token_bytes(8)
    sig=b"\x51"+vector(extra)
    txin=b"\x00"*32+b"\xff"*4+vector(sig)+b"\xff"*4
    out=struct.pack("<Q",value)+vector(script)
    commitment=bytes.fromhex(t.get("default_witness_commitment",""))
    if commitment:
        if len(commitment)<38 or not commitment.startswith(bytes.fromhex("6a24aa21a9ed")):
            raise ValueError("invalid witness commitment")
        if commitment[6:38]!=sha256d(bytes(64)):
            raise ValueError("unexpected empty-block witness commitment")
        out+=bytes(8)+vector(commitment)
    outputs=compact(2 if commitment else 1)+out
    version=struct.pack("<I",2)
    lock=bytes(4)
    stripped=version+b"\x01"+txin+outputs+lock
    tx=version+b"\x00\x01\x01"+txin+outputs+b"\x01\x20"+bytes(32)+lock if commitment else stripped
    header=struct.pack("<I",t["version"] & 0xffffffff)+bytes.fromhex(GENESIS)[::-1]+sha256d(stripped)+struct.pack("<III",t["curtime"],int(t["bits"],16),0)
    return header, b"\x01"+tx, target

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--coin",choices=["aurzola"],required=True)
    p.add_argument("--network",choices=["regtest"],required=True)
    p.add_argument("--rpc-port",type=int,required=True)
    p.add_argument("--cookie",type=Path,required=True)
    p.add_argument("--address",required=True,help="Explicit regtest reward address")
    p.add_argument("--threads",type=int,default=1)
    p.add_argument("--worker",type=Path,default=Path(__file__).resolve().with_name("xnuva-pow-worker"))
    p.add_argument("--mine",action="store_true",help="Explicitly permit submission of one regtest block")
    a=p.parse_args()
    if not 1<=a.threads<=256 or not 1<=a.rpc_port<=65535:
        p.error("invalid thread count or RPC port")
    if not a.mine:
        p.error("mining is opt-in: --mine is required")
    rpc=RPC(a.rpc_port,a.cookie)
    check_chain(rpc)
    address=rpc("validateaddress",a.address)
    if not address.get("isvalid"):
        raise ValueError("invalid reward address")
    script=bytes.fromhex(address["scriptPubKey"])
    if not script or len(script)>10000:
        raise ValueError("invalid reward script")
    t=rpc("getblocktemplate",{"rules":["segwit"]})
    header,body,target=build_template(t,script)
    # Native node validation of candidate structure before doing any hashing.
    proposal=rpc("getblocktemplate",{"mode":"proposal","data":(header+body).hex()})
    if proposal is not None:
        raise RuntimeError("node rejected block proposal")
    start=time.monotonic()
    count=0
    for begin in range(0,1<<32,256):
        check_chain(rpc)
        result=subprocess.run([str(a.worker.resolve()),header.hex(),target.to_bytes(32,"little").hex(),
                               str(begin),str(begin+256),str(a.threads)],check=True,
                              capture_output=True,text=True,timeout=70)
        found=json.loads(result.stdout)
        count+=found["hashes"]
        nonce=found["nonce"]
        print(f"Hashes: {count}; {count/max(time.monotonic()-start,0.001):.1f} H/s",flush=True)
        if nonce is None:
            continue
        if not isinstance(nonce,int) or not begin<=nonce<begin+256:
            raise ValueError("worker nonce outside requested range")
        solved=header[:76]+struct.pack("<I",nonce)
        proof=hashlib.scrypt(solved,salt=solved,n=1024,r=1,p=1,dklen=32)
        if int.from_bytes(proof,"little")>target:
            raise ValueError("worker proof failed independent verification")
        check_chain(rpc)
        if rpc("submitblock",(solved+body).hex()) is not None:
            raise RuntimeError("node did not accept submission")
        block_hash=sha256d(solved)[::-1].hex()
        if rpc("getblockhash",1)!=block_hash:
            raise RuntimeError("submission not confirmed on active chain")
        print("Accepted regtest block: "+block_hash)
        return 0
    raise RuntimeError("nonce space exhausted; restart explicitly with a new template")

if __name__=="__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit("Stopped")
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError,http.client.HTTPException) as exc:
        # Never print cookie contents or raw RPC response bodies.
        sys.exit("Mining stopped: "+str(exc) if not isinstance(exc,subprocess.SubprocessError) else "Mining worker failed")
