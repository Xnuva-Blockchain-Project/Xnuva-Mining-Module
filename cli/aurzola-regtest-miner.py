#!/usr/bin/env python3
"""Aurzola isolated regtest continuous miner candidate, not for production."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import select
import signal
import struct
import subprocess
import sys
import time

# Reuse the qualified Scrypt fixture's RPC, encoding and target helpers.
spec = importlib.util.spec_from_file_location("fixture", Path(__file__).with_name("xnuva-miner.py"))
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
RPC, GENESIS = fixture.RPC, fixture.GENESIS
sha256d, compact, vector = fixture.sha256d, fixture.compact, fixture.vector
target_from_bits = fixture.target_from_bits

def require(condition, message):
    if not condition:
        raise ValueError(message)

def merkle(nodes):
    require(bool(nodes), "empty Merkle tree")
    nodes = list(nodes)
    while len(nodes) > 1:
        if len(nodes) % 2:
            nodes.append(nodes[-1])
        nodes = [sha256d(nodes[i]+nodes[i+1]) for i in range(0,len(nodes),2)]
    return nodes[0]

def height_script(height):
    require(1 <= height <= 149, "fixture height outside supported range")
    if height <= 16:
        return bytes([0x50+height])
    raw = height.to_bytes((height.bit_length()+7)//8,"little")
    if raw[-1] & 128:
        raw += b"\0"
    return vector(raw)

def identity(rpc):
    info = rpc("getblockchaininfo")
    require(info["chain"] == "regtest" and rpc("getblockhash",0) == GENESIS,
            "not the qualified Aurzola regtest identity")
    require(0 <= info["blocks"] <= 149, "regtest fixture height exceeded")
    return info["blocks"], info["bestblockhash"]

def build_template(t, script, height, parent):
    require(t["height"] == height and t["previousblockhash"] == parent, "stale template")
    require(not t.get("recovery_outputs") and not t.get("coinbaseaux"), "unsupported mandatory outputs or auxiliary data")
    require(not any(r.startswith("!") and r!="!segwit" for r in t["rules"]), "unknown required rule")
    require(not t.get("vbrequired",0) and t["noncerange"]=="00000000ffffffff", "unsupported template flags")
    target = target_from_bits(t["bits"])
    require(target == int(t["target"],16), "target mismatch")
    txs, txids, wtxids, fees = [], [], [], 0
    for tx in t["transactions"]:
        raw = bytes.fromhex(tx["data"])
        txid = bytes.fromhex(tx["txid"])[::-1]
        wtxid = bytes.fromhex(tx["hash"])[::-1]
        require(len(txid)==32 and len(wtxid)==32 and sha256d(raw)==wtxid, "transaction hash mismatch")
        fee = tx["fee"]
        require(type(fee) is int and fee>=0, "invalid template fee")
        fees += fee
        txs.append(raw); txids.append(txid); wtxids.append(wtxid)
    value = t["coinbasevalue"]
    require(type(value) is int and value == 1000000000+fees and value <= 4200000*100000000, "unexpected coinbase value")
    sig = height_script(height)+vector(secrets.token_bytes(8))
    txin = bytes(32)+b"\xff"*4+vector(sig)+b"\xff"*4
    out = struct.pack("<Q",value)+vector(script)
    commitment = bytes.fromhex(t.get("default_witness_commitment",""))
    if commitment:
        expected = b"\x6a\x24\xaa\x21\xa9\xed"+sha256d(merkle([bytes(32)]+wtxids)+bytes(32))
        require(commitment.startswith(expected), "witness commitment mismatch")
        out += bytes(8)+vector(commitment)
    else:
        require(txids == wtxids, "missing witness commitment")
    outputs = compact(2 if commitment else 1)+out
    version, lock = struct.pack("<I",2), bytes(4)
    stripped = version+b"\x01"+txin+outputs+lock
    coinbase = version+b"\x00\x01\x01"+txin+outputs+b"\x01\x20"+bytes(32)+lock if commitment else stripped
    root = merkle([sha256d(stripped)]+txids)
    header = struct.pack("<I",t["version"] & 0xffffffff)+bytes.fromhex(parent)[::-1]+root+struct.pack("<III",t["curtime"],int(t["bits"],16),0)
    require(len(header)==80, "invalid header length")
    return header, compact(len(txs)+1)+coinbase+b"".join(txs), target

class Worker:
    def __init__(self, path, threads):
        self.p = subprocess.Popen([str(path.resolve()),str(threads)], stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,bufsize=1)
    def run(self, seed, header, target, begin, end):
        self.p.stdin.write(f"{seed} {header.hex()} {target.to_bytes(32,'little').hex()} {begin} {end}\n")
        self.p.stdin.flush()
        if not select.select([self.p.stdout],[],[],300)[0]:
            raise RuntimeError("proof worker timeout")
        line = self.p.stdout.readline()
        require(bool(line), "proof worker exited")
        result = json.loads(line)
        require(type(result["hashes"]) is int and 0 <= result["hashes"] <= end-begin, "invalid worker hash count")
        nonce = result["nonce"]
        require(nonce is None or type(nonce) is int and begin <= nonce < end, "invalid worker nonce")
        return result
    def close(self):
        if self.p.poll() is None:
            self.p.terminate()
            try:
                self.p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()
        self.p.stdin.close()
        self.p.stdout.close()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--coin",choices=["aurzola"],required=True)
    p.add_argument("--network",choices=["regtest"],required=True)
    p.add_argument("--rpc-port",type=int,required=True)
    p.add_argument("--cookie",type=Path,required=True)
    p.add_argument("--address",required=True)
    p.add_argument("--threads",type=int,default=1)
    p.add_argument("--blocks",type=int,required=True)
    p.add_argument("--worker",type=Path,required=True)
    p.add_argument("--mine",action="store_true")
    a=p.parse_args()
    require(a.mine and 1<=a.threads<=min(256,os.cpu_count() or 1) and 1<=a.blocks<=100 and 1<=a.rpc_port<=65535,"explicit opt-in and bounded resources required")
    rpc=RPC(a.rpc_port,a.cookie)
    initial,_=identity(rpc)
    require(initial+a.blocks<=149, "requested blocks exceed fixture range")
    address=rpc("validateaddress",a.address)
    require(address.get("isvalid"),"invalid reward address")
    script=bytes.fromhex(address["scriptPubKey"])
    require(0<len(script)<=10000,"invalid reward script")
    worker=Worker(a.worker,a.threads)
    accepted=0
    hashes=0
    start=time.monotonic()
    try:
        while accepted<a.blocks:
            tip,parent=identity(rpc)
            height=tip+1
            require(height<=149,"fixture height exceeded")
            seed_height=None if height==1 else 1+((height-2)//16)*16
            seed="-" if seed_height is None else bytes.fromhex(rpc("getblockhash",seed_height))[::-1].hex()
            t=rpc("getblocktemplate",{"rules":["segwit"]})
            if identity(rpc)!=(tip,parent):
                continue
            header,body,target=build_template(t,script,height,parent)
            proposal=rpc("getblocktemplate",{"mode":"proposal","data":(header+body).hex()})
            if proposal is not None:
                if identity(rpc)!=(tip,parent):
                    continue
                raise RuntimeError("node rejected candidate proposal")
            for begin in range(0,1<<32,256):
                if identity(rpc)!=(tip,parent):
                    print("Stale template; refreshing",flush=True)
                    break
                result=worker.run(seed,header,target,begin,begin+256)
                hashes+=result["hashes"]
                if result["nonce"] is None:
                    continue
                solved=header[:76]+struct.pack("<I",result["nonce"])
                if seed=="-":
                    proof=hashlib.scrypt(solved,salt=solved,n=1024,r=1,p=1,dklen=32)
                    require(int.from_bytes(proof,"little")<=target,"independent Scrypt proof failure")
                if identity(rpc)!=(tip,parent):
                    print("Stale solution; refreshing",flush=True)
                    break
                submission=rpc("submitblock",(solved+body).hex())
                block_id=sha256d(solved)[::-1].hex()
                now,_=identity(rpc)
                if now>=height and rpc("getblockhash",height)==block_id:
                    require(submission is None,"inconsistent submission result")
                    accepted+=1
                    print(json.dumps({"accepted":accepted,"height":height,"block":block_id,"algorithm":"Scrypt" if seed=="-" else "RandomX V2","seed_height":seed_height,"hashes":hashes,"elapsed_seconds":round(time.monotonic()-start,2)}),flush=True)
                    break
                if identity(rpc)!=(tip,parent):
                    print("Stale submission; refreshing",flush=True)
                    break
                raise RuntimeError("node did not accept proof")
            # Exhaustion returns to a new coinbase/extranonce, not nonce reuse.
        return 0
    finally:
        worker.close()

def stop(signum, frame):
    raise KeyboardInterrupt

if __name__=="__main__":
    signal.signal(signal.SIGTERM,stop)
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit("Mining stopped")
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
        sys.exit("Mining stopped: "+str(exc))
