#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("miner",Path(__file__).resolve().parents[1]/"cli"/"aurzola-regtest-miner.py")
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class Templates(unittest.TestCase):
    def template(self,height=1,txs=()):
        wtxids=[bytes.fromhex(tx["hash"])[::-1] for tx in txs]
        return dict(height=height,previousblockhash=m.GENESIS,transactions=list(txs),
            rules=["!segwit"],vbrequired=0,noncerange="00000000ffffffff",
            bits="207fffff",target="7fffff"+"00"*29,coinbasevalue=1000000000+sum(t["fee"] for t in txs),
            version=536870912,curtime=1796048031,coinbaseaux={},
            default_witness_commitment="6a24aa21a9ed"+m.sha256d(m.merkle([bytes(32)]+wtxids)+bytes(32)).hex())
    def test_height(self):
        self.assertEqual(m.height_script(1),b"\x51")
        self.assertEqual(m.height_script(17),b"\x01\x11")
        self.assertEqual(m.height_script(128),b"\x02\x80\x00")
        with self.assertRaises(ValueError): m.height_script(150)
    def test_empty(self):
        h,b,t=m.build_template(self.template(),b"\x51",1,m.GENESIS)
        self.assertEqual(len(h),80)
        self.assertEqual(b[0],1)
        self.assertEqual(h[4:36][::-1].hex(),m.GENESIS)
        self.assertEqual(t,0x7fffff<<232)
    def test_transaction_commitment(self):
        # Synthetic bytes test hashing/commitment encoding only. Node proposal
        # and real mempool integration test transaction validity separately.
        raw=b"fixture transaction"
        digest=m.sha256d(raw)[::-1].hex()
        tx=dict(data=raw.hex(),hash=digest,txid=digest,fee=25)
        h,b,t=m.build_template(self.template(18,[tx]),b"\x51",18,m.GENESIS)
        self.assertEqual(b[0],2)
        self.assertTrue(b.endswith(raw))
        template=self.template(18,[tx])
        template["default_witness_commitment"]="6a24aa21a9ed"+"00"*32
        with self.assertRaises(ValueError): m.build_template(template,b"\x51",18,m.GENESIS)
    def test_reject_unsupported(self):
        for key,value in [("coinbasevalue",1000000001),("recovery_outputs",[{}]),("target","01"),("previousblockhash","00"*32),("rules",["!unknown"])]:
            template=self.template()
            template[key]=value
            with self.subTest(key=key):
                with self.assertRaises(ValueError): m.build_template(template,b"\x51",1,m.GENESIS)

if __name__=="__main__":
    unittest.main()
