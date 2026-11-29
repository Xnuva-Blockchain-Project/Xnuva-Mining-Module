# Aurzola adapter implementation boundary

Inspected source baseline: Aurzola TR2 ac8a0d669d12851ed2d53da2cdd14b5813d6f27b.

Relevant native paths:
- aurzola-core/src/interfaces/mining.h: Mining::createNewBlock, BlockTemplate.
- aurzola-core/src/node/miner.h: BlockAssembler, AddMerkleRootAndCoinbase.
- aurzola-core/src/rpc/mining.cpp: GenerateBlock, GenerateBlock mining-context
  resolution and ProcessNewBlock.
- aurzola-core/src/tao/crypto/scrypt.h: existing Scrypt1024_1_1_256.
- aurzola-core/src/tao/consensus/pow_contextual_hash.h: algorithm/seed selection.

Do not blindly call BlockTemplate::submitSolution and count true as accepted:
the interface explicitly says that processing success does not necessarily
establish validity and may indicate an already-known block. Check validated
chain acceptance and distinguish stale or duplicate work.

Do not hash the template's dummy coinbase as a final reward transaction.
Use the existing qualified coinbase construction path with an explicitly
selected reward script, and recompute merkle commitments before hashing.
Resolve contextual algorithm, compact target and RandomX seed from canonical
parent state under the chain lock; copy immutable context and release the
lock before hashing. Never hold cs_main for CPU work. Revalidate tip, gate,
PoW, complete block and destination before submission. No private keys pass
to mining workers. The wallet/node owns reward tracking and maturity.

Header80 and MeetsTarget are optional helpers for Bitcoin-family headers,
not substitutes for native serialization or CheckProofOfWork. Validate
against native hash/target fixtures before enabling a real adapter.
The Aurzola adapter must reuse native Scrypt and the independently qualified
RandomX foundation; no parallel consensus implementation. Mainnet remains
disabled until independently authorised qualification. Start with regtest
and test only in disposable directories.

Implementation, compilation, GUI, real hash vectors, stale-tip race,
shutdown and live network qualification remain outstanding.
