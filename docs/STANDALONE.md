# Standalone miner — MIN-003 experimental qualification

The xnuva-miner front end uses a local cookie-authenticated RPC connection,
constructs a restricted empty-block template, requests native proposal
validation, delegates finite Scrypt batches to xnuva-pow-worker (the shared
C++20 engine), independently checks a found hash and verifies active-chain
acceptance after submission.

Scope deliberately limited to an isolated Aurzola regtest at genesis.
The first block uses historical Scrypt; height 2 switches to RandomX.
No mainnet, pool, treasury, remote RPC or ongoing mining support yet.
The adapter fails closed on unsupported templates. No wallet is required
on the mining machine; an explicit regtest reward address is required.

Build with CMake, C++20, OpenSSL development libraries and Python 3.
Run standalone tests, then install to a disposable prefix.
Example (replace port, cookie path and address with the isolated node values):

    xnuva-miner --coin aurzola --network regtest --rpc-port PORT --cookie PATH --address ADDRESS --threads 2 --mine

This mines at most one block. Never use a production datadir or cookie.
The node must be started separately using a disposable regtest datadir.
The OpenSSL Scrypt implementation is tested against an independent Python
hashlib vector; native Aurzola header/hash equivalence and actual proposal,
submission and maturity still require qualification. Local candidate hits
are not counted as accepted blocks by the CLI unless active-chain RPC confirms.
No credentials are accepted on the command line. RPC is loopback only;
remote deployment will require a separately qualified authenticated tunnel.
The worker creates bounded batches; persistent worker optimization and
continuous retry/reconnection are future work. No automatic startup.
