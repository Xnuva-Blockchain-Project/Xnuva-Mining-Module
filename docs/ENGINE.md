# CPU mining engine v0.1.0 — experimental source

This is an original MIT-licensed C++20 worker framework. It does not copy
or build the pinned reference miners. No cryptographic algorithm is
implemented here: coin adapters own the actual Scrypt/RandomX/SHA256d hash,
target comparison, work construction and validated block submission.

The engine is stopped by default. Explicit start takes an adapter and local
thread/batch options. Stop requests cancellation and joins all work. Adapter
operations must be bounded and cancellation-aware. One coordinator owns
template acquisition and submission; workers hash disjoint nonce ranges.
Nonce exhaustion requests a new template id (extra nonce or refreshed work).
Accepted/stale/rejected counters track submission results, not wallet credit.
The rate is a session average, not an instantaneous estimator.

No network connection, wallet access, process launching, privilege changes,
persistent mining configuration or automatic mining is included. Do not
enable on startup. CPU thread count is a local resource setting, not a
network operator quota. Batch worker creation is a correctness-first
baseline; persistent threads, memory-hard context reuse, pacing, pause/resume
and GUI polling are subsequent optimisation/integration work. Stop must be
called from a controller thread, never inside an adapter callback.

A work id must identify immutable complete candidate state; adapters must
not reuse ids for changed headers/targets/seeds. The engine retains cursors
within a session and submits at most one candidate per template. A failed
or stale candidate retires that template. An adapter must independently
verify the target and current chain safety before submission, including
after tip changes, shutdown, IBD or connectivity loss.

## Build and isolated test

    cmake -S . -B build -DXNUVA_MINING_TESTS=ON
    cmake --build build --parallel 2
    ctest --test-dir build --output-on-failure

Synthetic tests exercise nonce partitioning, the 32-bit boundary, submission
accounting, exhaustion, stop/restart and worker failure. They do not qualify
a real PoW algorithm or production chain.

## Aurzola first adapter

Reuse Aurzola's historical Scrypt implementation and existing contextual
PoW/template/submission paths. The shared RandomX foundation is independently
pinned; build support does not activate RandomX on mainnet. Keep the
mainnet block-production gate disabled until canonical chain identity,
regtest, actual live block acceptance and wallet maturity/treasury gates pass.
Pin an exact qualified module commit in Aurzola rather than following HEAD.
GUI start/stop must use the same guarded node adapter as other mining surfaces.
