# Mining source reference collection

Status: research only; no mining execution, build integration or deployment. Active module engineering is deferred until the Denzuve pre-release baseline is preserved.

Pinned upstream sources will be materialised as separate Git submodules, retaining their own histories and licences. They are not linked into the module. Before adopting any implementation, review its licence, dependencies and provenance. GPL code must not be silently relicensed as MIT. No third-party miner should be executed automatically.

Study CPU scheduling, thread limits, RandomX cache/dataset lifecycle, block templates, nonce handling, stale work, hash-rate reporting, payout addresses, block submission, and clean shutdown. The coin core retains consensus authority.

Denzuve is the first integration target; its qualified development revision must be selected separately after pre-release. Mining must be opt-in, disabled by default, and qualified end-to-end before public release.
