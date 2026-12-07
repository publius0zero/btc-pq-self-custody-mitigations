# btc-pq-self-custody-mitigations (v0.1)

Companion engineering prototype repository to [`btc-pq-self-custody-sim`](https://github.com/publius0zero/btc-pq-self-custody-sim).

*Scope: wallet-, script-tree-, and witness-aggregation-level mitigations for post-migration spending and inheritance overhead. Algorithm-agnostic; takes no position on sunset or freeze proposals.*

![Post-Quantum Self-Custody & Inheritance Mitigations](pq_mitigations_comparison.png)

## Quick Start

Zero external dependencies (Python 3.8+ stdlib `hashlib` only; `matplotlib` optional for plotting):

```bash
python3 pq_mitigations_sim.py
```

Running the script executes built-in cryptographic and byte-level `self_test()` assertions—including a **live SHA-256 Winternitz (WOTS) state-reuse forgery PoC** and **BIP-360 (P2MR) tagged-hash Merkle control-block verification**—and generates:
- `pq_mitigations_tables.md` — Structured benchmark tables
- `pq_mitigations_results.json` — Raw numeric outputs
- `pq_mitigations_comparison.png` — Two-panel comparison chart

---

## Key Engineering Findings

### 1. Why Naive Chain-Scan State Recovery Fails (`Module A`)
Under stateful/hybrid hash-based signatures ([SHRINCS](https://github.com/SHRINCS/shrincs-bip/blob/main/SHRINCS.md)), a restoring wallet cannot safely reconstruct its signing counter solely by scanning the blockchain whenever valid off-chain signatures exist (e.g., pre-signed timelocked inheritance transactions or signed-but-unbroadcast PSBTs).
- `self_test()` demonstrates this directly over SHA-256 WOTS: when a wallet restores from a static seed, sees `0` on-chain spends, and reuses `q = 0` on a new transaction, an attacker holding both signatures—with **zero secret-key knowledge**—extracts intermediate hash-chain nodes and forges a valid sweep signature in **350 trials (`< 2 ms`)**.
- **Mitigation (`PartitionedSHRINCSWallet`)**: Partition stateful indices into **Zone R (`q = 0..R-1`, reserved exclusively for deterministic pre-signed recovery/timelock txs)** and **Zone I (`q >= R`, indexed via a monotonic `descriptor_epoch` stored in encrypted/QR backups)**, paired with a dedicated recovery leaf for bare paper-seed restores.

### 2. Dedicated `OP_CSV` Recovery Leaves Cut SHRINCS Seed-Restore `vsize` by `81%–85%` (`Module B`)
Instead of restoring the *primary* SHRINCS key from a static paper seed (forcing its `5,777 B` stateless fallback: `1,604 vB` single-sig / `3,075 vB` `2-of-3`), a 2-leaf [BIP-360 (P2MR)](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) vault separates:
- **Leaf 0 (Everyday spend)**: Primary key `K_hot` (`m/.../0/*`).
- **Leaf 1 (Timelocked inheritance / seed recovery)**: Minimal `<26280> OP_CHECKSEQUENCEVERIFY OP_DROP` (`02 a8 66 b2 75` = **`+5 B` in leaf script**, `+1 vB`) locked to a domain-separated recovery branch `K_rec` (`m/.../2/*`) that is **structurally forbidden from interactive signing** (`q = 1` guaranteed untouched).
- **Results (`d = 1/4`, `@150 sat/vB`)**:
  - **SHRINCS BIP `1-of-1` seed restore**: `1,604 vB → 298 vB` (**`-81.4%`**, 10% dust `0.0241 → 0.0045 BTC`).
  - **SHRINCS BIP `2-of-3` dual-heir seed restore**: `3,075 vB → 462 vB` (**`-85.0%`**, 10% dust `0.0461 → 0.0069 BTC`).
  - **Contrast with stateless schemes**: Because stateless signatures carry no mutable state, `ML-DSA-44` (`2,348 vB`) and `SLH-DSA-128s` (`4,104 vB`) gain `0%` from leaf isolation and must rely on protocol-level witness compression or off-chain shared trees to reduce high-fee `2-of-3` costs.

### 3. Witness Aggregation & The Lattice Public-Key Floor (`Module C`)
Stateless lattice schemes like [ML-DSA-44](https://csrc.nist.gov/pubs/fips/204/final) (NIST FIPS 204) offer major operational advantages—fully stateless signing, zero counter-management risk, and fast verification. However, modeling an `N`-party post-migration P2MR CoinJoin (`outputs == inputs`, breaking the Common-Input-Ownership Heuristic) with an **illustrative `100 KB` recursive STARK witness-aggregation proof** (parametric in the script) reveals an important design requirement for future aggregation BIPs:
- If an aggregation mechanism removes signatures while leaving raw public keys inside each revealed P2MR leaf script, **`ML-DSA-44` `2-of-3` still serializes `3 × 1,312 B` (`~1,000 vB`) of public keys per input**, hitting an Amdahl's-law floor of **`1,584 vB/user` at `N = 50`** (`0.0238 BTC` 10% dust `@150 sat/vB`), whereas `SLH-DSA-128s` (`32 B` keys) drops to **`619 vB/user`** (`0.0093 BTC`).
- **Actionable design takeaway**: Any future CISA or STARK witness-aggregation BIP intended to support lattice schemes should allow leaf scripts to commit to **`32 B` public-key hashes (`<H(pk)>`)** and move full `1,312 B` public keys into the off-chain aggregated proof witness—immediately eliminating the public-key floor and bringing `ML-DSA-44` `2-of-3` down to the same **`619 vB/user`** (`0.0093 BTC` dust `@150 sat/vB`) at `N = 50`.

### 4. Shared P2MR Output Trees (`Timeout-Tree / Ark`-style Pools, `Module D`)
Sharing one P2MR root across `K = 32–128` small retail holders lowers cooperative root-refresh overhead to **`2.3–9.3 vB/user`** (SHRINCS BIP) or **`8.5–66.2 vB/user`** (`ML-DSA-44` / `SLH-DSA-128s`), while introducing a clear **`O(log K)` worst-case solo unilateral exit cost** (`1,782–16,960 vB`) that must be weighed against liveness assumptions during congestion.

---

## Repository Contents

```text
btc-pq-self-custody-mitigations/
├── pq_mitigations_sim.py          # Self-tested cryptographic & byte-level prototypes
├── pq_mitigations_tables.md       # Generated benchmark tables
├── pq_mitigations_results.json    # Generated structured JSON output
├── pq_mitigations_comparison.png  # Generated 2-panel comparison chart
├── README.md
├── LICENSE
└── .gitignore
```

## Non-Goals & Limitations

- Does not advocate a specific PQ signature scheme, witness-aggregation opcode, or sunset/freeze policy.
- On-chain verification CPU / validation-weight budgets for recursive STARK proofs are not modeled; the `100 KB` proof size in Module C is an illustrative parameter.
- `OP_CSV` recovery leaves trade immediate zero-delay spendability after bare seed loss for an `81%–85%` fee reduction; urgent zero-delay recovery still falls back to SHRINCS's `5,777 B` stateless fuse.

## License

MIT
