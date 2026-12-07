### Table 1 - Seed-Restore / Inheritance: Naive Fallback vs. Dedicated CSV Recovery Leaf (d = 1/4, CSV = 26,280 blocks)

| Scheme & Setup | Naive Seed-Restore (vB) | Dedicated CSV Leaf (vB) | vsize Saved | Naive 10% Dust @150 | Mitigated 10% Dust @150 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| SHRINCS Delving (1-of-1) | 1,600 | 238 | -85.1% | 0.0240 BTC | 0.0036 BTC |
| SHRINCS BIP (1-of-1) | 1,604 | 298 | -81.4% | 0.0241 BTC | 0.0045 BTC |
| SHRINCS BIP (2-of-3, 1 heir from seed) | 1,768 | 462 | -73.9% | 0.0265 BTC | 0.0069 BTC |
| SHRINCS BIP (2-of-3, both heirs from seed) | 3,075 | 462 | -85.0% | 0.0461 BTC | 0.0069 BTC |
| Falcon-512 (2-of-3, stateless) | 1,158 | 1,160 | +0.2% (no gain) | 0.0174 BTC | 0.0174 BTC |
| ML-DSA-44 (2-of-3, stateless) | 2,347 | 2,348 | +0.0% (no gain) | 0.0352 BTC | 0.0352 BTC |
| SLH-DSA-128s (2-of-3, stateless) | 4,103 | 4,104 | +0.0% (no gain) | 0.0615 BTC | 0.0616 BTC |

### Table 2 - Wallet State-Recovery Strategies Across Failure Modes (SHRINCS BIP 2-of-3)

| Failure Scenario | Naive Chain-Scan | Always Stateless Fallback | Partitioned + Dedicated CSV Leaf |
| :--- | :--- | :--- | :--- |
| Device lost; encrypted descriptor epoch synced | SAFE (461 vB) | SAFE (3,075 vB) | **SAFE (461 vB, Zone I)** |
| Device lost + unbroadcast pre-signed timelock tx | COMPROMISED (key forged!) | SAFE (3,075 vB) | **SAFE (461 vB, Zone R isolated)** |
| Heirs restore bare paper seed (CSV timelock matured) | COMPROMISED if PSBT leaked | SAFE (3,075 vB) | **SAFE (462 vB, CSV leaf K_rec)** |
| Bare paper seed + urgent 0-delay spend (PSBT risk) | COMPROMISED (key forged!) | SAFE (3,075 vB) | **SAFE (3075 vB, fallback fuse)** |

### Table 3 - Multi-Party PQ CoinJoin + Recursive STARK Witness Aggregation (100 KB proof, d = 1/4)

| Setup | Unaggregated 1-in-1-out | N=10 Batch | N=25 Batch | N=50 Batch | N=100 Batch | N=50 Dust @150 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 single-sig (raw pk in leaf) | 1,039 vB | 2,923 vB | 1,422 vB | **922 vB** | **672 vB** | **0.0138 BTC** |
| SLH-DSA-128s single-sig (32B pk in leaf) | 2,077 vB | 2,603 vB | 1,102 vB | **602 vB** | **352 vB** | **0.0090 BTC** |
| ML-DSA-44 2-of-3 (raw 3x1312B pk in leaf) | 2,304 vB | 3,585 vB | 2,084 vB | **1,584 vB** | **1,334 vB** | **0.0238 BTC** |
| ML-DSA-44 2-of-3 (32B pk-hash; pk in STARK) | 2,304 vB | 2,620 vB | 1,119 vB | **619 vB** | **369 vB** | **0.0093 BTC** |
| SLH-DSA-128s 2-of-3 (32B pk in leaf) | 4,060 vB | 2,620 vB | 1,119 vB | **619 vB** | **369 vB** | **0.0093 BTC** |

### Table 4 - Recursive Aggregation of zk-STARK BIP-32/86 Seed-Rescue Proofs (~1.7 MB outer proof)

| Batch Size (Dormant Retail Claims) | Amortized vsize / User | Rescue Fee @50 sat/vB | Rescue Fee @150 sat/vB | 10% Dust Threshold @150 |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 425,096.0 vB | 0.2125 BTC | 0.6376 BTC | 6.3764 BTC |
| 10 | 42,585.5 vB | 0.0213 BTC | 0.0639 BTC | 0.6388 BTC |
| 50 | 8,584.5 vB | 0.0043 BTC | 0.0129 BTC | 0.1288 BTC |
| 200 | 2,209.3 vB | 0.0011 BTC | 0.0033 BTC | 0.0331 BTC |
| 1,000 | 509.3 vB | 0.0003 BTC | 0.0008 BTC | 0.0076 BTC |

### Table 5 - Shared P2MR Output Trees (Timeout-Tree / Ark-style Pool) for < 0.01 BTC Retail UTXOs

| Scheme | Pool Size K | Cooperative Refresh / User | Coordinated Mass-Exit / User | Worst-Case Solo Unilateral Exit |
| :--- | ---: | ---: | ---: | ---: |
| SHRINCS BIP (q=1) | 8 | **37.1 vB** | 557 vB | 1,188 vB |
| SHRINCS BIP (q=1) | 32 | **9.3 vB** | 585 vB | 1,782 vB |
| SHRINCS BIP (q=1) | 128 | **2.3 vB** | 592 vB | 2,376 vB |
| ML-DSA-44 | 8 | **135.2 vB** | 2,029 vB | 4,328 vB |
| ML-DSA-44 | 32 | **33.8 vB** | 2,130 vB | 6,492 vB |
| ML-DSA-44 | 128 | **8.5 vB** | 2,156 vB | 8,656 vB |
| SLH-DSA-128s | 8 | **265.0 vB** | 3,975 vB | 8,480 vB |
| SLH-DSA-128s | 32 | **66.2 vB** | 4,174 vB | 12,720 vB |
| SLH-DSA-128s | 128 | **16.6 vB** | 4,223 vB | 16,960 vB |
