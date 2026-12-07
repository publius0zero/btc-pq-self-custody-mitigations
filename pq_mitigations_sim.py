#!/usr/bin/env python3
"""
Bitcoin Post-Quantum Self-Custody & Inheritance Mitigations Prototype (v0.1)

Companion experimental repository to `btc-pq-self-custody-sim`.
Tests and quantifies concrete wallet-, script-tree-, and protocol-level
mitigations for the post-migration failure modes identified in the baseline
simulator:

  1. Stateful/hybrid hash signatures (SHRINCS) suffering a 5.4x-6.7x size blowup
     (1,604 vB single-sig; 3,075 vB 2-of-3) when heirs or disaster-recovery
     users restore from a static seed backup and fall back to the 5,777 B
     stateless path -- or risking catastrophic one-time key forgery if a
     restoring wallet naively reconstructs state via chain scanning when
     unbroadcast pre-signed transactions / PSBTs exist off-chain.

  2. Large stateless schemes (ML-DSA-44, SLH-DSA-128s) and standalone zk-STARK
     seed-recovery proofs (~1.7 MB) pricing out retail self-custody and 2-of-3
     inheritance during high-fee congestion spikes (e.g. 150 sat/vB), while
     naive UTXO consolidation destroys privacy via the Common-Input-Ownership
     Heuristic (CIOH).

Implemented & self-tested modules (Python stdlib only; matplotlib optional):
  * Module A: Real SHA-256 Winternitz (WOTS) state-reuse forgery attack PoC +
              Counter-Space Partitioning & Descriptor Epoch state machine.
  * Module B: Real BIP-360 (P2MR) tagged-hash 2-leaf script tree with minimal
              CScriptNum OP_CSV encoding, proving Dedicated Fresh-State
              Recovery Leaves cut SHRINCS seed-restore vsize by 81.4%-85.0%
              (while leaving stateless ML-DSA / SLH-DSA unchanged).
  * Module C: Post-migration N-party CoinJoin + Recursive STARK witness
              compression & seed-rescue aggregation break-even solver.
  * Module D: Shared P2MR output trees (Timeout-Tree / Ark-style K-user pools),
              comparing cooperative root-refresh vB vs. unilateral exit cost.
"""

import hashlib
import json
import math
import os
from typing import Dict, List, Optional, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))

# ---------------------------------------------------------------------------
# 1. Consensus & serialization primitives (aligned with btc-pq-self-custody-sim)
# ---------------------------------------------------------------------------
MAX_BLOCK_WEIGHT = 4_000_000
SATS_PER_BTC = 100_000_000
BASE_NON_WITNESS_1IN_2OUT = 137   # version(4)+vin(1+41)+vout(1+2*43)+locktime(4)
SEGWIT_MARKER_FLAG = 2
NON_WITNESS_INPUT_BYTES = 41      # outpoint(36) + scriptSig_len(1) + sequence(4)
NON_WITNESS_OUTPUT_BYTES = 43     # value(8) + spk_len(1) + P2MR_spk(34)
TX_FIXED_HEADER_BYTES = 8         # version(4) + locktime(4)


def compact_size(n: int) -> int:
    return 1 if n < 253 else 3 if n <= 0xFFFF else 5 if n <= 0xFFFFFFFF else 9


def push_overhead(n: int) -> int:
    if n <= 75:
        return 1
    if n <= 255:
        return 2   # OP_PUSHDATA1
    if n <= 0xFFFF:
        return 3   # OP_PUSHDATA2
    return 5       # OP_PUSHDATA4


def cscriptnum_encode(val: int) -> bytes:
    """Exact Bitcoin Core CScriptNum minimal little-endian encoding (MINIMALDATA)."""
    if val == 0:
        return b""
    neg = val < 0
    absval = abs(val)
    result = bytearray()
    while absval:
        result.append(absval & 0xFF)
        absval >>= 8
    if result[-1] & 0x80:
        result.append(0x80 if neg else 0x00)
    elif neg:
        result[-1] |= 0x80
    return bytes(result)


def csv_prefix_bytes(lock_blocks: int) -> bytes:
    """Minimal `<lock_blocks> OP_CHECKSEQUENCEVERIFY OP_DROP` script prefix."""
    assert 1 <= lock_blocks <= 0xFFFF
    if lock_blocks <= 16:
        return bytes([0x50 + lock_blocks, 0xB2, 0x75])
    enc = cscriptnum_encode(lock_blocks)
    return bytes([len(enc)]) + enc + bytes([0xB2, 0x75])


def witness_size(items: List[int]) -> int:
    return compact_size(len(items)) + sum(compact_size(n) + n for n in items)


def p2mr_control_block_len(depth: int) -> int:
    return 1 + 32 * depth


def vsize_1in_2out(input_witness_B: int) -> int:
    weight = 4 * BASE_NON_WITNESS_1IN_2OUT + (input_witness_B + SEGWIT_MARKER_FLAG)
    return math.ceil(weight / 4)


def dust_btc(vsize_vb: float, feerate: float, ratio: float = 0.10) -> float:
    return vsize_vb * feerate / ratio / SATS_PER_BTC


def fmt_btc(x: float) -> str:
    return f"{x:.4f}" if x >= 0.0001 else f"{x:.6f}"


# Scheme parameters from primary specs (sig_B, pk_B)
SHRINCS_DELVING = (324, 32)       # Delving #2158 initial stateful (q=1)
SHRINCS_BIP_STATEFUL = (548, 48)  # SHRINCS.md draft BIP stateful (q=1)
SHRINCS_BIP_FALLBACK = (5_777, 48) # SHRINCS.md built-in stateless fallback
RUBIN_HYBRID_HI = (1_480, 32)     # Rubin Dec 2026 Schnorr + mod-WOTS (high)
FALCON_512 = (666, 897)           # FN-DSA-512
ML_DSA_44 = (2_420, 1_312)        # NIST FIPS 204
SLH_DSA_128S = (7_856, 32)        # NIST FIPS 205
ROASBEEF_STARK_PROOF_B = 1_700_000 # Roasbeef bip32-pq-zkp (~1.7 MB)


# ---------------------------------------------------------------------------
# 2. Module A: Real SHA-256 WOTS state-reuse forgery PoC & Counter Partitioning
# ---------------------------------------------------------------------------
# Compact 8-nibble (32-bit digest + 2 base-16 checksum nibbles = 10 chains, w=16)
# Winternitz OTS over SHA-256 to execute a live key-forgery PoC in milliseconds
# when naive chain-scan recovery reuses state index q=0.
WOTS_W = 16
WOTS_MSG_CHAINS = 8
WOTS_CSUM_CHAINS = 2
WOTS_TOTAL_CHAINS = WOTS_MSG_CHAINS + WOTS_CSUM_CHAINS


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _hash_chain_range(x: bytes, start_step: int, end_step: int, chain_idx: int) -> bytes:
    cur = x
    for s in range(start_step, end_step):
        cur = _sha256(bytes([chain_idx, s]) + cur)
    return cur


def wots_msg_digits(msg: bytes) -> List[int]:
    h = _sha256(msg)[:4]   # 32-bit digest -> 8 base-16 digits
    digits = []
    for b in h:
        digits.append((b >> 4) & 0x0F)
        digits.append(b & 0x0F)
    csum = sum((WOTS_W - 1) - d for d in digits)   # max = 8 * 15 = 120 < 256
    digits.append((csum >> 4) & 0x0F)
    digits.append(csum & 0x0F)
    assert len(digits) == WOTS_TOTAL_CHAINS
    return digits


def wots_keygen(seed: bytes, branch: str, q_index: int) -> Tuple[List[bytes], bytes]:
    sk = [_sha256(seed + branch.encode() + q_index.to_bytes(4, "big") + bytes([i]))
          for i in range(WOTS_TOTAL_CHAINS)]
    ends = [_hash_chain_range(sk[i], 0, WOTS_W - 1, i) for i in range(WOTS_TOTAL_CHAINS)]
    pk_commit = _sha256(b"".join(ends))
    return sk, pk_commit


def wots_sign(sk: List[bytes], msg: bytes) -> List[bytes]:
    digits = wots_msg_digits(msg)
    return [_hash_chain_range(sk[i], 0, digits[i], i) for i in range(WOTS_TOTAL_CHAINS)]


def wots_verify(sig: List[bytes], msg: bytes, pk_commit: bytes) -> bool:
    digits = wots_msg_digits(msg)
    ends = [_hash_chain_range(sig[i], digits[i], WOTS_W - 1, i)
            for i in range(WOTS_TOTAL_CHAINS)]
    return _sha256(b"".join(ends)) == pk_commit


def wots_forge_from_state_reuse(
    msg1: bytes, sig1: List[bytes], msg2: bytes, sig2: List[bytes], pk_commit: bytes
) -> Tuple[bytes, List[bytes], int]:
    """Attacker with ZERO secret key knowledge extracts min-step preimages from two
    signatures on the same stateful index q and forges an unauthorized transaction."""
    d1 = wots_msg_digits(msg1)
    d2 = wots_msg_digits(msg2)
    min_digits = [min(d1[i], d2[i]) for i in range(WOTS_TOTAL_CHAINS)]
    min_nodes = [sig1[i] if d1[i] <= d2[i] else sig2[i] for i in range(WOTS_TOTAL_CHAINS)]

    for nonce in range(100_000):
        candidate = f"FORGED_SWEEP_TO_ATTACKER:nonce={nonce}".encode()
        if candidate in (msg1, msg2):
            continue
        dc = wots_msg_digits(candidate)
        if all(dc[i] >= min_digits[i] for i in range(WOTS_TOTAL_CHAINS)):
            forged_sig = [_hash_chain_range(min_nodes[i], min_digits[i], dc[i], i)
                          for i in range(WOTS_TOTAL_CHAINS)]
            assert wots_verify(forged_sig, candidate, pk_commit)
            return candidate, forged_sig, nonce + 1
    raise RuntimeError("Forgery search exceeded bound")


class PartitionedSHRINCSWallet:
    """Models 3-zone counter partitioning + dedicated recovery leaf + fallback fuse.

    Counter layout on Primary Key K_hot (capacity Q stateful leaves):
      - Zone R [0 .. reserved_presigned - 1]: Deterministic pre-signed timelock/recovery
        slots ONLY. Interactive signing never touches Zone R.
      - Zone I [reserved_presigned .. Q - 1]: Interactive spends indexed by monotonic
        `descriptor_epoch` stored in encrypted/QR wallet backup.
      - If restored from a bare static seed WITHOUT descriptor_epoch:
          * Matured inheritance / vault recovery -> spend Dedicated Recovery Leaf (K_rec, q=0),
            which is structurally forbidden from ever signing off-chain interactive PSBTs!
          * Urgent zero-delay spend -> fall back to 5,777 B stateless SPHINCS+ fuse.
    """

    def __init__(self, reserved_presigned: int = 2, max_stateful_q: int = 16):
        self.reserved_presigned = reserved_presigned
        self.max_stateful_q = max_stateful_q

    def resolve_spend_path(
        self,
        restored_from_bare_seed: bool,
        has_descriptor_epoch: bool,
        epoch_val: int,
        timelock_matured: bool,
        is_2of3: bool = False,
        csv_blocks: int = 26_280,
    ) -> Dict[str, object]:
        sig_st, pk_st = SHRINCS_BIP_STATEFUL
        sig_fb, pk_fb = SHRINCS_BIP_FALLBACK
        if not restored_from_bare_seed or has_descriptor_epoch:
            q_used = self.reserved_presigned + epoch_val
            if q_used < self.max_stateful_q:
                wit = (multisig_leaf_witness([sig_st, sig_st], pk_st)
                       if is_2of3 else single_leaf_witness(sig_st, pk_st))
                return {"path": f"Primary leaf stateful (Zone I, q={q_used})",
                        "safe": True, "witness_B": wit, "vsize_vB": vsize_1in_2out(wit)}
        if timelock_matured:
            wit = (multisig_leaf_witness([sig_st, sig_st], pk_st, csv_blocks=csv_blocks)
                   if is_2of3 else single_leaf_witness(sig_st, pk_st, csv_blocks=csv_blocks))
            return {"path": "Dedicated CSV recovery leaf (K_rec, fresh q=1)",
                    "safe": True, "witness_B": wit, "vsize_vB": vsize_1in_2out(wit)}
        wit = (multisig_leaf_witness([sig_fb, sig_fb], pk_fb)
               if is_2of3 else single_leaf_witness(sig_fb, pk_fb))
        return {"path": "Primary leaf stateless fallback fuse (zero-delay emergency)",
                "safe": True, "witness_B": wit, "vsize_vB": vsize_1in_2out(wit)}


# ---------------------------------------------------------------------------
# 3. Module B: Real BIP-360 (P2MR) Tagged-Hash Vault & Dedicated Recovery Leaf
# ---------------------------------------------------------------------------
LEAF_VERSION_PQ = 0xC2   # Hypothetical Tapscript leaf version lifting 520B stack cap


def tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = _sha256(tag.encode("utf-8"))
    return _sha256(tag_hash + tag_hash + msg)


def p2mr_tapleaf_hash(script: bytes, leaf_version: int = LEAF_VERSION_PQ) -> bytes:
    prefix = bytes([leaf_version]) + compact_size_bytes(len(script))
    return tagged_hash("TapLeaf", prefix + script)


def compact_size_bytes(n: int) -> bytes:
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    return b"\xfe" + n.to_bytes(4, "little")


def p2mr_tapbranch_hash(a: bytes, b: bytes) -> bytes:
    left, right = (a, b) if a < b else (b, a)
    return tagged_hash("TapBranch", left + right)


def build_p2mr_2leaf_vault(leaf0_script: bytes, leaf1_script: bytes) -> Dict[str, bytes]:
    """BIP-360 P2MR 2-leaf script tree (OP_2 <32-byte Merkle root>, no internal key)."""
    h0 = p2mr_tapleaf_hash(leaf0_script)
    h1 = p2mr_tapleaf_hash(leaf1_script)
    root = p2mr_tapbranch_hash(h0, h1)
    spk = bytes([0x52, 0x20]) + root                 # OP_2 OP_PUSHBYTES_32 <root> (34 B)
    ctrl_byte = LEAF_VERSION_PQ | 0x01               # BIP-360 implicit parity bit = 1
    cb_leaf0 = bytes([ctrl_byte]) + h1               # 33 B control block for Leaf 0
    cb_leaf1 = bytes([ctrl_byte]) + h0               # 33 B control block for Leaf 1
    return {
        "merkle_root": root,
        "scriptPubKey": spk,
        "cb_leaf0": cb_leaf0,
        "cb_leaf1": cb_leaf1,
    }


def verify_p2mr_control_block(control_block: bytes, leaf_script: bytes, expected_root: bytes) -> bool:
    if len(control_block) < 1 or (len(control_block) - 1) % 32 != 0:
        return False
    leaf_ver = control_block[0] & 0xFE
    cur = p2mr_tapleaf_hash(leaf_script, leaf_ver)
    path = control_block[1:]
    for i in range(0, len(path), 32):
        cur = p2mr_tapbranch_hash(cur, path[i:i + 32])
    return cur == expected_root


def single_leaf_witness(sig_B: int, pk_B: int, depth: int = 1, csv_blocks: Optional[int] = None) -> int:
    prefix_len = len(csv_prefix_bytes(csv_blocks)) if csv_blocks else 0
    leaf_len = prefix_len + push_overhead(pk_B) + pk_B + 1   # [CSV] <pk> OP_CHECKSIG_PQ
    return witness_size([sig_B, leaf_len, p2mr_control_block_len(depth)])


def multisig_leaf_witness(
    sigs_B: List[int], pk_B: int, depth: int = 1, csv_blocks: Optional[int] = None
) -> int:
    assert len(sigs_B) == 2
    prefix_len = len(csv_prefix_bytes(csv_blocks)) if csv_blocks else 0
    leaf_len = prefix_len + 3 * (push_overhead(pk_B) + pk_B) + 3 + 2
    return witness_size([sigs_B[0], sigs_B[1], 0, leaf_len, p2mr_control_block_len(depth)])


# ---------------------------------------------------------------------------
# 4. Module C: Post-Migration CoinJoin Witness Aggregation & Seed Rescue Solver
# ---------------------------------------------------------------------------
def coinjoin_per_user_vsize(
    n_users: int,
    raw_input_witness_B: int,
    aggregated_proof_B: Optional[int] = None,
    per_input_aux_witness_B: int = 68,   # leaf + 33B control block when sig is aggregated
) -> float:
    """N-party 1-in-1-out P2MR CoinJoin (outputs == inputs -> CIOH-breaking & net neutral
    UTXO set). If `aggregated_proof_B` is None, each input carries its full witness.
    If set, individual signatures are replaced by one shared recursive STARK / CISA proof."""
    non_wit = (TX_FIXED_HEADER_BYTES
               + compact_size(n_users) + n_users * NON_WITNESS_INPUT_BYTES
               + compact_size(n_users) + n_users * NON_WITNESS_OUTPUT_BYTES)
    if aggregated_proof_B is None:
        wit = SEGWIT_MARKER_FLAG + n_users * raw_input_witness_B
    else:
        wit = (SEGWIT_MARKER_FLAG
               + n_users * per_input_aux_witness_B
               + compact_size(aggregated_proof_B) + aggregated_proof_B)
    weight = 4 * non_wit + wit
    return math.ceil(weight / 4) / n_users


def stark_rescue_per_user_vsize(n_claims: int, agg_proof_B: int = ROASBEEF_STARK_PROOF_B) -> float:
    """Amortized vsize per dormant retail user in a recursive zk-STARK seed rescue batch.
    Each user commits off-chain to their own 34B P2MR output (43B non-witness output +
    41B claim input), and an untrusted aggregator folds N proofs into one STARK proof."""
    non_wit = (TX_FIXED_HEADER_BYTES
               + compact_size(n_claims) + n_claims * NON_WITNESS_INPUT_BYTES
               + compact_size(n_claims) + n_claims * NON_WITNESS_OUTPUT_BYTES)
    wit = SEGWIT_MARKER_FLAG + compact_size(agg_proof_B) + agg_proof_B + n_claims
    return math.ceil((4 * non_wit + wit) / 4) / n_claims


# ---------------------------------------------------------------------------
# 5. Module D: Shared P2MR Output Trees (Timeout-Tree / Ark-style Retail Pools)
# ---------------------------------------------------------------------------
def shared_tree_metrics(k_users: int, sig_B: int, pk_B: int) -> Dict[str, float]:
    """Binary Timeout-Tree / Ark-style shared P2MR root for K small retail users.
    - Cooperative refresh: 1 shared root input (depth=1) -> 1 new root + 1 connector output,
      costing `vsize_1in_2out / K` per user.
    - Unilateral single-user exit (worst-case non-cooperative): user unrolls `log2(K)`
      intermediate binary covenant/pre-signed 1-in-2-out tree nodes (each spending a 1-leaf
      covenant/multisig path) plus 1 final leaf spend."""
    assert k_users >= 2 and (k_users & (k_users - 1)) == 0
    levels = int(math.log2(k_users))
    root_wit = single_leaf_witness(sig_B, pk_B, depth=1)
    root_vsize = vsize_1in_2out(root_wit)
    coop_vb_per_user = root_vsize / k_users
    # Worst-case unilateral single-user exit without batch-sharing intermediate nodes:
    unilateral_exit_vb = levels * root_vsize + root_vsize
    # Amortized mass-exit if all K users unroll the full binary tree together (K-1 internal txs):
    mass_exit_vb_per_user = ((k_users - 1) * root_vsize) / k_users + root_vsize
    return {
        "k_users": k_users,
        "tree_levels": levels,
        "coop_refresh_vB_per_user": round(coop_vb_per_user, 1),
        "mass_exit_vB_per_user": round(mass_exit_vb_per_user, 1),
        "solo_unilateral_exit_vB": unilateral_exit_vb,
    }


# ---------------------------------------------------------------------------
# 6. Built-in cryptographic & byte-level self_test()
# ---------------------------------------------------------------------------
def self_test():
    # 1. Verify CScriptNum & OP_CSV minimal encoding
    # 26,280 blocks (~6 months) = 0x66a8 -> little-endian [0xa8, 0x66] (MSB bit 7 is 0 -> 2 bytes!)
    assert cscriptnum_encode(26_280) == bytes([0xA8, 0x66])
    assert len(csv_prefix_bytes(26_280)) == 5   # PUSH2(1) + 2B + OP_CSV(1) + OP_DROP(1)
    # 52,560 blocks (~1 year) = 0xcd50 -> [0x50, 0xcd, 0x00] (MSB 0xcd has bit 7 set -> 3 bytes!)
    assert cscriptnum_encode(52_560) == bytes([0x50, 0xCD, 0x00])
    assert len(csv_prefix_bytes(52_560)) == 6

    # 2. Live SHA-256 WOTS state-reuse forgery attack PoC
    seed = _sha256(b"alice-master-bip32-seed")
    sk0, pk0 = wots_keygen(seed, "hot", q_index=0)
    presigned_tx = b"offchain_timelocked_recovery_tx_v1"
    sig_presigned = wots_sign(sk0, presigned_tx)
    assert wots_verify(sig_presigned, presigned_tx, pk0)

    # Naive chain-scan restore sees 0 on-chain spends and reuses q=0 on a new spend:
    post_restore_tx = b"interactive_payment_after_seed_restore"
    sig_reused = wots_sign(sk0, post_restore_tx)
    assert wots_verify(sig_reused, post_restore_tx, pk0)

    # Attacker intercepts both signatures and forges a brand-new sweep tx with ZERO secret key:
    forged_msg, forged_sig, tries = wots_forge_from_state_reuse(
        presigned_tx, sig_presigned, post_restore_tx, sig_reused, pk0
    )
    assert forged_msg not in (presigned_tx, post_restore_tx)
    assert wots_verify(forged_sig, forged_msg, pk0)

    # 3. Live BIP-360 P2MR 2-leaf script tree & control-block verification
    pk_hot_mock = _sha256(b"pk_hot") + b"\x00" * 16   # 48 B SHRINCS BIP pk
    pk_rec_mock = _sha256(b"pk_rec") + b"\x11" * 16   # 48 B dedicated recovery pk
    leaf0 = bytes([len(pk_hot_mock)]) + pk_hot_mock + b"\xac"
    leaf1 = csv_prefix_bytes(26_280) + bytes([len(pk_rec_mock)]) + pk_rec_mock + b"\xac"
    vault = build_p2mr_2leaf_vault(leaf0, leaf1)
    assert len(vault["scriptPubKey"]) == 34 and len(vault["cb_leaf1"]) == 33
    assert verify_p2mr_control_block(vault["cb_leaf0"], leaf0, vault["merkle_root"])
    assert verify_p2mr_control_block(vault["cb_leaf1"], leaf1, vault["merkle_root"])
    assert not verify_p2mr_control_block(vault["cb_leaf1"], leaf0, vault["merkle_root"])

    # 4. Verify baseline alignment with btc-pq-self-custody-sim
    assert single_leaf_witness(*SHRINCS_BIP_STATEFUL) == 637
    assert vsize_1in_2out(637) == 297
    assert single_leaf_witness(*SHRINCS_BIP_FALLBACK) == 5_866
    assert vsize_1in_2out(5_866) == 1_604
    assert multisig_leaf_witness([5_777, 5_777], 48) == 11_749
    assert vsize_1in_2out(11_749) == 3_075
    # Dedicated CSV recovery leaf (26,280 blocks = +5 B in leaf):
    assert single_leaf_witness(*SHRINCS_BIP_STATEFUL, csv_blocks=26_280) == 642
    assert vsize_1in_2out(642) == 298
    assert multisig_leaf_witness([548, 548], 48, csv_blocks=26_280) == 1_296
    assert vsize_1in_2out(1_296) == 462
    print(f"[self-test passed | live WOTS state-reuse forgery succeeded in {tries} tries; "
          f"P2MR dedicated recovery leaf verified]\n")


# ---------------------------------------------------------------------------
# 7. Generate benchmark tables, JSON, and 2-panel mitigation chart
# ---------------------------------------------------------------------------
def main():
    self_test()
    results: Dict[str, object] = {}
    md: List[str] = []

    # --- Table 1: Seed-restore inheritance mitigations (Leaf Isolation) ------
    md.append("### Table 1 - Seed-Restore / Inheritance: Naive Fallback vs. Dedicated CSV Recovery Leaf (d = 1/4, CSV = 26,280 blocks)\n")
    md.append("| Scheme & Setup | Naive Seed-Restore (vB) | Dedicated CSV Leaf (vB) | vsize Saved | Naive 10% Dust @150 | Mitigated 10% Dust @150 |")
    md.append("| :--- | ---: | ---: | ---: | ---: | ---: |")

    t1_cases = [
        ("SHRINCS Delving (1-of-1)",
         single_leaf_witness(5_777, 32), single_leaf_witness(324, 32, csv_blocks=26_280)),
        ("SHRINCS BIP (1-of-1)",
         single_leaf_witness(*SHRINCS_BIP_FALLBACK), single_leaf_witness(*SHRINCS_BIP_STATEFUL, csv_blocks=26_280)),
        ("SHRINCS BIP (2-of-3, 1 heir from seed)",
         multisig_leaf_witness([548, 5_777], 48), multisig_leaf_witness([548, 548], 48, csv_blocks=26_280)),
        ("SHRINCS BIP (2-of-3, both heirs from seed)",
         multisig_leaf_witness([5_777, 5_777], 48), multisig_leaf_witness([548, 548], 48, csv_blocks=26_280)),
        ("Falcon-512 (2-of-3, stateless)",
         multisig_leaf_witness([666, 666], 897), multisig_leaf_witness([666, 666], 897, csv_blocks=26_280)),
        ("ML-DSA-44 (2-of-3, stateless)",
         multisig_leaf_witness([2_420, 2_420], 1_312), multisig_leaf_witness([2_420, 2_420], 1_312, csv_blocks=26_280)),
        ("SLH-DSA-128s (2-of-3, stateless)",
         multisig_leaf_witness([7_856, 7_856], 32), multisig_leaf_witness([7_856, 7_856], 32, csv_blocks=26_280)),
    ]
    results["leaf_isolation"] = {}
    for label, wit_naive, wit_mit in t1_cases:
        vb_naive = vsize_1in_2out(wit_naive)
        vb_mit = vsize_1in_2out(wit_mit)
        saved_pct = (1.0 - vb_mit / vb_naive) * 100
        d_naive = dust_btc(vb_naive, 150)
        d_mit = dust_btc(vb_mit, 150)
        results["leaf_isolation"][label] = {
            "naive_vB": vb_naive, "mitigated_vB": vb_mit,
            "saved_pct": round(saved_pct, 1),
            "naive_dust10_150": round(d_naive, 6),
            "mitigated_dust10_150": round(d_mit, 6),
        }
        saved_str = f"-{saved_pct:.1f}%" if saved_pct > 0 else f"{-saved_pct:+.1f}% (no gain)"
        md.append(f"| {label} | {vb_naive:,} | {vb_mit:,} | {saved_str} | "
                  f"{fmt_btc(d_naive)} BTC | {fmt_btc(d_mit)} BTC |")

    # --- Table 2: State recovery safety matrix (2-of-3 SHRINCS BIP) ----------
    md.append("\n### Table 2 - Wallet State-Recovery Strategies Across Failure Modes (SHRINCS BIP 2-of-3)\n")
    md.append("| Failure Scenario | Naive Chain-Scan | Always Stateless Fallback | Partitioned + Dedicated CSV Leaf |")
    md.append("| :--- | :--- | :--- | :--- |")
    wallet = PartitionedSHRINCSWallet()
    scenarios = [
        ("Device lost; encrypted descriptor epoch synced",
         "SAFE (461 vB)", "SAFE (3,075 vB)",
         f"SAFE ({wallet.resolve_spend_path(True, True, 3, False, is_2of3=True)['vsize_vB']} vB, Zone I)"),
        ("Device lost + unbroadcast pre-signed timelock tx",
         "COMPROMISED (key forged!)", "SAFE (3,075 vB)",
         f"SAFE ({wallet.resolve_spend_path(True, True, 0, False, is_2of3=True)['vsize_vB']} vB, Zone R isolated)"),
        ("Heirs restore bare paper seed (CSV timelock matured)",
         "COMPROMISED if PSBT leaked", "SAFE (3,075 vB)",
         f"SAFE ({wallet.resolve_spend_path(True, False, 0, True, is_2of3=True)['vsize_vB']} vB, CSV leaf K_rec)"),
        ("Bare paper seed + urgent 0-delay spend (PSBT risk)",
         "COMPROMISED (key forged!)", "SAFE (3,075 vB)",
         f"SAFE ({wallet.resolve_spend_path(True, False, 0, False, is_2of3=True)['vsize_vB']} vB, fallback fuse)"),
    ]
    results["state_safety_matrix"] = []
    for sc, col1, col2, col3 in scenarios:
        results["state_safety_matrix"].append({"scenario": sc, "naive": col1, "always_fallback": col2, "partitioned_csv": col3})
        md.append(f"| {sc} | {col1} | {col2} | **{col3}** |")

    # --- Table 3: Stateless bloat & CIOH solved via CoinJoin Witness Aggregation
    md.append("\n### Table 3 - Multi-Party PQ CoinJoin + Recursive STARK Witness Aggregation (100 KB proof, d = 1/4)\n")
    md.append("| Setup | Unaggregated 1-in-1-out | N=10 Batch | N=25 Batch | N=50 Batch | N=100 Batch | N=50 Dust @150 |")
    md.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: |")
    cj_schemes = [
        ("ML-DSA-44 single-sig (raw pk in leaf)", single_leaf_witness(*ML_DSA_44), 1_350),
        ("SLH-DSA-128s single-sig (32B pk in leaf)", single_leaf_witness(*SLH_DSA_128S), 70),
        ("ML-DSA-44 2-of-3 (raw 3x1312B pk in leaf)", multisig_leaf_witness([2_420, 2_420], 1_312), 4_000),
        ("ML-DSA-44 2-of-3 (32B pk-hash; pk in STARK)", multisig_leaf_witness([2_420, 2_420], 1_312), 140),
        ("SLH-DSA-128s 2-of-3 (32B pk in leaf)", multisig_leaf_witness([7_856, 7_856], 32), 140),
    ]
    results["coinjoin_aggregation"] = {}
    for name, raw_wit, aux_B in cj_schemes:
        unagg = coinjoin_per_user_vsize(1, raw_wit, None)
        b = {n: coinjoin_per_user_vsize(n, raw_wit, 100_000, aux_B) for n in [10, 25, 50, 100]}
        d50 = dust_btc(b[50], 150)
        results["coinjoin_aggregation"][name] = {
            "unagg_vB": round(unagg, 1),
            "batch_vB": {str(n): round(v, 1) for n, v in b.items()},
            "n50_dust10_150": round(d50, 6),
        }
        md.append(f"| {name} | {unagg:,.0f} vB | {b[10]:,.0f} vB | {b[25]:,.0f} vB | "
                  f"**{b[50]:,.0f} vB** | **{b[100]:,.0f} vB** | **{fmt_btc(d50)} BTC** |")

    # Also add Roasbeef 1.7 MB zk-STARK seed rescue recursive aggregation row:
    md.append("\n### Table 4 - Recursive Aggregation of zk-STARK BIP-32/86 Seed-Rescue Proofs (~1.7 MB outer proof)\n")
    md.append("| Batch Size (Dormant Retail Claims) | Amortized vsize / User | Rescue Fee @50 sat/vB | Rescue Fee @150 sat/vB | 10% Dust Threshold @150 |")
    md.append("| ---: | ---: | ---: | ---: | ---: |")
    results["stark_rescue_batching"] = {}
    for n_cl in [1, 10, 50, 200, 1_000]:
        vb_u = stark_rescue_per_user_vsize(n_cl)
        f50 = vb_u * 50 / SATS_PER_BTC
        f150 = vb_u * 150 / SATS_PER_BTC
        d150 = dust_btc(vb_u, 150)
        results["stark_rescue_batching"][str(n_cl)] = {
            "vsize_per_user": round(vb_u, 1), "fee_150_btc": round(f150, 6), "dust10_150_btc": round(d150, 6)
        }
        md.append(f"| {n_cl:,} | {vb_u:,.1f} vB | {fmt_btc(f50)} BTC | {fmt_btc(f150)} BTC | {fmt_btc(d150)} BTC |")

    # --- Table 5: Shared P2MR Output Trees (Timeout-Tree / Ark) --------------
    md.append("\n### Table 5 - Shared P2MR Output Trees (Timeout-Tree / Ark-style Pool) for < 0.01 BTC Retail UTXOs\n")
    md.append("| Scheme | Pool Size K | Cooperative Refresh / User | Coordinated Mass-Exit / User | Worst-Case Solo Unilateral Exit |")
    md.append("| :--- | ---: | ---: | ---: | ---: |")
    results["shared_trees"] = {}
    for s_name, (sig_b, pk_b) in [("SHRINCS BIP (q=1)", SHRINCS_BIP_STATEFUL),
                                  ("ML-DSA-44", ML_DSA_44),
                                  ("SLH-DSA-128s", SLH_DSA_128S)]:
        results["shared_trees"][s_name] = {}
        for k in [8, 32, 128]:
            tm = shared_tree_metrics(k, sig_b, pk_b)
            results["shared_trees"][s_name][str(k)] = tm
            md.append(f"| {s_name} | {k} | **{tm['coop_refresh_vB_per_user']} vB** | "
                      f"{tm['mass_exit_vB_per_user']:,.0f} vB | {tm['solo_unilateral_exit_vB']:,} vB |")

    text = "\n".join(md)
    print(text)
    with open(os.path.join(HERE, "pq_mitigations_results.json"), "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2)
    with open(os.path.join(HERE, "pq_mitigations_tables.md"), "w", encoding="utf-8") as fh:
        fh.write(text + "\n")

    plot(results)


def plot(results: Dict[str, object]):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("\n[matplotlib not installed - chart skipped]")
        return

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14.2, 5.8), dpi=160)

    # Panel A: 2-of-3 Inheritance Seed-Restore (Naive vs Dedicated CSV Leaf)
    li = results["leaf_isolation"]
    labels = [
        "SHRINCS BIP (1-of-1)",
        "SHRINCS BIP (2-of-3, 1 heir)",
        "SHRINCS BIP (2-of-3, 2 heirs)",
        "Falcon-512 (2-of-3, stateless)",
        "ML-DSA-44 (2-of-3, stateless)",
        "SLH-DSA-128s (2-of-3, stateless)",
    ]
    keys = [
        "SHRINCS BIP (1-of-1)",
        "SHRINCS BIP (2-of-3, 1 heir from seed)",
        "SHRINCS BIP (2-of-3, both heirs from seed)",
        "Falcon-512 (2-of-3, stateless)",
        "ML-DSA-44 (2-of-3, stateless)",
        "SLH-DSA-128s (2-of-3, stateless)",
    ]
    naive_vals = [li[k]["naive_dust10_150"] for k in keys]
    mit_vals = [li[k]["mitigated_dust10_150"] for k in keys]

    y = list(range(len(labels)))
    h = 0.36
    ax1.barh([i - h / 2 for i in y], naive_vals, height=h, color="#dc2626", alpha=0.85, label="Naive seed restore")
    ax1.barh([i + h / 2 for i in y], mit_vals, height=h, color="#059669", alpha=0.9, label="Dedicated CSV recovery leaf")
    ax1.set_yticks(y)
    ax1.set_yticklabels(labels, fontsize=8)
    ax1.invert_yaxis()
    ax1.set_xlim(0, max(naive_vals) * 1.20)
    ax1.axvline(0.01, color="#1d4ed8", ls="--", lw=1.2, label="0.01 BTC threshold")
    for i, (nv, mv) in enumerate(zip(naive_vals, mit_vals)):
        ax1.text(nv, i - h / 2, f" {nv:.4f}", va="center", fontsize=7, color="#991b1b")
        ax1.text(mv, i + h / 2, f" {mv:.4f}", va="center", fontsize=7, color="#065f46", fontweight="bold")
    ax1.set_xlabel("10% fee-dust UTXO threshold (BTC) @ 150 sat/vB", fontsize=9)
    ax1.set_title("A. Leaf Isolation rescues SHRINCS, not stateless schemes", fontsize=10, fontweight="bold")
    ax1.legend(fontsize=7.8, loc="upper right")

    # Panel B: Stateless 2-of-3 rescued via CoinJoin + Recursive STARK Aggregation
    ns = list(range(1, 101))
    s_mldsa = multisig_leaf_witness([2_420, 2_420], 1_312)
    s_slh = multisig_leaf_witness([7_856, 7_856], 32)
    ax2.plot(ns, [dust_btc(coinjoin_per_user_vsize(n, s_slh, 100_000, 140), 150) for n in ns],
             color="#7c3aed", lw=2, label="SLH-DSA-128s 2-of-3 + 100KB STARK (32B pk)")
    ax2.plot(ns, [dust_btc(coinjoin_per_user_vsize(n, s_mldsa, 100_000, 4_000), 150) for n in ns],
             color="#dc2626", lw=2, label="ML-DSA-44 2-of-3 + STARK (raw 1,312B pk floor!)")
    ax2.plot(ns, [dust_btc(coinjoin_per_user_vsize(n, s_mldsa, 100_000, 140), 150) for n in ns],
             color="#0284c7", lw=2, ls="--", label="ML-DSA-44 2-of-3 + STARK (32B pk-hash)")
    ax2.axhline(dust_btc(vsize_1in_2out(s_slh), 150), color="#7c3aed", ls=":", lw=1.0, label="SLH-DSA-128s unagg. (0.0615 BTC)")
    ax2.axhline(dust_btc(vsize_1in_2out(s_mldsa), 150), color="#dc2626", ls=":", lw=1.0, label="ML-DSA-44 unagg. (0.0352 BTC)")
    ax2.axhline(0.01, color="#059669", ls="--", lw=1.3, label="0.01 BTC retail dust target")
    ax2.set_yscale("log")
    ax2.set_xlim(1, 100)
    ax2.set_ylim(0.004, 0.15)
    ax2.set_xlabel("Participants N in collaborative P2MR CoinJoin", fontsize=9)
    ax2.set_ylabel("Per-user 10% fee-dust @ 150 sat/vB (BTC, log)", fontsize=9)
    ax2.set_title("B. Aggregation & the lattice pubkey-in-script floor", fontsize=10, fontweight="bold")
    ax2.legend(fontsize=7.1, loc="upper right")
    ax2.grid(True, ls=":", alpha=0.5)

    plt.tight_layout()
    path = os.path.join(HERE, "pq_mitigations_comparison.png")
    plt.savefig(path)
    print(f"\nSaved chart to {path}")


if __name__ == "__main__":
    main()
