# MXD-CONS-01: Validator Consensus Signatures

| Field | Value |
|---|---|
| **Status** | Draft |
| **Version** | 1.5.0 |
| **Created** | 2026-05-06 |
| **Updated** | 2026-12-03 |
| **Author(s)** | MXD Project |
| **Requires** | MXD-01, MXD-03 |

## 1. Abstract

This document defines the canonical bytes that a validator signs on the consensus layer of the MXD protocol. Three distinct signed-object types are governed by this spec:

1. **Validation chain signatures** — per-validator signatures that accumulate on a block as it propagates through the rapid table, forming a cumulative, ordering-committed chain that prevents reordering, splicing, and substitution.
2. **Validator join / exit requests** — the signed bytes a node produces to announce membership transitions in the rapid table.
3. **Genesis announce** — the signed bytes a node produces during the genesis-coordination phase to commit its identity into the genesis block's membership set.

All three use distinct domain tags from the MXD-00 Domain-Tag Registry (`"MXD-CONS-1\0"` for validation chain and genesis, `"MXD-VAL-V1\0"` for join/exit), preventing cross-context replay between them and against the wallet-layer (`"MXD-TX-V1\0"`), bridge-layer (`"MXD-BRG-V1\0"`), and P2P-layer (`"MXD-P2P-V1\0"`) signed objects.

## 2. Terminology

| Term | Meaning |
|---|---|
| `block_hash` | The 64-byte SHA-512 hash of the block header (excluding the validation_chain itself, the validator_signatures field, and the total_supply field). From block-protocol v11 the hashed header also includes `proposer_id` (MXD-00 block-version registry, row 11), so two proposals with identical content from different proposers are distinct blocks. From block-protocol v12 it also includes `height` and `membership_root`, a root over the JOIN/EVICT entries (§3.6). |
| `chain_position` | The 0-based index of a signature within a block's `validation_chain` array. |
| `chain_hash` | A cumulative cryptographic commitment over all prior signatures in a validation chain. Defined in §3.1. |
| `addr32` | The 32-byte MXD-01 address of the signing validator. |
| `algo_id` | MXD-01 §3 algorithm identifier (`0x01` Ed25519 or `0x02` Dilithium5). |

## 3. Validation chain signatures

A validation chain is the ordered list `validation_chain[0..N-1]` of `mxd_validator_signature_t` records attached to each block, where each entry contains the validator's identity, signature, and metadata. As a block circulates through the rapid table, validators append signatures one at a time; the order of accumulation is committed cryptographically through `chain_hash` so that a block reaching a peer without its full chain cannot be silently rewritten.

### 3.1 `chain_hash` construction

`chain_hash` is computed iteratively per position:

```
chain_hash_0 = SHA-512(block_hash)

chain_hash_N = SHA-512(chain_hash_{N-1} ‖ validation_chain[N-1].signature_bytes)
                                                                        for N >= 1
```

Where `validation_chain[N-1].signature_bytes` is the raw signature output of the validator at position `N-1` (no length prefix; the signature size is implied by the signing validator's `algo_id` per MXD-03 §5).

This construction means the signer at `chain_position = K` commits, through their signed `chain_hash_K`, to the exact ordered sequence of all signatures at positions `0..K-1`. A reorder, omission, or substitution of any prior signature changes `chain_hash_K`, invalidating every signature from position K onward.

Position 0 (the proposer's own signature) commits only to the block hash; it is the seed of the chain.

### 3.2 Signed bytes per position

For each `chain_position = K`, the validator at that position signs the following 147 bytes:

```
signed_bytes :=

  domain_tag        "MXD-CONS-1\0"   11 bytes
  block_hash        [u8; 64]         64 bytes
  chain_hash_K      [u8; 64]         64 bytes
  timestamp_be      u64 BE            8 bytes  (mxd_htonll of the signature's timestamp_ms)

  total                             147 bytes
```

The domain tag bytes are exactly:

```
4D 58 44 2D 43 4F 4E 53 2D 31 00
```

The signature is produced by MXD-03's `Ed25519_Sign` or `ML-DSA-87_Sign` primitive over the 147-byte `signed_bytes`. There is no pre-hash.

### 3.3 Verification rules

A node verifying a block's validation chain MUST:

1. **Structural invariants.** For every position K:
   - `validation_chain[K].chain_position == K` (sequential, no gaps, no duplicates).
   - For K >= 1, `validation_chain[K].timestamp >= validation_chain[K-1].timestamp` (monotonically non-decreasing).
   - `validation_chain[K].validator_id` is unique within the chain (no validator signs twice).
2. **Cryptographic verification.** For every position K:
   - Recompute `chain_hash_K` per §3.1 from `block_hash` and `validation_chain[0..K-1].signature_bytes`.
   - Reconstruct `signed_bytes` per §3.2.
   - Look up the validator's registered public key by `validator_id` in the on-chain validator set.
   - Verify the signature with MXD-03's `verify_mxd(algo_id, pubkey, msg = signed_bytes, sig = validation_chain[K].signature)`.
   - Reject the block on any verification failure.

### 3.4 Storage-path crypto verification rule

**Every block stored on disk MUST have all signatures in its validation chain cryptographically verified per §3.3 before the block is committed to RocksDB.**

Pre-v7 the storage path checked only the structural invariants of §3.3.1 (sequential chain_position, monotonic timestamps, validator uniqueness). A block delivered through a path that bypassed the signature-by-signature P2P ingest (e.g., bulk sync, validation-chain relay, locally-proposed blocks at storage time) could be persisted with structurally-valid but cryptographically-forged signatures. v7 closes this gap: `mxd_verify_validation_chain_integrity` now invokes the full `mxd_verify_validation_chain` (§3.3) on every storage path, not just on the structural invariants.

The performance cost is bounded: each block carries at most one signature per rapid-table member (typically 5–10 in mainnet/testnet), and the `chain_hash` recomputation is `O(N²)` in the chain length but with `N ≤ 10` and SHA-512 throughput, it is negligible at the block-store cadence (one block per ~5 seconds).

### 3.5 Signer admission and deterministic skip (protocol v11)

**Canonical signing order.** For a block at height `H` with proposer `P`: position 0 is `P`; positions `1..N-1` are the validators of the committed `validator_scores` of block `H-1`, ranked exactly as for proposer selection (`chain_score` descending, address ascending), with `P` removed and the remaining list rotated left by `H mod (N-1)`. Genesis (`H = 0`) has no committed predecessor and uses the live membership instead.

**Pre-v11 rule.** The signer at position `K` had to be the validator at canonical position `K`. A validator that is offline (or being restarted, or whose identity has just been rotated) therefore stalls the chain of every block at its position, below quorum, on every node — observed on mainnet in October 2026 (blocks 30, 33, 34, 36, 38, 39, 43, 47). Nothing in the protocol let the remaining validators continue.

**v11 rule.** Let `R_1` be the canonical order (positions `≥ 1`). For `K ≥ 2`, `R_K` is derived from `R_{K-1}` by removing the signer at position `K-1` and moving the `j_{K-1}` validators that were ahead of it in `R_{K-1}` (the ones it was admitted ahead of) to the end of the list, in their order. For `K ≥ 1` the signer at position `K`:

1. MUST be `R_K[j]` for some `j ≥ 0`; `j` is the signer's *rank* (the number of validators ahead of it in `R_K`).
2. If `j > 0`, MUST carry `validation_chain[K].timestamp ≥ validation_chain[K-1].timestamp + j · SKIP_MS`, with `SKIP_MS = 10 000` (`MXD_SIGN_SKIP_MS`). Rank 0 carries no extra constraint beyond §3.3.
3. Position 0 MUST be the proposer `P`.

The rule is evaluated from the chain content and the committed order alone; it does not depend on any node's clock, so every node reaches the same verdict (§3.3 keeps the ±60 s liveness window on live admission). A validator that has already signed, or that is not in the canonical set, is rejected at any position.

**Signer behaviour (normative for the reference implementation).** A validator of rank 0 signs as soon as it holds the block and the chain prefix. A validator of rank `j > 0` waits until `validation_chain[K-1].timestamp + j · SKIP_MS` has elapsed on its own clock and no signature for position `K` has arrived, then signs with its current timestamp (which satisfies rule 2 by construction); it re-checks the tip at least once a second while waiting. A validator that was passed over moves behind every validator that has not been passed over; it can still sign later (rank `j`, with the corresponding wait), but an absent validator costs one `SKIP_MS` slot per block, not one per position.

**Properties.** With `N` validators and `f` of them offline, the chain reaches `N - f` signatures after at most `10 s` per offline validator (`f · SKIP_MS` in total), so quorum (`⌈2N/3⌉`) is reached whenever `f ≤ N - ⌈2N/3⌉` (one offline validator out of five). Two live validators can still race for a position when the lower-ranked signature is delayed in flight by more than `SKIP_MS`; the resulting chains for one block MUST converge: a node holding signer `X` at position `K` that receives a valid signature by `Y` for the same position, with `rank(Y) < rank(X)` on the shared prefix `0..K-1`, replaces `X` by `Y` and discards its positions `> K` (the displaced validators sign again on the adopted chain); a competing signature of equal or higher rank is ignored. The rule applies to single gossiped signatures and to whole chains received during catch-up, so every node ends on the chain whose signer at the first differing position has the lowest rank. The proposer-side "skip" timer of v5 (`MXD_VALIDATOR_SIGN_TIMEOUT_MS`) only affected what the proposer waited for and is superseded by this rule.

### 3.6 Block acceptance (protocol v12)

Up to v11 the rules of §3.3–§3.5 were applied when a *signature* was admitted. A *block* was applied to the state as soon as its hash matched, and its validation chain was checked afterwards, if at all. From v12, for every block at or above the v12 activation height of the network (MXD-00 block-version registry, row 12), the rules below decide whether the block is valid. They are evaluated before any state is touched, on every path a block can arrive by (unsolicited, sync, fork candidate, re-store with more signatures, the proposer's own block), and a block that fails any of them is rejected, not logged.

Let `B` be the block, `H` its height, and `P` its **parent**: the block whose hash is `B.prev_block_hash`, read by hash. `P` is not "the block the height index holds at `H-1`"; for a block on another branch the two differ.

1. **Version.** `B.version` MUST be the version required at `H` on the network.
2. **Identity.** `B.block_hash` MUST be the hash of the header (v12 preimage below). `merkle_root`, `contracts_state_root` and `validator_scores_root` MUST equal the values recomputed from the transactions and the `validator_scores` entries `B` carries. Every transaction entry of `B` MUST be the exact encoding of a transaction whose identifier is the hash of its content, and no entry may appear twice. Both conditions hold for every block the transaction rules accept; they are checked with the roots so that a body is judged before the block is kept in any form, independently of the root construction below.
3. **Parent.** `P` MUST be stored and `P.height` MUST be `H - 1`. A block whose parent is not known is not evaluated; it is never accepted without it. When `P` is below the v12 activation height (the parent of the first v12 block), the copy of `P` a node holds MUST hash to `B.prev_block_hash` and its roots MUST match its content, because its `validator_scores` are the order `B` is judged against; a node whose copy does not cannot evaluate `B` and must fetch `P` again.
4. **Committed order.** The committed order of `B` is the ranking of `P.validator_scores` (`chain_score` descending, address ascending; §3.5). If `P` commits no scores, `B` is invalid. `B` MUST itself commit an order for its children: a block whose `validator_scores` yield no ranking is invalid, since nothing valid could follow it.
5. **Proposer.** With `n` the size of that order, `B.proposer_id` MUST be `order[(H mod n + r) mod n]` for some `r` in `0..9` (the primary and its `MXD_MAX_FALLBACK_RETRIES` fallbacks).
6. **Signatures.** `B` MUST carry at least one signature. `validation_chain[i].chain_position` MUST be `i`. Position 0 MUST be signed by `B.proposer_id`. Every signer MUST belong to the committed order, no signer may appear twice, and positions `K ≥ 1` MUST satisfy the rank rule of §3.5 computed against the order `P` commits.
7. **Cryptographic validity.** Every signature MUST verify over the bytes of §3.2 with the public key whose derived address (MXD-01) is the signer's `validator_id`, under that key's algorithm. One signature that does not verify invalidates the block.
8. **Entries.** Every JOIN and EVICT entry MUST carry a valid signature of its author over its canonical bytes and an address derived from the public key it presents (§4.2 steps 1–3, including the v10 rule for JOIN). A verifier SHOULD check these signatures after rules 3–7, so that the expensive verifications are spent only on blocks from a proposer of the committed order.
9. **Time.** `B.timestamp` MUST NOT be earlier than `P.timestamp`.
10. **Admission.** On a network whose validator admission is restricted (§4.3), every JOIN entry of `B` MUST be for an address on the admission list at `H`, and every EVICT entry MUST have an evictor that belongs to the committed order of rule 4 and a target that is either the evictor itself or an address not on the admission list at `H`.

What the rules deliberately leave out:

- **No clock.** Nothing above compares a timestamp with the local time. The ±60 s window of §3.3 remains a condition for admitting a single gossiped signature, not for the validity of a block.
- **No monotonic signature timestamps.** Two honest validators whose clocks differ by a second produce a chain whose timestamps decrease; only the skip windows of §3.5 constrain them.
- **No quorum.** A block is valid with the proposer's signature alone, as before. Quorum keeps deciding between two blocks of the same height (MXD-CONS-02 §3).

**v12 `block_hash` preimage.** For `version ≥ 12` the hashed header is

```
version(4) ‖ prev_block_hash(64) ‖ merkle_root(64) ‖ contracts_state_root(64) ‖
validator_scores_root(64) ‖ next_proposer(32) ‖ proposer_id(32) ‖
height(4, big-endian) ‖ membership_root(64) ‖
timestamp(8) ‖ difficulty(4) ‖ nonce(8)
```

with

```
membership_root = SHA-512( "MXD-MEMB-V1\0" ‖ n_join(4) ‖ JOIN entries ‖ n_evict(4) ‖ EVICT entries )
```

Each JOIN entry is `node_address(32) ‖ timestamp(8) ‖ algo_id(1) ‖ pubkey_len(2) ‖ pubkey ‖ sig_len(2) ‖ signature`; each EVICT entry is `target(32) ‖ evictor(32) ‖ timestamp(8) ‖ algo_id(1) ‖ pubkey_len(2) ‖ pubkey ‖ sig_len(2) ‖ signature`; integers are big-endian and entries appear in block order. An empty set is hashed the same way (two zero counts). No field is added to the block: the root is computed, and the wire format is that of v11.

**v12 `merkle_root`.** For `version ≥ 12` the transaction root is

```
leaf_i      = SHA-512( 0x00 ‖ transaction_i )
node        = SHA-512( 0x01 ‖ left ‖ right )          (an odd node is paired with itself)
merkle_root = SHA-512( "MXD-TXROOT-V1 " ‖ count(4, big-endian) ‖ top )
```

where `top` is the top of the tree, the only leaf when the block carries one transaction, and 64 zero bytes when it carries none. Up to v11 a transaction and an inner node were hashed alike and the number of transactions was not committed, so a list with two transactions folded into one 128-byte entry, or with its tail repeated, had the root, and therefore the block hash and the signatures, of the real one. Blocks produced up to v11 keep that construction; `contracts_state_root` is unchanged.

Before v12 neither the height nor the JOIN/EVICT entries were covered by the hash, and the validators sign only the hash. A JOIN entry is signed by the joining identity and an EVICT entry by its evictor, so an entry could be attached to a block after its validators had signed it. Binding the entries makes the validator set a block changes part of what its validators sign.

**Determinism.** Rules 1–10 are functions of the bytes of `B`, the bytes of `P`, the keys the chain records and, for rule 10, the admission list every node of the network carries. They do not read the local clock, the live validator table, the mempool or the node configuration: two nodes that hold `P` reach the same verdict on `B`.

**Signer behaviour.** A validator signs a v12 block only if it is the block its own chain holds at that height, that is, one that passed these rules and the application rules of MXD-CONS-02 §4.4 on that node. A block kept only under its hash (a fork candidate that lost) is not signed.

## 4. Validator join / exit signatures

When a node requests admission to (or voluntary departure from) the rapid table, it produces a signed request. The signed bytes are:

```
signed_bytes :=

  domain_tag        "MXD-VAL-V1\0"   11 bytes
  op_type           u8                1 byte   (0x00 = JOIN, 0x01 = EXIT)
  addr32            [u8; 32]         32 bytes  (the requester's MXD-01 addr32)
  timestamp_be      u64 BE            8 bytes  (mxd_htonll of milliseconds since the Unix epoch)

  total                              52 bytes
```

The domain tag bytes are exactly:

```
4D 58 44 2D 56 41 4C 2D 56 31 00
```

### 4.1 `op_type` rationale

`op_type` distinguishes JOIN from EXIT in the signed bytes themselves. Without it, an EXIT signature captured from one validator at time T could be replayed as a JOIN signature against the same validator at the same T — both actions are addr32+timestamp tuples, and the request structures share the layout. With `op_type` in the signed bytes, the cross-action replay is cryptographically prevented: a JOIN signature has a `0x00` byte at offset 11; an EXIT signature has a `0x01`. They are not interchangeable.

The `op_type` byte is in the signed bytes only — it does not need to appear on the wire because the receiving handler already knows from the message type which action it is processing; the signed-bytes inclusion is purely a defense against future protocol shapes that might unify JOIN and EXIT into one wire-level submission.

### 4.2 Verification

A node verifying an incoming JOIN or EXIT request MUST:

1. Reconstruct the 52-byte `signed_bytes` from the on-the-wire `addr32`, `timestamp`, and the message type (JOIN → `op_type=0x00`, EXIT → `op_type=0x01`).
2. Verify the signature with MXD-03's `verify_mxd(algo_id, pubkey, msg = signed_bytes, sig = request.signature)` where `pubkey` is the public key carried in the request body.
3. Confirm `addr32 == SHA-512(algo_id ‖ pubkey)[0..31]` per MXD-01 §4. The request asserts an identity; the public key + algo_id presented MUST hash to that identity.
4. Apply additional admission rules (stake, rate limit, etc.) per the validator-management policy. Those rules are out of scope for this spec, with one consensus-level exception: **from protocol v10, a JOIN is valid only if `algo_id = 0x02` (Dilithium5 / ML-DSA-87)**. A v10 block that embeds an Ed25519 JOIN entry MUST be rejected by every verifier before signature verification. The genesis block (height 0) is exempt. Existing members are not affected by v10; the rule governs admission only. From protocol v12, on a network with an admission list, §4.3 applies as well.

From protocol v9, the committed `validator_scores` carried by each block (the canonical source of the proposer rotation and of the validation-chain signing order) drop every validator evicted on-chain, so evicted identities no longer occupy proposer or signing slots.

### 4.3 Admission list (protocol v12, foundational phase)

Up to v11 the only consensus-level conditions on a JOIN entry were the signature of the joining identity and, from v10, its algorithm. The stake threshold was checked by the proposer that included the entry and by no one else, it is a fraction of the total supply, and the balance behind it is not locked. From v12 a network MAY restrict validator admission to an **admission list**: a table carried by the release, per network, whose rows are `(addr32, from_height, until_height)`. An address is *listed at height `H`* when one of its rows has `from_height ≤ H < until_height`; a row may have no `until_height`.

Where admission is restricted, from the v12 activation height of the network:

1. A JOIN entry is valid only for an address listed at the height of the block that carries it.
2. An EVICT entry is valid only if its evictor belongs to the committed order of the block's parent (§3.6 rule 4) and its target is the evictor itself or an address not listed at that height. A listed validator leaves the set only by signing its own EVICT.
3. The balance of a validator is not part of either rule. A node MAY keep the stake threshold as a condition for relaying a request or for including an entry in a block it proposes.

| Network | Admission |
|---|---|
| Mainnet | Restricted from the v12 activation height. The list names the validators of the foundational phase. |
| Testnet | Not restricted. |
| Devnet | Not restricted, unless its nodes are started with a list. |

Adding a validator is a new row whose `from_height` is in the future; retiring one is setting the `until_height` of its row. Either change ships in a release that every validator runs before that height. Rows that already governed a block are not edited afterwards: they are what makes the JOIN entries of the stored chain valid. There is no in-consensus way to remove a listed validator that does not cooperate; the deterministic skip of §3.5 keeps the chain live without it, and a release retires its row.

A node SHOULD NOT relay a JOIN or EVICT request that rule 1 or 2 would refuse in the next block, and a proposer MUST NOT include one: its block would be invalid.

The rules constrain the entries a block may carry. They do not make the `validator_scores` a block commits a verified function of those entries; that is outside v12.

The foundational phase ends with a later protocol version that replaces the list with another admission mechanism.

## 5. Genesis announce signatures

During genesis coordination, each prospective genesis validator broadcasts its identity and public key. Each announce message carries a signature over the following bytes:

```
signed_bytes :=

  domain_tag        "MXD-CONS-1\0"   11 bytes
  addr32            [u8; 32]         32 bytes  (the announcer's addr32)
  pubkey            [u8; N]           N bytes  (raw public key — 32 for Ed25519, 2592 for Dilithium5)
  timestamp_be      u64 BE            8 bytes  (mxd_htonll of milliseconds since the Unix epoch)

  total                       (51 + N) bytes
```

The same `"MXD-CONS-1\0"` domain tag as the validation chain is reused, but the field schema is distinct (an addr32 + pubkey + timestamp prefix without `block_hash`/`chain_hash`); the consumer MUST dispatch by message type (`MXD_MSG_GENESIS_ANNOUNCE` vs. validation-chain ingest) and reconstruct the appropriate field schema. Because both schemas have different total lengths (147 bytes for validation-chain entries; `51 + N` bytes for genesis announce — 83 bytes for Ed25519, 2643 bytes for Dilithium5), the disjoint-prefixes property of MXD-03 §7 holds even though the domain tag is shared: a captured signature cannot be replayed across the two schemas because the signed-byte lengths differ and the verifier reconstructs the schema from message context.

There is no length prefix on `pubkey` in the signed bytes. The verifier knows `pubkey_len` from the wire (which carries an explicit 2-byte big-endian `pubkey_length` field per the genesis-announce wire format) and reconstructs the signed bytes by copying that many bytes between the addr32 and the timestamp.

The wire format of the genesis-announce message itself is:

```
algo_id           u8                            1 byte
node_address      [u8; 32]                     32 bytes (addr32)
pubkey_length     u16 BE                        2 bytes
pubkey            [u8; pubkey_length]      variable
timestamp         u64 BE                        8 bytes
signature_length  u16 BE                        2 bytes
signature         [u8; signature_length]   variable
```

The wire format includes `algo_id` and `pubkey_length` so the receiver can dispatch the verify primitive and reconstruct the signed bytes; the signed bytes themselves do not include either (the addr32 already binds the algo_id transitively because addr32 = SHA-512(algo_id ‖ pubkey)[0..31]).

## 6. Test vectors

Test vectors will be provided as `MXD-CONS-01-test-vectors.json` in a follow-up Dispatch C work item. Vector classes:

- Validation chain: 1-signature chain (proposer only) — full hex of `block_hash`, `chain_hash_0`, `signed_bytes`, signature.
- Validation chain: 3-signature chain — full hex of every `chain_hash_K` and a verification trace per position.
- Validation chain negative: signature at position 1 mutated; validation MUST fail at position 1 and at every later position.
- Validation chain negative: signatures at positions 1 and 2 swapped (reorder); MUST fail because `chain_hash_1` and `chain_hash_2` no longer match the order they signed.
- Validator join: addr32 + Ed25519 pubkey, full hex of 52-byte signed_bytes.
- Validator exit: same payload structure with `op_type = 0x01`.
- Validator join/exit cross-replay negative: a JOIN signature presented as an EXIT request MUST fail verification.
- Genesis announce: Ed25519 (83-byte signed_bytes) and Dilithium5 (2643-byte signed_bytes) variants.

## 7. Security considerations

### 7.1 Validation chain ordering commitment

The cumulative `chain_hash` construction (§3.1) is the load-bearing defense against adversarial reordering. An attacker who controls a non-validator peer and observes the on-the-wire signature stream cannot construct a reordered chain that verifies — every signature past position 0 commits to an explicit `chain_hash_K` whose value depends on the exact sequence of all prior signatures' raw bytes. Reordering any prior signature breaks that commitment.

This is strictly stronger than the BFT-style "I sign the block hash" pattern, where signatures are independently valid and can be repackaged in any order. MXD's chain-hash pattern is closer in spirit to a Merkle prefix commitment but linearized; it suits a 5–10-validator rapid table where signature order carries semantic weight (latency-of-attestation is one of the validator-scoring inputs).

### 7.2 Storage-path verification

The §3.4 rule (every stored block has its full chain crypto-verified) is the closure for AUDIT_2026-05-05_v6.md concern 2. Pre-v7 the protocol relied on the assumption that all blocks reaching the storage path had been ingested signature-by-signature through the P2P pipeline that does verify each signature. That assumption was unsafe because bulk-sync, RSC relay, and proposer-side store paths all bypassed it. v7 makes verification a precondition of storage with no bypass.

### 7.3 Cross-context replay

The disjoint domain tags (`"MXD-CONS-1\0"`, `"MXD-VAL-V1\0"`, plus the wallet/bridge/P2P tags from MXD-00) prevent cross-context replay between every signed-object type defined in any current MXD spec. Within a domain, the schema fields (block_hash, chain_hash, addr32, op_type, timestamp) further disambiguate sub-uses, with the practical guarantee that a signature produced for one schema cannot satisfy a verifier that reconstructs a different schema.

### 7.4 Domain-tag overload (genesis vs. validation chain)

Both genesis announce and validation chain signatures use `"MXD-CONS-1\0"`. This is intentional: both are "consensus-layer commitments" in the protocol's semantic taxonomy. The field-schema disjointness (§5) is the operational defense — a verifier reconstructs the schema appropriate to the message context, and a captured signature for one schema fails to verify against a reconstruction of the other schema because the field offsets and total lengths do not align.

A future spec MAY introduce `"MXD-CONS-2\0"` to disambiguate further if the operational defense ever proves insufficient (e.g., if a future genesis-announce schema accidentally matched a future validation-chain length). At present, no such collision exists.

## 8. References

- **MXD-01**: Address Format. The addr32 and algo_id registries.
- **MXD-03**: Signing & Verification. The disjoint-domain rule of §7 and the length-validation regime of §6.
- **MXD-00**: Standards Index. The Domain-Tag Registry where `"MXD-CONS-1\0"` and `"MXD-VAL-V1\0"` are registered.
- **AUDIT_2026-05-05_v6.md** findings **L6-4** (validator join/exit op_type), **L6-5** (validation-chain and genesis announce domain tag), and **concern 2** (storage-path crypto verification).
- Reference implementation:
  - Validation chain construction: `src/blockchain/mxd_rsc.c` — `mxd_compute_chain_hash` (~line 601), `mxd_add_validator_signature_to_block` (~line 670), `mxd_verify_validation_chain_integrity` (~line 806).
  - Validation chain verification: `src/blockchain/mxd_blockchain_validation.c` — `mxd_verify_validation_chain` (~line 117).
  - Validator join/exit: `src/blockchain/mxd_validator_management.c` — JOIN sign block (~line 122), EXIT sign block (~line 206), JOIN verify block (~line 274).
  - Genesis announce: `src/blockchain/mxd_rsc.c` — `mxd_init_genesis_coordination` (~line 2354), `mxd_broadcast_genesis_announce` (~line 2391), `mxd_handle_genesis_announce` (~line 2460); also `src/mxd_genesis_handler.c`.

## 9. Change log

| Date | Version | Change |
|---|---|---|
| 2026-05-06 | 1.0.0 | Initial draft. Formalizes the v7 validation chain signed bytes, the validator join/exit signed bytes, the genesis announce signed bytes, and the storage-path crypto verification rule. Closes audit findings L6-4, L6-5, concern 2. |
| 2026-10-09 | 1.2.1 | v9: evicted validators are dropped from the committed `validator_scores`, hence from the proposer rotation and the signing order (§4.2 note). Found during the mainnet PQ validator rotation. |
| 2026-10-11 | 1.3.0 | v10: JOIN admission is Dilithium5-only from the activation height (§4.2 item 4). Mainnet validators are 100 % ML-DSA-87 since 2026-10-09. |
| 2026-11-04 | 1.4.0 | v11: §3.5 signer admission with deterministic skip (rank × 10 s), replacing the exact-position rule that stalled blocks below quorum whenever a validator was offline; `block_hash` binds `proposer_id` (§2). Found during the November 2026 mainnet review. |
| 2026-12-03 | 1.5.0 | v12: §3.6 block acceptance. A block is valid only if its version is the one its height requires, its proposer and every signer belong to the order its parent commits, the proposer signed position 0 and every signature verifies; the rules run on every ingest path and reject. `block_hash` binds `height` and `membership_root`. The committed order is read from the block's own parent. §4.3 admission list for the foundational phase (§3.6 rule 10): where a network carries one, a JOIN is valid only for a listed address and a listed validator leaves only by its own EVICT. Rule 2 requires every transaction entry to be a canonical transaction and none to repeat. The v12 `merkle_root` separates leaves from inner nodes and commits the number of transactions, so the root fixes the transaction list. |
