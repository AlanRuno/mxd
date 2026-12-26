#ifndef MXD_BLOCKCHAIN_H
#define MXD_BLOCKCHAIN_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stddef.h>
#include <stdint.h>
#include "mxd_types.h"

// MXD_SIGNATURE_MAX must accommodate ML-DSA-87 (FIPS 204) signatures (4627 bytes)
// for hybrid cryptography support (Ed25519 + ML-DSA-87). Updated Task 7.3 from 4595 (Round-3).
#define MXD_SIGNATURE_MAX 4627

typedef struct {
    uint8_t validator_id[32];   // v6: addr32 validator identity (was [20])
    uint64_t timestamp;
    uint8_t algo_id;
    uint16_t signature_length;
    uint8_t signature[MXD_SIGNATURE_MAX];
    uint32_t chain_position;
} mxd_validator_signature_t;

typedef struct {
    uint8_t node_address[32];   // v6: addr32 (was [20]). Block-embedded.
    uint64_t timestamp;
    uint8_t algo_id;
    uint16_t public_key_length;
    uint8_t public_key[2592];  // Max size for Dilithium5
    uint16_t signature_length;
    uint8_t signature[MXD_SIGNATURE_MAX];
} mxd_rapid_membership_entry_t;

// Block-embedded validator EVICTION entry (v8+). The evictor is an
// active validator that signed MXD-VAL-V1 EVICT canonical bytes
// (domain_tag(11) || op_type=0x02 || target_addr32(32) ||
// evictor_addr32(32) || timestamp_be(8) = 84 bytes) over a target
// whose on-chain balance has fallen below the §4.4 stake threshold.
// The evictor's pubkey + signature travel inline so apply-block
// nodes can authenticate without state lookup. See MXD-CONS-01
// v1.2.x (forthcoming) §4.x for the canonical bytes.
typedef struct {
    uint8_t target_addr[32];          // The validator being evicted
    uint8_t evictor_addr[32];         // The active validator that signed
    uint64_t timestamp;
    uint8_t evictor_algo_id;
    uint16_t evictor_public_key_length;
    uint8_t evictor_public_key[2592]; // Max size for Dilithium5
    uint16_t signature_length;
    uint8_t signature[MXD_SIGNATURE_MAX];
} mxd_rapid_eviction_entry_t;

// Transaction storage within block
typedef struct {
    uint8_t *data;
    size_t length;
} mxd_block_transaction_t;

// Per-validator cumulative scoring data embedded in blocks (v4+)
// v4-v5: 48 bytes per validator: address(20) + stake(8) + bp(4) + bs(4) + latency(8) + bsj(4)
// v6:    60 bytes per validator: address(32) + stake(8) + bp(4) + bs(4) + latency(8) + bsj(4)
typedef struct {
    uint8_t  validator_address[32];   // v6: addr32 (was [20])
    uint64_t stake_amount;            //  8 bytes - balance snapshot
    uint32_t blocks_proposed;         //  4 bytes - cumulative
    uint32_t blocks_signed;           //  4 bytes - cumulative
    uint64_t total_latency_ms;        //  8 bytes - cumulative signing latency
    uint32_t blocks_since_joined;     //  4 bytes - cumulative
} mxd_validator_score_entry_t;

typedef struct {
    uint32_t version;
    uint8_t prev_block_hash[64];
    uint8_t merkle_root[64];
    uint8_t contracts_state_root[64]; // SHA-512 of all contract states (v3+)
    uint64_t timestamp;           // Unix timestamp in seconds (was time_t)
    uint32_t difficulty;
    uint64_t nonce;
    uint8_t block_hash[64];
    uint8_t proposer_id[32];                 // v6: addr32 validator identity (was [20])
    uint32_t height;
    mxd_validator_signature_t *validation_chain;
    uint32_t validation_count;
    uint32_t validation_capacity;
    mxd_rapid_membership_entry_t *rapid_membership_entries;
    uint32_t rapid_membership_count;
    uint32_t rapid_membership_capacity;
    // v8+: peer-driven validator eviction entries (Phase 3 of permissionless
    // validator-management). Serialized only when block->version >= 8;
    // older blocks ignore this field on the wire.
    mxd_rapid_eviction_entry_t *rapid_eviction_entries;
    uint32_t rapid_eviction_count;
    uint32_t rapid_eviction_capacity;
    mxd_amount_t total_supply;   // Total supply in base units (was double)
    uint8_t validator_scores_root[64];            // SHA-512 of scoring data (v4+)
    mxd_validator_score_entry_t *validator_scores; // Per-validator cumulative scores (v4+)
    uint32_t validator_scores_count;
    uint32_t validator_scores_capacity;
    uint8_t next_proposer[32];              // v6: addr32 (was [20]). Proposer for the NEXT block.
    uint8_t transaction_set_frozen;
    mxd_block_transaction_t *transactions;
    uint32_t transaction_count;
    uint32_t transaction_capacity;
} mxd_block_t;

int mxd_init_block(mxd_block_t *block, const uint8_t prev_hash[64]);

int mxd_init_block_with_validation(mxd_block_t *block, const uint8_t prev_hash[64],
                                  const uint8_t proposer_id[32], uint32_t height);

int mxd_add_transaction(mxd_block_t *block, const uint8_t *transaction_data,
                        size_t transaction_length);

int mxd_add_validator_signature(mxd_block_t *block, const uint8_t validator_id[32],
                                uint64_t timestamp, uint8_t algo_id, const uint8_t *signature, uint16_t signature_length);

int mxd_validate_block(const mxd_block_t *block);

int mxd_verify_validation_chain(const mxd_block_t *block);

// SECURITY (3.2): timestamp-independent cryptographic verification of the
// validation chain. Unlike mxd_verify_validation_chain (which also enforces a
// ±60s signature-liveness window), this checks only cryptographic validity, so
// it can serve as a HARD gate before fork-choice/reorg on historical blocks
// without spurious clock-skew rejections. Returns 0 iff every counted
// signature verifies against its signer's registered public key.
int mxd_verify_validation_chain_crypto(const mxd_block_t *block);

int mxd_calculate_block_hash(const mxd_block_t *block, uint8_t hash[64]);

// CONSENSUS FIX (proposer-divergence): canonical proposer ordering for a height,
// derived from block(height-1)'s on-chain COMMITTED validator_scores (v4+) or
// membership (pre-v4). out_order is a flat buffer of at least
// max*MXD_ADDR32_LEN bytes (entry i at out_order + i*MXD_ADDR32_LEN); *out_count
// is set. Returns 0 on success. SINGLE source of proposer ordering — the
// proposer decision and acceptance must both use it so all nodes agree.
#define MXD_MAX_PROPOSER_ORDER 256
int mxd_compute_proposer_order(uint32_t height, uint8_t *out_order,
                               uint32_t max, uint32_t *out_count);

// v12: same ordering, taken from the validator_scores of an explicit parent
// block instead of "the block the height index holds at height-1". Fails when
// the parent commits no scores.
int mxd_compute_proposer_order_from_parent(const mxd_block_t *parent, uint8_t *out_order,
                                           uint32_t max, uint32_t *out_count);

// Merkle root over the transaction entries, as the proposer computes it when
// it freezes the block. Fails on an empty or missing entry.
int mxd_calculate_merkle_root(const mxd_block_t *block, uint8_t root[64]);

// v12: root over the JOIN/EVICT entries, bound into the block hash together
// with the height (MXD-CONS-01 §3.6).
int mxd_calculate_membership_root(const mxd_block_t *block, uint8_t root[64]);

// Recompute merkle_root, contracts_state_root (v3+) and validator_scores_root
// (v4+) from the block content and compare with the stored fields. Returns 0
// iff all of them match.
int mxd_verify_block_roots(const mxd_block_t *block);

int mxd_calculate_contracts_state_root(const mxd_block_t *block, uint8_t root[64]);

int mxd_calculate_validator_scores_root(const mxd_block_t *block, uint8_t root[64]);

int mxd_calculate_membership_digest(const mxd_block_t *block, uint8_t digest[64]);

int mxd_append_membership_entry(mxd_block_t *block, const uint8_t node_address[32],
                                uint8_t algo_id, const uint8_t *public_key, uint16_t public_key_length,
                                const uint8_t *signature, uint16_t signature_length,
                                uint64_t timestamp);

// v8+: append a peer-signed EVICT entry to the block. Verifies the signature
// against MXD-VAL-V1 EVICT canonical bytes (84 B) before storing. Returns -1
// on any verification or bounds failure. Caller MUST ensure block->version
// >= 8 and that the proposer-side validation rules (signer + target in
// rapid_table, target balance < threshold, grace period elapsed, floor not
// violated) have been checked.
int mxd_append_eviction_entry(mxd_block_t *block,
                              const uint8_t target_addr[32],
                              const uint8_t evictor_addr[32],
                              uint8_t evictor_algo_id,
                              const uint8_t *evictor_public_key,
                              uint16_t evictor_public_key_length,
                              const uint8_t *signature,
                              uint16_t signature_length,
                              uint64_t timestamp);

// SECURITY (consensus-ingest fix): re-verify every block-embedded JOIN
// (membership) and v8+ EVICT (eviction) entry's MXD-VAL-V1 signature and
// address-derivation on the RECEIVE path. The entries are excluded from the
// block hash and the validation-chain signs only block_hash, so without this
// a peer could staple forged validator-management entries onto a valid block.
// Returns 0 iff all entries authenticate; -1 if any is forged/malformed.
// Every block-ingest path MUST reject (not store/apply) the block on -1.
// NOTE: deterministic crypto/structural checks only — NOT the stake/admission
// checks, which depend on node-local state and would risk consensus divergence.
int mxd_verify_block_validator_entries(const mxd_block_t *block);

int mxd_block_has_membership_quorum(const mxd_block_t *block, size_t rapid_table_size);

int mxd_block_is_presigned(const mxd_block_t *block);

int mxd_block_is_ready(const mxd_block_t *block, size_t rapid_table_size);

int mxd_block_is_finalized(const mxd_block_t *block);

int mxd_freeze_transaction_set(mxd_block_t *block);

mxd_amount_t mxd_calculate_total_tip_from_frozen_set(const mxd_block_t *block);

int mxd_block_has_quorum(const mxd_block_t *block);

int mxd_block_has_min_signatures(const mxd_block_t *block);

int mxd_resolve_fork(const mxd_block_t *block1, const mxd_block_t *block2);

double mxd_calculate_latency_score(const mxd_block_t *block);  // Returns score, not amount

void mxd_free_validation_chain(mxd_block_t *block);

void mxd_free_block(mxd_block_t *block);

#ifdef __cplusplus
}
#endif

#endif // MXD_BLOCKCHAIN_H
