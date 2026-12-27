#ifndef MXD_BLOCKCHAIN_DB_H
#define MXD_BLOCKCHAIN_DB_H

#ifdef __cplusplus
extern "C" {
#endif

#include "mxd_blockchain.h"
#include <stdint.h>

int mxd_init_blockchain_db(const char *db_path);

int mxd_close_blockchain_db(void);

int mxd_store_block(const mxd_block_t *block);

int mxd_retrieve_block_by_height(uint32_t height, mxd_block_t *block);

int mxd_retrieve_block_by_hash(const uint8_t hash[64], mxd_block_t *block);

int mxd_get_blockchain_height(uint32_t *height);
int mxd_get_latest_stored_height(uint32_t *height);  // Highest block stored (may have gaps)

int mxd_store_signature(uint32_t height, const uint8_t validator_id[32], const uint8_t *signature, uint16_t signature_length);

int mxd_signature_exists(uint32_t height, const uint8_t validator_id[32], const uint8_t *signature, uint16_t signature_length);

int mxd_prune_expired_signatures(uint32_t current_height);

int mxd_get_signatures_by_height(uint32_t height, mxd_validator_signature_t **signatures, size_t *signature_count);

int mxd_get_signatures_by_validator(const uint8_t validator_id[32], mxd_validator_signature_t **signatures,
                                   uint32_t **heights, size_t *signature_count);

double mxd_calculate_block_latency_score(const mxd_block_t *block);

int mxd_flush_blockchain_db(void);

int mxd_compact_blockchain_db(void);

int mxd_store_validator_metadata(const uint8_t validator_id[32], uint8_t algo_id,
                                  const uint8_t *public_key, size_t pubkey_len);

int mxd_retrieve_validator_metadata(const uint8_t validator_id[32], uint8_t *out_algo_id,
                                     uint8_t *out_public_key, size_t out_capacity, size_t *out_len);

int mxd_load_all_validator_metadata(void);

const char *mxd_get_blockchain_db_path(void);
int mxd_broadcast_block(const mxd_block_t *block);

int mxd_deserialize_block_from_network(const uint8_t *data, size_t data_len, mxd_block_t *block);

int mxd_serialize_block_for_network(const mxd_block_t *block, uint8_t **data, size_t *data_len);

// Bytes each entry of a serialized block takes besides its variable-length
// key and signature.
#define MXD_BLOCK_SIGNATURE_ENTRY_OVERHEAD  47  // validator_id(32) timestamp(8) algo_id(1) sig_len(2) chain_position(4)
#define MXD_BLOCK_MEMBERSHIP_ENTRY_OVERHEAD 45  // node_address(32) timestamp(8) algo_id(1) pk_len(2) sig_len(2)
#define MXD_BLOCK_EVICTION_ENTRY_OVERHEAD   77  // target(32) evictor(32) timestamp(8) algo_id(1) pk_len(2) sig_len(2)
#define MXD_BLOCK_SCORE_ENTRY_SIZE          60  // address(32) stake(8) proposed(4) signed(4) latency(8) since_joined(4)
#define MXD_BLOCK_TRANSACTION_OVERHEAD       4  // length prefix of each transaction

// Number of bytes mxd_serialize_block_for_network produces for `block` as it
// is now. That serialization is what is stored, what is broadcast and what is
// served to a node that asks for the block. 0 for a NULL block.
size_t mxd_block_serialized_size(const mxd_block_t *block);

int mxd_block_exists_at_height(uint32_t height);

// 1 when `block` is the block the height index holds at block->height (part
// of this node's chain), 0 when it is only known by hash or not at all.
int mxd_block_is_canonical(const mxd_block_t *block);

// 1 when this node already holds a genesis block (the chain has started),
// 0 otherwise (including when the database is not open). Genesis coordination
// is only meaningful while this returns 0.
int mxd_genesis_block_stored(void);

int mxd_fill_block_gaps(uint32_t *gaps, uint32_t max_gaps, uint32_t *gap_count);

// Advance current_height through any contiguous blocks already in the DB.
// Call before sync to avoid re-requesting blocks we already have.
void mxd_advance_height_pointer(void);

// RISK-1 (A) equivocation vote book: atomically commit `height` to `block_hash`
// as this node's single vote there. Returns 0 if committed (or already ours —
// OK to sign), 1 if already committed to a DIFFERENT hash (equivocation — must
// NOT sign), -1 on storage error (fail-closed — must NOT sign). Persistent and
// never cleared by reorg, so an honest node can never sign two different blocks
// at the same height across reorg or restart.
int mxd_votebook_claim(uint32_t height, const uint8_t block_hash[64]);

// RISK-2 deep-fork recovery: roll the canonical chain back to `target_height`,
// demoting every block above it (reverse UTXO deltas, re-pool user txs, delete
// height keys) and setting current_height = target_height+1. The emptied heights
// are then re-filled by normal forward sync. Used to escape a losing minority
// fork deeper than MXD_MAX_REORG_DEPTH once the competing chain is known
// quorum-certified. Returns 0 on success (incl. no-op), -1 on error.
int mxd_rollback_to_height(uint32_t target_height);

// v11-C: walk the canonical chain from the tip down and point every height
// key at the real ancestor of the tip (a losing sibling could be left under
// the height key by the pre-v11 append path — mainnet node-2 h=35). Returns
// the number of heights rewritten, 0 when consistent, -1 on error. Call once
// at start-up before the rapid table is rebuilt from the chain.
int mxd_repair_height_index(void);

// Protocol v12: block records written through a state view, so a block and
// the state it produces are committed in one batch (see mxd_state_view.h).
//   mxd_db_view_put_block          the block under its hash key and, when
//                                  with_height_key is set, its height key
//   mxd_db_view_delete_height_key  take a height out of the index
//   mxd_db_view_commit_with_height add the block count to the view, commit
//                                  everything atomically and update the
//                                  in-memory height
struct mxd_state_view;
int mxd_db_view_put_block(struct mxd_state_view *view, const mxd_block_t *block, int with_height_key);
int mxd_db_view_delete_height_key(struct mxd_state_view *view, uint32_t height);
int mxd_db_view_commit_with_height(struct mxd_state_view *view, uint32_t new_count);

// Test hook: store a block without the parent-continuity check of
// mxd_store_block (to build the legacy inconsistent state the repair fixes).
int mxd_test_store_block_unconditional(const mxd_block_t *block);

#ifdef __cplusplus
}
#endif

#endif // MXD_BLOCKCHAIN_DB_H
