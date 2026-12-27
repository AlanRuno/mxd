#ifndef MXD_BLOCK_PROPOSER_H
#define MXD_BLOCK_PROPOSER_H

#ifdef __cplusplus
extern "C" {
#endif

#include "mxd_blockchain.h"
#include "mxd_p2p.h"
#include "mxd_transaction.h"
#include <stddef.h>
#include <stdint.h>

// A block travels between nodes as one message: when its proposer broadcasts
// it and when a node that is catching up asks for it. Nothing larger than
// MXD_MAX_MESSAGE_SIZE can be sent, so a larger block could be stored by its
// proposer and by nobody else. A proposer therefore never builds one.
#define MXD_MAX_BLOCK_BYTES MXD_MAX_MESSAGE_SIZE

// Part of a block that mempool transactions never use. It holds what the block
// gains after its transactions are chosen (a score entry and a signature per
// validator) and leaves the rest to the entries the protocol itself places in
// a block: bridge mints and validator JOIN and EVICT entries.
#define MXD_BLOCK_PROTOCOL_HEADROOM (MXD_MAX_BLOCK_BYTES / 4)

// Block proposer configuration
#define MXD_BLOCK_CLOSE_TIMEOUT_MS 2000      // 2 seconds (smaller blocks propagate faster via gossip)
// Bumped 10000→30000 after v7 testnet cutover (2026-05-06) produced a
// h=1 fork: primary's block didn't reach testnet-3 within 10s, testnet-3's
// fallback fired and produced a competing block at the same height. 30s
// is conservative for 5 GCP nodes in the same zone; revisit for WAN deploy.
// See AUDIT_2026-05-07_v7_pre_mainnet.md F7-6.
#define MXD_PROPOSER_TIMEOUT_MS 30000        // 30 seconds per proposer slot
#define MXD_MAX_FALLBACK_RETRIES 9           // Max 9 fallback proposers (10 total chances per height)
#define MXD_VALIDATOR_SIGN_TIMEOUT_MS 10000  // 10 seconds per validator before skip (mainnet: sparse blocks need longer window)

// Block proposer state
typedef struct {
    mxd_block_t* current_block;
    uint64_t block_start_time;
    uint8_t is_proposing;
    uint8_t proposer_id[32];            // v6: addr32 (was [20])
} mxd_block_proposer_t;

// Per-height timeout tracking
typedef struct {
    uint32_t height;                    // Height waiting for
    uint64_t wait_start_time;           // When we started waiting (ms)
    uint32_t retry_count;               // Number of fallback attempts
    uint8_t expected_proposer[32];      // v6: addr32 (was [20])
} mxd_height_timeout_t;

// Initialize block proposer
int mxd_init_block_proposer(const uint8_t proposer_id[32]);

// Start proposing a new block
int mxd_start_block_proposal(const uint8_t prev_hash[64], uint32_t height);

// Number of validators that sign the block being built and get a score entry
// in it. Call after mxd_start_block_proposal; a proposal that was not told
// counts none and keeps only MXD_BLOCK_PROTOCOL_HEADROOM free.
void mxd_set_block_validators(uint32_t validators);
uint32_t mxd_get_block_validators(void);

// Bytes `block` still gains after its content is chosen: the score entries it
// does not carry yet and the signatures still to come, each at its largest,
// for a set of `validators` signers.
size_t mxd_block_bytes_still_to_come(const mxd_block_t *block, uint32_t validators);

// 1 when `block`, once every one of `validators` has signed it, still fits in
// one message; 0 when it does not.
int mxd_block_fits_message(const mxd_block_t *block, uint32_t validators);

// 1 when the block being built can take `extra_bytes` more and still fit in
// one message when complete; 0 when it cannot, or when no proposal is open.
// For the entries the protocol places in a block (JOIN, EVICT).
int mxd_block_has_room(size_t extra_bytes);

// Add transaction to current block. -1 when it is not added, which includes a
// block that has no room for it.
int mxd_add_transaction_to_block(const mxd_transaction_t* tx);

// Outcome of mxd_include_transaction_in_block.
#define MXD_INCLUDE_OK          0   // added to the block
#define MXD_INCLUDE_INVALID   (-1)  // does not validate against the current state: drop it
#define MXD_INCLUDE_CONFLICT  (-2)  // spends an input a transaction of this block already spends: drop it
#define MXD_INCLUDE_ERROR     (-3)  // not added (no open proposal, allocation failure): keep it
#define MXD_INCLUDE_NO_ROOM   (-4)  // the block has no room left for it: keep it for the next block
#define MXD_INCLUDE_TOO_LARGE (-5)  // larger than the transactions of a whole block may be: drop it

// Add a mempool transaction to the block being built, after checking it.
// The block must have room for it: mempool transactions fill a block up to
// MXD_MAX_BLOCK_BYTES less the larger of MXD_BLOCK_PROTOCOL_HEADROOM and what
// the block still gains (mxd_block_bytes_still_to_come), and what does not
// fit waits for the next block. Then tx->tx_hash is overwritten with the
// identifier recomputed from the content,
// the transaction must pass mxd_validate_transaction against the current UTXO
// state, and none of its inputs may already be spent by a transaction placed
// in this block. A block carrying one transaction its peers cannot apply is
// rejected whole, so nothing unchecked is allowed in.
int mxd_include_transaction_in_block(mxd_transaction_t* tx);

// Add v3 transaction to current block (bridge mints/burns). 0 when added,
// MXD_INCLUDE_NO_ROOM when the block cannot take it and still fit in one
// message (it waits for the next block), -1 on any other failure.
int mxd_add_transaction_v3_to_block(const mxd_transaction_v3_t* tx);

// Check if block should be closed (5 second timeout)
int mxd_should_close_block(void);

// Manually close block (freeze transaction set)
int mxd_close_block(void);

// Get current block being proposed
mxd_block_t* mxd_get_current_block(void);

// Stop block proposal
int mxd_stop_block_proposal(void);

// Cleanup block proposer
void mxd_cleanup_block_proposer(void);

// Timeout tracking functions
int mxd_get_timeout_state(uint32_t *height, uint32_t *retry_count);
uint32_t mxd_get_timeout_retry_count(void);
uint32_t mxd_get_timeout_height(void);
int mxd_start_height_timeout(uint32_t height, const uint8_t *expected_proposer);
int mxd_check_timeout_expired(void);
int mxd_increment_retry_count(void);

// Hold the fallback clock at zero: back to the primary (retry 0) with the wait
// restarted now. Called on every tick in which there is nothing to propose,
// so the timeout only ever measures time during which a proposal was due.
void mxd_hold_height_timeout(void);

// Test hook: make the current wait `ms` milliseconds older.
void mxd_test_age_height_timeout(uint64_t ms);

#ifdef __cplusplus
}
#endif

#endif // MXD_BLOCK_PROPOSER_H
