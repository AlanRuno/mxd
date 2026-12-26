#ifndef MXD_BLOCK_ACCEPT_H
#define MXD_BLOCK_ACCEPT_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include "mxd_blockchain.h"
#include "mxd_transaction.h"

/*
 * Protocol v12 block acceptance (MXD-CONS-01 §3.6, MXD-CONS-02 §4).
 *
 * Every rule here is a function of the block bytes, the parent block and the
 * state left by the parent. None reads the local clock, the live validator
 * table, the mempool or the node configuration: two honest nodes holding the
 * same chain cannot disagree on a block.
 *
 * The rules govern blocks at heights where mxd_v12_applies() is true. Blocks
 * below the activation height keep the acceptance path they were produced
 * under.
 */

/* Checks of a v12 block that need only the block itself and its parent.
 * Returns 0 when the block satisfies them, -1 otherwise. Never touches state. */
int mxd_v12_verify_block(const mxd_block_t *block);

/* Outcome of mxd_accept_block. */
#define MXD_ACCEPT_STORED     0   /* validated, applied and now the tip of the chain */
#define MXD_ACCEPT_DUPLICATE  1   /* already the block of the chain at its height */
#define MXD_ACCEPT_ALTERNATE  2   /* authenticated and kept under its hash; the chain is unchanged */
#define MXD_ACCEPT_DEFERRED   3   /* cannot be evaluated yet: ahead of the tip, or its parent is not part of the chain */
#define MXD_ACCEPT_UNEVALUATED 4  /* could not be judged on this node (read error, no memory, a validator
                                     key it does not hold); not invalid, nothing was written, and the
                                     block is judged again when it is offered again */
#define MXD_ACCEPT_INVALID   -1   /* breaks a rule; nothing was written */

/*
 * The single way a v12 block enters the chain: unsolicited blocks, synced
 * blocks, fork candidates, re-stores with more signatures and the proposer's
 * own block all come through here.
 *
 * A block that extends the tip is verified (mxd_v12_verify_block), its
 * transactions are validated in order against a view of the state left by
 * its parent, and the block, its undo record, the new block count and every
 * state change it makes are written in one batch. If anything fails, nothing
 * is written.
 *
 * Returns one of MXD_ACCEPT_*, or MXD_ERR_IO. When the block is stored and
 * out_total_supply is not NULL, it receives the total supply after the block.
 */
int mxd_accept_block(const mxd_block_t *block, uint64_t *out_total_supply);

/*
 * Proposer side. Drops from a block being built (not yet frozen) every
 * transaction that would make it invalid under the v12 rules, judged in
 * block order against the state left by its parent: a queued mint that was
 * already minted, a transfer whose input another block has spent in the
 * meantime. Where the network restricts validator admission, the JOIN and
 * EVICT entries the admission list refuses are dropped too. What is left is a
 * block mxd_accept_block will take. Returns the number of transactions and
 * entries dropped, -1 on error.
 */
int mxd_v12_prune_block(mxd_block_t *block);

/* Differences between the chain-derived state in the database and what the
 * pre-v12 chain says it should be. */
typedef struct {
    uint32_t height;             /* tip the report refers to */
    uint32_t marks_stale;        /* bridge_tx: marks not backed by a mint on chain */
    uint32_t marks_missing;      /* mints on chain without their mark */
    uint32_t auth_stale;         /* bridge_auth: entries not backed by an admin transaction on chain */
    uint32_t auth_missing;
    uint32_t nonces_stale;       /* admin_nonce: marks */
    uint32_t nonces_missing;
    int      oracle_set_differs; /* admin:oracle_set is not the last UPDATE_ORACLE_SET on chain */
    int      supply_differs;     /* total_supply recorded for the tip is not the chain's */
    uint64_t supply;             /* total supply at the tip, from the chain */
    /* What the chain authorizes, as the log names it: */
    uint32_t authorized_contracts; /* bridge contracts authorized on chain */
    uint32_t oracle_keys;          /* size of the oracle set recorded on chain, 0 if there is none */
    uint32_t oracle_threshold;     /* attestations a mint needs, 0 if there is no set */
} mxd_v12_state_report_t;

/*
 * Recompute from the pre-v12 chain the state the v12 rules read (bridge
 * marks, authorized contracts, oracle set, admin nonces, total supply) and
 * compare it with the database. enforce == 0: report only (start-up).
 * enforce != 0: make the database match, in one batch; mxd_accept_block does
 * this once, before it applies the first v12 block. Returns 0, or -1 on error
 * with nothing written.
 *
 * Once the tip is a v12 block nothing is recomputed: the v12 path writes that
 * state with each block. With enforce == 0 the report still names, from the
 * stored state, the bridge contracts that are authorized and the oracle set
 * in force, so that a node restarted after the activation says them as one
 * restarted before it does; with enforce != 0 it is a no-op.
 */
int mxd_v12_rebuild_derived_state(int enforce, mxd_v12_state_report_t *report);

/*
 * Submission side. Whether a bridge mint or admin transaction would be valid
 * in the next block on the current state (MXD-API-01 §6.2), judged with the
 * block rules themselves on a scratch view. The HTTP route answers with an
 * error instead of queueing a transaction the proposer would have to drop,
 * so the submitter knows it was not taken. Returns 0 when it would be
 * accepted (or when the next block is not a v12 block), -1 otherwise.
 * Writes nothing.
 */
int mxd_v12_check_pending_mint(const mxd_transaction_v3_t *tx);

/*
 * Start-up checks of a node running the v12 binary, before it follows the
 * network:
 *   - every checkpoint of the network at a height this database has must be
 *     the block stored at that height; otherwise the database follows
 *     another history and the function fails;
 *   - blocks stored at v12 heights that are not v12 blocks (built by a
 *     binary without v12 after the activation height) are removed: the chain
 *     is cut back to the block before the first of them, to be resynchronized.
 * Returns the number of blocks removed (0 when the chain is consistent), or
 * -1 when the node must not start. *checkpoints_verified (may be NULL)
 * receives how many checkpoints were compared with a stored block and
 * matched; a checkpoint above the tip is not one of them, and the log says
 * so. Each verified checkpoint gets its own log line.
 */
int mxd_v12_startup_check(uint32_t *checkpoints_verified);

/*
 * Give back what a block that did not enter the chain carried (a block of
 * this node that was not stored, at any height): transfers go to the mempool
 * through its validated admission, mints and admin transactions to the
 * pending queue if the next block would still accept them or if this node
 * cannot judge them now. What the current state refuses is dropped, and the
 * log says how many entries went each way.
 */
void mxd_v12_requeue_block(const mxd_block_t *block);

/*
 * Start-up report of the unspent outputs. From the first v12 block "the
 * input exists and is unspent" is a consensus rule, so validators whose
 * unspent outputs differ split on the first transaction that spends an output
 * they disagree on. The outputs cannot be rebuilt from the pre-v12 chain the
 * way the bridge state is (the old paths applied transactions in ways the
 * block bytes alone do not determine); what a node can do is say what it
 * holds. Logs the digest of mxd_utxo_unspent_digest with the tip it refers
 * to, for the operator to compare across the validators BEFORE the activation
 * height, and whether the outputs add up to the supply recorded for the tip.
 * Any of the out parameters may be NULL. Returns 0, -1 if it cannot be read.
 */
int mxd_v12_utxo_report(uint8_t digest[64], uint64_t *count, uint64_t *total);

/*
 * Start-up report of the pre-v12 history. Recomputes the hash and the roots
 * of every stored block below the v12 activation height and logs which do
 * not match what they carry. Read-only: it is the reading that tells whether
 * recomputing roots can become a rule for ingesting those blocks. Returns 0
 * with the number of blocks checked and of blocks that do not match (either
 * pointer may be NULL), -1 if the chain cannot be read.
 */
int mxd_v12_history_report(uint32_t *checked, uint32_t *mismatched);

/*
 * Start-up report of the validator admission list (MXD-CONS-01 §4.3).
 * Logs whether the network restricts admission and from which height, and
 * compares the list with the order the tip commits: a validator of that order
 * that is not listed can be evicted by another and cannot join again.
 * Returns the number of such validators (0 when admission is not restricted
 * or the chain is empty), -1 if the order cannot be read, and
 * MXD_ADMISSION_EMPTY when the network restricts admission and no address is
 * listed: a binary built without its list, which the node refuses to run.
 * A return of 0 alone does not say the list was compared with anything:
 * *compared (may be NULL) receives the number of validators of the committed
 * order the list was compared with, 0 when the comparison did not run. The
 * log says the same in words, one way or the other.
 * Writes nothing.
 */
#define MXD_ADMISSION_EMPTY (-2)
int mxd_v12_admission_report(uint32_t *compared);

/* Test hook: make the n-th read of a block's parent from now fail (0
 * disarms it). */
void mxd_test_fail_parent_read(int nth);

#ifdef __cplusplus
}
#endif

#endif /* MXD_BLOCK_ACCEPT_H */
