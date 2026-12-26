#ifndef MXD_MEMPOOL_H
#define MXD_MEMPOOL_H

#ifdef __cplusplus
extern "C" {
#endif

#include "mxd_transaction.h"
#include <stdint.h>

// Maximum number of transactions in mempool
#define MXD_MAX_MEMPOOL_SIZE 10000

// Longest time a transaction may wait in the mempool, in seconds. A valid
// transaction normally enters the next block within seconds; when every
// proposer in turn has to time out, a full round takes
// MXD_PROPOSER_TIMEOUT_MS * (MXD_MAX_FALLBACK_RETRIES + 1) = 5 minutes. One
// hour covers a dozen such rounds and a short outage, and bounds how long an
// entry that can no longer be included (for example because its inputs were
// spent by another transaction) keeps a node believing it has work pending.
// An expired transaction is only forgotten by this node: the sender can
// submit it again.
#define MXD_MEMPOOL_MAX_AGE_SEC 3600

// Minimum time between two expiry sweeps of mxd_mempool_maintain, in seconds.
#define MXD_MEMPOOL_SWEEP_INTERVAL_SEC 60

// Transaction priority levels
typedef enum {
  MXD_PRIORITY_LOW = 0,
  MXD_PRIORITY_MEDIUM = 1,
  MXD_PRIORITY_HIGH = 2
} mxd_tx_priority_t;

// Mempool transaction entry
typedef struct {
  mxd_transaction_t tx;       // Transaction data
  double fee;                 // Transaction fee
  mxd_tx_priority_t priority; // Transaction priority
  uint64_t timestamp;         // Entry timestamp
} mxd_mempool_entry_t;

// Initialize mempool
int mxd_init_mempool(void);

// Add transaction to mempool
int mxd_add_to_mempool(const mxd_transaction_t *tx, mxd_tx_priority_t priority);

// Admit a transaction that reached this node from outside (peer gossip).
// The tx_hash field of the wire format is only a hint: it is overwritten
// with the identifier recomputed from the transaction content, and the
// transaction must pass mxd_validate_transaction (signatures, existing and
// unspent inputs, conservation with overflow checks, chain_id) before it is
// added. Coinbase-shaped transactions are refused. Returns 0 when the
// transaction was newly added, non-zero when rejected or already present.
int mxd_mempool_admit_transaction(mxd_transaction_t *tx, mxd_tx_priority_t priority);

// Same admission for a serialized transaction (MXD_MSG_TRANSACTIONS payload).
// On success, when relay_out/relay_len are given, *relay_out receives the
// canonical serialization to forward to peers (caller frees). The bytes that
// arrived are never forwarded as they came.
int mxd_mempool_admit_wire_transaction(const uint8_t *data, size_t data_len,
                                       uint8_t **relay_out, size_t *relay_len);

// Remove transaction from mempool
int mxd_remove_from_mempool(const uint8_t tx_hash[64]);

// Get transaction from mempool
int mxd_get_from_mempool(const uint8_t tx_hash[64], mxd_transaction_t *tx);

// Get highest priority transactions
int mxd_get_priority_transactions(mxd_transaction_t *txs, size_t *tx_count,
                                  mxd_tx_priority_t min_priority);

// Clean expired transactions
int mxd_clean_mempool(uint64_t max_age);

// Periodic housekeeping, cheap enough to call on every consensus tick: at
// most once per MXD_MEMPOOL_SWEEP_INTERVAL_SEC it removes the entries older
// than MXD_MEMPOOL_MAX_AGE_SEC. Returns the number of entries it removed.
size_t mxd_mempool_maintain(void);

// Test hook: make every entry, and the last sweep, `seconds` older.
void mxd_test_mempool_age(uint64_t seconds);

// Re-check up to max_checked of the highest-priority entries against the
// current UTXO state and remove those that no longer validate (for example
// because a block applied since admission spent their inputs). Returns the
// number of entries removed.
size_t mxd_mempool_drop_invalid(size_t max_checked);

// Get current mempool size
size_t mxd_get_mempool_size(void);

#ifdef __cplusplus
}
#endif

#endif // MXD_MEMPOOL_H
