#include "../include/mxd_mempool.h"
#include "../include/mxd_crypto.h"
#include "../include/mxd_config.h"
#include "metrics/mxd_prometheus.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>

typedef struct {
  char peer_id[64];
  size_t tx_count;
  size_t total_size;
  time_t last_tx_time;
  size_t tx_in_last_second;
  time_t rate_window_start;
} mxd_peer_quota_t;

static mxd_mempool_entry_t *mempool = NULL;
static size_t mempool_size = 0;
static pthread_mutex_t mempool_mutex = PTHREAD_MUTEX_INITIALIZER;
static mxd_peer_quota_t *peer_quotas = NULL;
static size_t peer_quota_count = 0;
static size_t peer_quota_capacity = 0;
static pthread_mutex_t peer_quota_mutex = PTHREAD_MUTEX_INITIALIZER;

static mxd_peer_quota_t* get_or_create_peer_quota_locked(const char* peer_id) {
  if (!peer_id) {
    return NULL;
  }
  
  for (size_t i = 0; i < peer_quota_count; i++) {
    if (strcmp(peer_quotas[i].peer_id, peer_id) == 0) {
      return &peer_quotas[i];
    }
  }
  
  if (peer_quota_count >= peer_quota_capacity) {
    size_t new_capacity = peer_quota_capacity == 0 ? 16 : peer_quota_capacity * 2;
    mxd_peer_quota_t* new_quotas = realloc(peer_quotas, new_capacity * sizeof(mxd_peer_quota_t));
    if (!new_quotas) {
      return NULL;
    }
    peer_quotas = new_quotas;
    peer_quota_capacity = new_capacity;
  }
  
  mxd_peer_quota_t* quota = &peer_quotas[peer_quota_count++];
  memset(quota, 0, sizeof(mxd_peer_quota_t));
  strncpy(quota->peer_id, peer_id, sizeof(quota->peer_id) - 1);
  quota->rate_window_start = time(NULL);
  return quota;
}

static int check_and_reserve_peer_quota(const char* peer_id, size_t tx_size) {
  pthread_mutex_lock(&peer_quota_mutex);
  
  mxd_peer_quota_t* quota = get_or_create_peer_quota_locked(peer_id);
  if (!quota) {
    pthread_mutex_unlock(&peer_quota_mutex);
    return -1;
  }
  
  time_t now = time(NULL);
  
  if (now - quota->rate_window_start >= 1) {
    quota->tx_in_last_second = 0;
    quota->rate_window_start = now;
  }
  
  mxd_config_t* config = mxd_get_config();
  uint32_t max_rate = config ? config->mempool.max_tx_per_sec_per_peer : 10;
  uint32_t max_count = config ? config->mempool.max_tx_per_peer : 100;
  uint64_t max_size = config ? config->mempool.max_bytes_per_peer : (10 * 1024 * 1024);
  
  if (quota->tx_in_last_second >= max_rate) {
    mxd_metrics_increment("mempool_peer_rate_limited_total");
    pthread_mutex_unlock(&peer_quota_mutex);
    return -1;
  }
  
  if (quota->tx_count >= max_count) {
    mxd_metrics_increment("mempool_peer_quota_exceeded_total");
    pthread_mutex_unlock(&peer_quota_mutex);
    return -1;
  }
  
  if (quota->total_size + tx_size > max_size) {
    mxd_metrics_increment("mempool_peer_size_exceeded_total");
    pthread_mutex_unlock(&peer_quota_mutex);
    return -1;
  }
  
  quota->tx_count++;
  quota->total_size += tx_size;
  quota->last_tx_time = time(NULL);
  quota->tx_in_last_second++;
  
  pthread_mutex_unlock(&peer_quota_mutex);
  return 0;
}

static void release_peer_quota(const char* peer_id, size_t tx_size) {
  pthread_mutex_lock(&peer_quota_mutex);
  
  mxd_peer_quota_t* quota = get_or_create_peer_quota_locked(peer_id);
  if (!quota) {
    pthread_mutex_unlock(&peer_quota_mutex);
    return;
  }
  
  if (quota->tx_count > 0) quota->tx_count--;
  if (quota->total_size >= tx_size) quota->total_size -= tx_size;
  if (quota->tx_in_last_second > 0) quota->tx_in_last_second--;
  
  pthread_mutex_unlock(&peer_quota_mutex);
}

int mxd_init_mempool(void) {
  // Lock order: peer_quota_mutex THEN mempool_mutex
  // (consistent with mxd_add_to_mempool_with_peer which locks quota first)
  pthread_mutex_lock(&peer_quota_mutex);
  pthread_mutex_lock(&mempool_mutex);

  if (mempool) {
    for (size_t i = 0; i < mempool_size; i++) {
      mxd_free_transaction(&mempool[i].tx);
    }
    free(mempool);
    mempool = NULL;
    mempool_size = 0;
  }

  if (peer_quotas) {
    free(peer_quotas);
  }
  peer_quotas = NULL;
  peer_quota_count = 0;
  peer_quota_capacity = 0;

  mempool = malloc(MXD_MAX_MEMPOOL_SIZE * sizeof(mxd_mempool_entry_t));
  if (!mempool) {
    pthread_mutex_unlock(&mempool_mutex);
    pthread_mutex_unlock(&peer_quota_mutex);
    return -1;
  }
  memset(mempool, 0, MXD_MAX_MEMPOOL_SIZE * sizeof(mxd_mempool_entry_t));
  mempool_size = 0;

  pthread_mutex_unlock(&mempool_mutex);
  pthread_mutex_unlock(&peer_quota_mutex);
  return 0;
}

// Compare function for transaction sorting
static int compare_tx_entries(const void *a, const void *b) {
  const mxd_mempool_entry_t *entry_a = (const mxd_mempool_entry_t *)a;
  const mxd_mempool_entry_t *entry_b = (const mxd_mempool_entry_t *)b;

  // First compare by priority
  if (entry_a->priority != entry_b->priority) {
    return entry_b->priority - entry_a->priority;
  }

  // Then by fee (higher fee first)
  if (entry_a->fee > entry_b->fee)
    return -1;
  if (entry_a->fee < entry_b->fee)
    return 1;

  // Finally by timestamp (older first)
  if (entry_a->timestamp < entry_b->timestamp)
    return -1;
  if (entry_a->timestamp > entry_b->timestamp)
    return 1;

  return 0;
}

static size_t calculate_tx_size(const mxd_transaction_t *tx) {
  if (!tx) {
    return 0;
  }
  
  size_t size = sizeof(mxd_transaction_t);
  size += tx->input_count * sizeof(mxd_tx_input_t);
  size += tx->output_count * sizeof(mxd_tx_output_t);
  return size;
}

static int evict_lowest_priority_tx(void) {
  if (mempool_size == 0) {
    return -1;
  }
  
  size_t lowest_idx = mempool_size - 1;
  
  // Entries own deep copies (per-input public key and signature included).
  mxd_free_transaction(&mempool[lowest_idx].tx);
  
  mempool_size--;
  mxd_metrics_increment("mempool_evictions_total");
  
  return 0;
}

// 1 when the two transactions spend at least one common output.
static int tx_inputs_overlap(const mxd_transaction_t *a, const mxd_transaction_t *b) {
  if (!a->inputs || !b->inputs) {
    return 0;
  }
  for (uint32_t i = 0; i < a->input_count; i++) {
    for (uint32_t j = 0; j < b->input_count; j++) {
      if (a->inputs[i].output_index == b->inputs[j].output_index &&
          memcmp(a->inputs[i].prev_tx_hash, b->inputs[j].prev_tx_hash, 64) == 0) {
        return 1;
      }
    }
  }
  return 0;
}

int mxd_add_to_mempool_with_peer(const mxd_transaction_t *tx,
                                  mxd_tx_priority_t priority,
                                  const char *peer_id) {
  if (!tx || !mempool || priority < MXD_PRIORITY_LOW ||
      priority > MXD_PRIORITY_HIGH) {
    return -1;
  }

  // SECURITY: Reject coinbase transactions from external sources.
  // Coinbase txs must only be created internally by the block proposer.
  if (tx->is_coinbase) {
    return -1;
  }

  size_t tx_size = calculate_tx_size(tx);
  
  if (peer_id && check_and_reserve_peer_quota(peer_id, tx_size) != 0) {
    return -1;
  }

  pthread_mutex_lock(&mempool_mutex);

  uint8_t tx_hash[64];
  if (mxd_calculate_tx_hash(tx, tx_hash) != 0) {
    pthread_mutex_unlock(&mempool_mutex);
    if (peer_id) release_peer_quota(peer_id, tx_size);
    return -1;
  }

  for (size_t i = 0; i < mempool_size; i++) {
    uint8_t existing_hash[64];
    if (mxd_calculate_tx_hash(&mempool[i].tx, existing_hash) == 0 &&
        memcmp(existing_hash, tx_hash, 64) == 0) {
      pthread_mutex_unlock(&mempool_mutex);
      if (peer_id) release_peer_quota(peer_id, tx_size);
      return -1;
    }
    // First seen wins: an output can be spent by one pending transaction
    // only. A second spender could never share a block with the first, so
    // it is not kept waiting.
    if (tx_inputs_overlap(&mempool[i].tx, tx)) {
      pthread_mutex_unlock(&mempool_mutex);
      if (peer_id) release_peer_quota(peer_id, tx_size);
      return -1;
    }
  }

  // Make room only for a transaction that is actually going to be stored.
  if (mempool_size >= MXD_MAX_MEMPOOL_SIZE) {
    if (evict_lowest_priority_tx() != 0) {
      pthread_mutex_unlock(&mempool_mutex);
      if (peer_id) release_peer_quota(peer_id, tx_size);
      return -1;
    }
  }

  memset(&mempool[mempool_size], 0, sizeof(mxd_mempool_entry_t));

  if (mxd_tx_deep_copy(&mempool[mempool_size].tx, tx) != 0) {
    pthread_mutex_unlock(&mempool_mutex);
    if (peer_id) release_peer_quota(peer_id, tx_size);
    return -1;
  }

  mempool[mempool_size].priority = priority;
  mempool[mempool_size].timestamp = time(NULL);
  mempool[mempool_size].fee = mxd_get_voluntary_tip(tx);

  mempool_size++;

  qsort(mempool, mempool_size, sizeof(mxd_mempool_entry_t), compare_tx_entries);

  pthread_mutex_unlock(&mempool_mutex);

  mxd_metrics_increment("mempool_transactions_added_total");

  return 0;
}

int mxd_add_to_mempool(const mxd_transaction_t *tx, mxd_tx_priority_t priority) {
  return mxd_add_to_mempool_with_peer(tx, priority, NULL);
}

// 1 when a transaction with this canonical identifier is pending.
static int mempool_contains(const uint8_t tx_hash[64]) {
  int found = 0;

  pthread_mutex_lock(&mempool_mutex);
  for (size_t i = 0; mempool && i < mempool_size; i++) {
    uint8_t current_hash[64];
    if (mxd_calculate_tx_hash(&mempool[i].tx, current_hash) == 0 &&
        memcmp(current_hash, tx_hash, 64) == 0) {
      found = 1;
      break;
    }
  }
  pthread_mutex_unlock(&mempool_mutex);

  return found;
}

int mxd_mempool_admit_transaction(mxd_transaction_t *tx, mxd_tx_priority_t priority) {
  if (!tx) {
    return -1;
  }

  // Only spends are accepted from outside; outputs without inputs are
  // created by the protocol itself, never relayed.
  if (tx->is_coinbase || tx->input_count == 0) {
    return -1;
  }

  // The identifier is a function of the content. Whatever the sender wrote
  // in the field is replaced, so every later use of tx_hash (UTXO keys,
  // mempool lookups, block serialization) sees the canonical value.
  if (mxd_calculate_tx_hash(tx, tx->tx_hash) != 0) {
    return -1;
  }

  // Already pending: nothing to check again. Gossip delivers the same
  // transaction once per peer, and a repeat must not cost a validation.
  if (mempool_contains(tx->tx_hash)) {
    return -1;
  }

  // Same rule set as the HTTP submission path: a transaction that could not
  // be applied must not reach a block proposal.
  if (mxd_validate_transaction(tx) != 0) {
    return -1;
  }

  return mxd_add_to_mempool(tx, priority);
}

int mxd_mempool_admit_wire_transaction(const uint8_t *data, size_t data_len,
                                       uint8_t **relay_out, size_t *relay_len) {
  if (relay_out) *relay_out = NULL;
  if (relay_len) *relay_len = 0;
  if (!data || data_len == 0) {
    return -1;
  }

  mxd_transaction_t tx;
  memset(&tx, 0, sizeof(tx));
  if (mxd_deserialize_transaction(data, data_len, &tx) != 0) {
    return -1;
  }

  int rc = mxd_mempool_admit_transaction(&tx, MXD_PRIORITY_MEDIUM);
  if (rc == 0 && relay_out && relay_len) {
    // Re-serialize from the parsed fields: the forwarded copy carries the
    // canonical tx_hash and nothing that was appended to the payload.
    *relay_out = mxd_serialize_transaction(&tx, relay_len);
    if (!*relay_out) {
      *relay_len = 0;
    }
  }

  mxd_free_transaction(&tx);
  return rc;
}

int mxd_remove_from_mempool(const uint8_t tx_hash[64]) {
  if (!tx_hash || !mempool) {
    return -1;
  }

  pthread_mutex_lock(&mempool_mutex);

  for (size_t i = 0; i < mempool_size; i++) {
    uint8_t current_hash[64];
    if (mxd_calculate_tx_hash(&mempool[i].tx, current_hash) == 0 &&
        memcmp(current_hash, tx_hash, 64) == 0) {
      mxd_free_transaction(&mempool[i].tx);

      if (i < mempool_size - 1) {
        memmove(&mempool[i], &mempool[i + 1],
                (mempool_size - i - 1) * sizeof(mxd_mempool_entry_t));
      }
      mempool_size--;
      pthread_mutex_unlock(&mempool_mutex);
      return 0;
    }
  }

  pthread_mutex_unlock(&mempool_mutex);
  return -1;
}

int mxd_get_from_mempool(const uint8_t tx_hash[64], mxd_transaction_t *tx) {
  if (!tx_hash || !tx || !mempool) {
    return -1;
  }

  pthread_mutex_lock(&mempool_mutex);

  for (size_t i = 0; i < mempool_size; i++) {
    uint8_t current_hash[64];
    if (mxd_calculate_tx_hash(&mempool[i].tx, current_hash) == 0 &&
        memcmp(current_hash, tx_hash, 64) == 0) {
      if (mxd_tx_deep_copy(tx, &mempool[i].tx) != 0) {
        pthread_mutex_unlock(&mempool_mutex);
        return -1;
      }
      pthread_mutex_unlock(&mempool_mutex);
      return 0;
    }
  }

  pthread_mutex_unlock(&mempool_mutex);
  return -1;
}

int mxd_get_priority_transactions(mxd_transaction_t *txs, size_t *tx_count,
                                  mxd_tx_priority_t min_priority) {
  if (!txs || !tx_count || !mempool || *tx_count == 0 ||
      min_priority < MXD_PRIORITY_LOW || min_priority > MXD_PRIORITY_HIGH) {
    return -1;
  }

  pthread_mutex_lock(&mempool_mutex);

  size_t count = 0;
  for (size_t i = 0; i < mempool_size && count < *tx_count; i++) {
    if (mempool[i].priority >= min_priority) {
      if (mxd_tx_deep_copy(&txs[count], &mempool[i].tx) != 0) {
        for (size_t j = 0; j < count; j++) {
          mxd_free_transaction(&txs[j]);
        }
        pthread_mutex_unlock(&mempool_mutex);
        return -1;
      }
      count++;
    }
  }

  pthread_mutex_unlock(&mempool_mutex);

  *tx_count = count;
  return 0;
}

int mxd_clean_mempool(uint64_t max_age) {
  if (!mempool) {
    return -1;
  }

  pthread_mutex_lock(&mempool_mutex);

  uint64_t current_time = time(NULL);
  size_t write_index = 0;

  for (size_t i = 0; i < mempool_size; i++) {
    // An entry stamped in the future (clock stepped back) counts as new.
    uint64_t age = current_time > mempool[i].timestamp ? current_time - mempool[i].timestamp : 0;
    if (age <= max_age) {
      if (i != write_index) {
        // The destination slot was emptied earlier in this pass (its entry
        // expired and was freed, or was moved down), so the entry moves in
        // and the source slot gives up ownership.
        memcpy(&mempool[write_index], &mempool[i], sizeof(mxd_mempool_entry_t));
        memset(&mempool[i], 0, sizeof(mxd_mempool_entry_t));
      }
      write_index++;
    } else {
      // Expired: release the whole deep copy and leave the slot empty.
      mxd_free_transaction(&mempool[i].tx);
      memset(&mempool[i], 0, sizeof(mxd_mempool_entry_t));
    }
  }

  mempool_size = write_index;
  pthread_mutex_unlock(&mempool_mutex);
  return 0;
}

// Time of the last expiry sweep run by mxd_mempool_maintain (0 = never).
static uint64_t last_expiry_sweep = 0;
static pthread_mutex_t maintain_mutex = PTHREAD_MUTEX_INITIALIZER;

size_t mxd_mempool_maintain(void) {
  uint64_t now = (uint64_t)time(NULL);

  pthread_mutex_lock(&maintain_mutex);
  int due = (last_expiry_sweep == 0 || now < last_expiry_sweep ||
             now - last_expiry_sweep >= MXD_MEMPOOL_SWEEP_INTERVAL_SEC);
  if (due) {
    last_expiry_sweep = now;
  }
  pthread_mutex_unlock(&maintain_mutex);
  if (!due) {
    return 0;
  }

  size_t before = mxd_get_mempool_size();
  if (before == 0 || mxd_clean_mempool(MXD_MEMPOOL_MAX_AGE_SEC) != 0) {
    return 0;
  }
  size_t after = mxd_get_mempool_size();
  return before > after ? before - after : 0;
}

void mxd_test_mempool_age(uint64_t seconds) {
  pthread_mutex_lock(&maintain_mutex);
  if (last_expiry_sweep > seconds) {
    last_expiry_sweep -= seconds;
  }
  pthread_mutex_unlock(&maintain_mutex);

  pthread_mutex_lock(&mempool_mutex);
  for (size_t i = 0; i < mempool_size; i++) {
    mempool[i].timestamp = mempool[i].timestamp > seconds ? mempool[i].timestamp - seconds : 0;
  }
  pthread_mutex_unlock(&mempool_mutex);
}

size_t mxd_mempool_drop_invalid(size_t max_checked) {
  size_t count = mxd_get_mempool_size();
  if (count == 0 || max_checked == 0) {
    return 0;
  }
  if (count > max_checked) {
    count = max_checked;
  }

  // Validate copies outside the mempool lock: validation reads the UTXO
  // database and verifies signatures.
  mxd_transaction_t *txs = calloc(count, sizeof(mxd_transaction_t));
  if (!txs) {
    return 0;
  }
  if (mxd_get_priority_transactions(txs, &count, MXD_PRIORITY_LOW) != 0) {
    free(txs);
    return 0;
  }

  size_t removed = 0;
  for (size_t i = 0; i < count; i++) {
    uint8_t canonical[64];
    if (mxd_calculate_tx_hash(&txs[i], canonical) == 0) {
      memcpy(txs[i].tx_hash, canonical, 64);
      if (mxd_validate_transaction(&txs[i]) != 0 &&
          mxd_remove_from_mempool(canonical) == 0) {
        removed++;
      }
    }
    mxd_free_transaction(&txs[i]);
  }

  free(txs);
  return removed;
}

size_t mxd_get_mempool_size(void) {
  pthread_mutex_lock(&mempool_mutex);
  size_t size = mempool_size;
  pthread_mutex_unlock(&mempool_mutex);
  return size;
}
