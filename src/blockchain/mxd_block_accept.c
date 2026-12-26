/*
 * mxd_block_accept.c — protocol v12 block acceptance.
 *
 * See include/mxd_block_accept.h for the determinism contract.
 */

#include "../../include/mxd_block_accept.h"
#include "../../include/mxd_address.h"
#include "../../include/mxd_blockchain.h"
#include "../../include/mxd_blockchain_db.h"
#include "../../include/mxd_block_proposer.h"
#include "../../include/mxd_crypto.h"
#include "../../include/mxd_domain_tags.h"
#include "../../include/mxd_endian.h"
#include "../../include/mxd_error.h"
#include "../../include/mxd_fork_choice.h"
#include "../../include/mxd_logging.h"
#include "../../include/mxd_mempool.h"
#include "../../include/mxd_ntp.h"
#include "../../include/mxd_protocol_version.h"
#include "../../include/mxd_rsc.h"
#include "../../include/mxd_state_view.h"
#include "../../include/mxd_transaction.h"
#include "../../include/mxd_utxo.h"
#include "../../include/mxd_rocksdb_globals.h"

#include <rocksdb/c.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

/* ---------------------------------------------------------------------------
 * "Not valid" and "not evaluated" are different answers.
 *
 * A block is invalid when it breaks a rule. A block this node could not judge
 * (a read error, no memory, a validator key it does not hold) has broken
 * nothing: it is not remembered as invalid and the caller is told so
 * (MXD_ACCEPT_UNEVALUATED), so the same block is judged when it comes again.
 * The flag is per thread and is cleared where an evaluation starts.
 * ------------------------------------------------------------------------- */
static __thread int t_not_evaluated;

static int not_evaluated(void) {
    t_not_evaluated = 1;
    return -1;
}

/* View accessors of the block rules: a failure of the view itself is recorded
 * as "not evaluated"; "no such key" (1) is an answer, not a failure. */
static int vget(mxd_state_view_t *view, const uint8_t *key, size_t key_len, uint8_t **value, size_t *value_len) {
    int rc = mxd_state_view_get(view, key, key_len, value, value_len);
    if (rc < 0) t_not_evaluated = 1;
    return rc;
}

static int vput(mxd_state_view_t *view, const uint8_t *key, size_t key_len, const uint8_t *value, size_t value_len) {
    int rc = mxd_state_view_put(view, key, key_len, value, value_len);
    if (rc != 0) t_not_evaluated = 1;
    return rc;
}

static int vdel(mxd_state_view_t *view, const uint8_t *key, size_t key_len) {
    int rc = mxd_state_view_delete(view, key, key_len);
    if (rc != 0) t_not_evaluated = 1;
    return rc;
}

static int uget(mxd_state_view_t *view, const uint8_t tx_hash[64], uint32_t output_index, mxd_utxo_t *utxo) {
    int rc = mxd_utxo_view_get(view, tx_hash, output_index, utxo);
    if (rc < 0) t_not_evaluated = 1;
    return rc;
}

static int uput(mxd_state_view_t *view, const mxd_utxo_t *utxo) {
    int rc = mxd_utxo_view_put(view, utxo);
    if (rc != 0) t_not_evaluated = 1;
    return rc;
}

/* ---------------------------------------------------------------------------
 * Rule 1 - authentication against the parent.
 * ------------------------------------------------------------------------- */

static int order_contains(const uint8_t *order, uint32_t count, const uint8_t addr[32]) {
    for (uint32_t i = 0; i < count; i++) {
        if (memcmp(order + (size_t)i * MXD_ADDR32_LEN, addr, MXD_ADDR32_LEN) == 0) {
            return 1;
        }
    }
    return 0;
}

/* The proposer of a block at `height` is the primary of the committed order,
 * order[height mod n], or one of its MXD_MAX_FALLBACK_RETRIES fallbacks,
 * order[(height mod n + r) mod n]. */
static int proposer_is_admissible(const uint8_t *order, uint32_t count, uint32_t height,
                                  const uint8_t proposer_id[32]) {
    uint32_t primary = height % count;
    for (uint32_t r = 0; r <= MXD_MAX_FALLBACK_RETRIES; r++) {
        uint32_t idx = (primary + r) % count;
        if (memcmp(order + (size_t)idx * MXD_ADDR32_LEN, proposer_id, MXD_ADDR32_LEN) == 0) {
            return 1;
        }
    }
    return 0;
}

/* The key a validator signs with is the one whose derived address is its
 * identity. The in-memory registry is filled from the membership entries of
 * the chain; the persisted copy covers a registry that has not been rebuilt
 * yet. Either way the key is only accepted if it derives to the address. */
static int validator_key(const uint8_t validator_id[32], uint8_t *out_key, size_t capacity,
                         uint8_t *out_algo) {
    size_t len = 0;
    if (mxd_get_validator_verification_key(validator_id, out_key, capacity, out_algo) == 0) {
        len = mxd_sig_pubkey_len(*out_algo);
    } else if (mxd_retrieve_validator_metadata(validator_id, out_algo, out_key, capacity, &len) != 0 ||
               len == 0 || len != mxd_sig_pubkey_len(*out_algo)) {
        return -1;
    }
    uint8_t derived[MXD_ADDR32_LEN];
    if (mxd_derive_address(*out_algo, out_key, len, derived) != 0 ||
        memcmp(derived, validator_id, MXD_ADDR32_LEN) != 0) {
        return -1;
    }
    return 0;
}

static int verify_chain_against_parent(const mxd_block_t *block, const mxd_block_t *parent,
                                       const uint8_t *order, uint32_t order_count) {
    if (block->validation_count == 0 || !block->validation_chain) {
        MXD_LOG_ERROR("accept", "Block h=%u carries no signature", block->height);
        return -1;
    }

    for (uint32_t i = 0; i < block->validation_count; i++) {
        const mxd_validator_signature_t *sig = &block->validation_chain[i];

        if (sig->chain_position != i) {
            MXD_LOG_ERROR("accept", "Block h=%u: signature %u declares chain position %u", block->height, i, sig->chain_position);
            return -1;
        }
        if (sig->signature_length == 0 || sig->signature_length > MXD_SIGNATURE_MAX) {
            return -1;
        }
        for (uint32_t j = 0; j < i; j++) {
            if (memcmp(block->validation_chain[j].validator_id, sig->validator_id, 32) == 0) {
                MXD_LOG_ERROR("accept", "Block h=%u: a validator signed twice (positions %u and %u)", block->height, j, i);
                return -1;
            }
        }
        if (!order_contains(order, order_count, sig->validator_id)) {
            MXD_LOG_ERROR("accept", "Block h=%u: the signer at position %u is not in the committed order of the parent", block->height, i);
            return -1;
        }

        if (i == 0) {
            if (memcmp(sig->validator_id, block->proposer_id, 32) != 0) {
                MXD_LOG_ERROR("accept", "Block h=%u: position 0 is not signed by the proposer", block->height);
                return -1;
            }
        } else {
            /* Deterministic skip (MXD-CONS-01 §3.5), against the order the
             * parent commits: the signer must be the first validator of the
             * canonical order not yet in the chain, or a later one whose
             * timestamp leaves rank skip windows after the previous signature. */
            mxd_block_t prefix = *block;   /* shallow, read-only view of positions < i */
            prefix.validation_count = i;
            int rank = mxd_signing_rank_from_parent(&prefix, sig->validator_id, parent);
            if (rank < 0) {
                MXD_LOG_ERROR("accept", "Block h=%u: the signer at position %u is not admissible there", block->height, i);
                return -1;
            }
            if (sig->timestamp < mxd_signing_not_before_ms(&prefix, rank)) {
                MXD_LOG_ERROR("accept", "Block h=%u: the rank-%d signer at position %u signed before its skip window", block->height, rank, i);
                return -1;
            }
        }

        uint8_t key[MXD_PUBKEY_MAX_LEN];
        uint8_t algo = 0;
        if (validator_key(sig->validator_id, key, sizeof(key), &algo) != 0) {
            /* The signer belongs to the committed order (checked above):
             * the chain says it is a validator. A node that does not hold
             * its key cannot judge the block; that is not the block's fault. */
            MXD_LOG_ERROR("accept", "Block h=%u: no verification key for the signer at position %u", block->height, i);
            return not_evaluated();
        }
        if (sig->algo_id != algo || sig->signature_length != mxd_sig_signature_len(algo)) {
            MXD_LOG_ERROR("accept", "Block h=%u: the signature at position %u is not of the signer's algorithm", block->height, i);
            return -1;
        }

        /* MXD-CONS-1 || block_hash || chain_hash(position) || timestamp_be */
        uint8_t chain_hash[64];
        mxd_compute_chain_hash(block, i, chain_hash);
        uint8_t msg[MXD_DOMAIN_TAG_CONS_LEN + 64 + 64 + 8];
        size_t off = 0;
        memcpy(msg + off, MXD_DOMAIN_TAG_CONS, MXD_DOMAIN_TAG_CONS_LEN); off += MXD_DOMAIN_TAG_CONS_LEN;
        memcpy(msg + off, block->block_hash, 64); off += 64;
        memcpy(msg + off, chain_hash, 64); off += 64;
        uint64_t ts_be = mxd_htonll(sig->timestamp);
        memcpy(msg + off, &ts_be, 8);

        if (mxd_sig_verify(algo, sig->signature, sig->signature_length, msg, sizeof(msg), key) != 0) {
            MXD_LOG_ERROR("accept", "Block h=%u: the signature at position %u does not verify", block->height, i);
            return -1;
        }
    }
    return 0;
}

/* ---------------------------------------------------------------------------
 * Rule 4 (body) - the roots fix the transactions of a block only for lists a
 * proposer can have built.
 *
 * The tree hashes a transaction and an inner node the same way, pairs an odd
 * node with itself and does not commit the number of leaves. A list in which
 * two leaves are replaced by one 128-byte entry (the concatenation of their
 * hashes), or whose tail is repeated, has the same roots, the same block hash
 * and the same valid signatures as the real one. Both forms are refused
 * here, before the block is kept in any way: every entry must be the exact
 * encoding of a transaction whose identifier is the hash of its content, and
 * no entry may appear twice.
 *
 * Neither condition refuses a block the transaction rules accept: an entry
 * that is not a transaction is invalid there, and so is a transaction
 * included twice (its inputs are spent, its deposit is minted, its nonce is
 * used). What they add is that the verdict does not wait for the state, so a
 * body that only shares the hash of a block is never stored in its place.
 * ------------------------------------------------------------------------- */

static int entry_is_canonical(const uint8_t *data, size_t len) {
    if (!data || len < 4) return 0;
    uint32_t version = ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
                       ((uint32_t)data[2] << 8) | (uint32_t)data[3];
    int ok = 0;
    uint8_t id[64];
    size_t re_len = 0;
    uint8_t *re = NULL;
    if (version == 2) {
        mxd_transaction_t tx;
        if (mxd_deserialize_transaction(data, len, &tx) != 0) return 0;
        re = mxd_serialize_transaction(&tx, &re_len);
        if (!re) {
            not_evaluated();
        } else if (tx.input_count > 0 && re_len == len && memcmp(re, data, len) == 0) {
            tx.is_coinbase = 0;
            ok = (mxd_calculate_tx_hash(&tx, id) == 0 && memcmp(id, tx.tx_hash, 64) == 0);
        }
        mxd_free_transaction(&tx);
    } else if (version == 3) {
        mxd_transaction_v3_t tx;
        if (mxd_deserialize_transaction_v3_from_block(data, len, &tx) != 0) return 0;
        re = mxd_serialize_transaction_v3_for_block(&tx, &re_len);
        if (!re) {
            not_evaluated();
        } else if (re_len == len && memcmp(re, data, len) == 0) {
            ok = (mxd_calculate_tx_hash_v3(&tx, id) == 0 && memcmp(id, tx.tx_hash, 64) == 0);
        }
        mxd_free_transaction_v3(&tx);
    }
    free(re);
    return ok;
}

static int body_is_unambiguous(const mxd_block_t *block) {
    if (block->transaction_count > 0 && !block->transactions) return 0;
    for (uint32_t i = 0; i < block->transaction_count; i++) {
        const mxd_block_transaction_t *e = &block->transactions[i];
        if (!entry_is_canonical(e->data, e->length)) {
            MXD_LOG_ERROR("accept", "Block h=%u: entry %u is not the exact encoding of a transaction with its own identifier",
                          block->height, i);
            return 0;
        }
        for (uint32_t j = 0; j < i; j++) {
            if (block->transactions[j].length == e->length &&
                memcmp(block->transactions[j].data, e->data, e->length) == 0) {
                MXD_LOG_ERROR("accept", "Block h=%u: entries %u and %u are the same transaction", block->height, j, i);
                return 0;
            }
        }
    }
    return 1;
}

/* SHA-512 over the transaction list as the block carries it. Two blocks with
 * the same hash and the same digest are the same block for every purpose of
 * this file; the hash alone is not enough to say so. */
static int body_digest(const mxd_block_t *block, uint8_t out[64]) {
    size_t size = 4;
    if (block->transaction_count > 0 && !block->transactions) return -1;
    for (uint32_t i = 0; i < block->transaction_count; i++) {
        if (!block->transactions[i].data && block->transactions[i].length > 0) return -1;
        size += 4 + block->transactions[i].length;
    }
    uint8_t *buf = malloc(size);
    if (!buf) return not_evaluated();
    uint8_t *p = buf;
    uint32_t n = block->transaction_count;
    *p++ = (uint8_t)(n >> 24); *p++ = (uint8_t)(n >> 16); *p++ = (uint8_t)(n >> 8); *p++ = (uint8_t)n;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t l = (uint32_t)block->transactions[i].length;
        *p++ = (uint8_t)(l >> 24); *p++ = (uint8_t)(l >> 16); *p++ = (uint8_t)(l >> 8); *p++ = (uint8_t)l;
        if (l > 0) memcpy(p, block->transactions[i].data, l);
        p += l;
    }
    int rc = mxd_sha512(buf, size, out);
    free(buf);
    return rc == 0 ? 0 : -1;
}

static int same_body(const mxd_block_t *a, const mxd_block_t *b) {
    if (a->transaction_count != b->transaction_count) return 0;
    for (uint32_t i = 0; i < a->transaction_count; i++) {
        if (a->transactions[i].length != b->transactions[i].length ||
            (a->transactions[i].length > 0 &&
             memcmp(a->transactions[i].data, b->transactions[i].data, a->transactions[i].length) != 0)) {
            return 0;
        }
    }
    return 1;
}

/* ---------------------------------------------------------------------------
 * Rule 6 - validator admission during the foundational phase.
 *
 * Where the network restricts admission, a JOIN entry is valid only for an
 * address on the list of the binary, and an EVICT entry only when a validator
 * of the order committed by the parent signs it against itself or against an
 * address that is not listed. A function of the block, of the order its
 * parent commits and of that table: no balance and no local table is read.
 * ------------------------------------------------------------------------- */

static int join_is_admissible(mxd_network_type_t network, uint32_t height,
                              const mxd_rapid_membership_entry_t *e) {
    return mxd_validator_listed(network, height, e->node_address);
}

static int evict_is_admissible(mxd_network_type_t network, uint32_t height,
                               const mxd_rapid_eviction_entry_t *e,
                               const uint8_t *order, uint32_t order_count) {
    if (!order_contains(order, order_count, e->evictor_addr)) {
        return 0;
    }
    if (memcmp(e->target_addr, e->evictor_addr, MXD_ADDR32_LEN) == 0) {
        return 1;                        /* a validator that leaves */
    }
    return mxd_validator_listed(network, height, e->target_addr) ? 0 : 1;
}

static int verify_admission(const mxd_block_t *block, mxd_network_type_t network,
                            const uint8_t *order, uint32_t order_count) {
    if (!mxd_validator_admission_restricted(network, block->height)) {
        return 0;
    }
    if ((block->rapid_membership_count > 0 && !block->rapid_membership_entries) ||
        (block->rapid_eviction_count > 0 && !block->rapid_eviction_entries)) {
        return -1;
    }
    for (uint32_t i = 0; i < block->rapid_membership_count; i++) {
        if (!join_is_admissible(network, block->height, &block->rapid_membership_entries[i])) {
            MXD_LOG_ERROR("accept", "Block h=%u: JOIN entry %u is for an address that is not on the admission list",
                          block->height, i);
            return -1;
        }
    }
    for (uint32_t i = 0; i < block->rapid_eviction_count; i++) {
        if (!evict_is_admissible(network, block->height, &block->rapid_eviction_entries[i], order, order_count)) {
            MXD_LOG_ERROR("accept", "Block h=%u: EVICT entry %u is not signed by a validator of the committed order, or evicts a listed validator other than its signer",
                          block->height, i);
            return -1;
        }
    }
    return 0;
}

/* Test hook: the n-th read of a parent from now fails, as a read error
 * would (0 disarms it). The only way to reach, in a test, the paths that
 * handle a block whose parent cannot be read at that moment. */
static int g_fail_parent_read = 0;

void mxd_test_fail_parent_read(int nth) {
    g_fail_parent_read = nth;
}

static int parent_read_fails(void) {
    return (g_fail_parent_read > 0 && --g_fail_parent_read == 0) ? 1 : 0;
}

#define VERIFY_NO_PARENT 1

/* Rules 1 and 4. Returns 0 when the block satisfies them (and hands its
 * parent to the caller when parent_out is given), VERIFY_NO_PARENT when the
 * parent is not known here, -1 when the block breaks a rule. */
static int verify_block(const mxd_block_t *block, mxd_block_t *parent_out) {
    if (!block || block->height == 0) {
        return -1;
    }

    /* 1.1 The version is the one its height requires. */
    mxd_network_type_t network = mxd_get_network_type();
    if (!mxd_is_valid_block_version(block->version, block->height, network)) {
        MXD_LOG_ERROR("accept", "Block h=%u: version %u, but its height requires %u",
                      block->height, block->version,
                      mxd_get_required_protocol_version(block->height, network));
        return -1;
    }

    /* A checkpointed height admits one block only. */
    if (!mxd_checkpoint_allows(network, block->height, block->block_hash)) {
        MXD_LOG_ERROR("accept", "Block h=%u is not the checkpointed block of its height", block->height);
        return -1;
    }

    /* 1.2 The identity of the block: the hash it carries is the hash of its
     * header, and the header commits to the body through the roots. */
    uint8_t computed[64];
    if (mxd_calculate_block_hash(block, computed) != 0 ||
        memcmp(computed, block->block_hash, 64) != 0) {
        MXD_LOG_ERROR("accept", "Block h=%u: the hash it carries is not the hash of its header", block->height);
        return -1;
    }
    if (mxd_verify_block_roots(block) != 0) {
        return -1;
    }
    if (!body_is_unambiguous(block)) {
        return -1;
    }
    /* 1.2 (cont.) The block commits the order of its children. A block that
     * commits none can have no valid child: the chain would end at it. */
    {
        uint8_t *own = malloc((size_t)MXD_MAX_PROPOSER_ORDER * MXD_ADDR32_LEN);
        uint32_t own_count = 0;
        if (!own) return not_evaluated();
        int commits = (mxd_compute_proposer_order_from_parent(block, own, MXD_MAX_PROPOSER_ORDER, &own_count) == 0 &&
                       own_count > 0);
        free(own);
        if (!commits) {
            MXD_LOG_ERROR("accept", "Block h=%u commits no validator order for its children", block->height);
            return -1;
        }
    }

    /* 1.3 The parent is the block named by prev_block_hash, read by hash: a
     * candidate on another branch is checked against its own parent, not
     * against whatever the height index holds one below. */
    mxd_block_t parent;
    memset(&parent, 0, sizeof(parent));
    if (parent_read_fails() || mxd_retrieve_block_by_hash(block->prev_block_hash, &parent) != 0) {
        MXD_LOG_WARN("accept", "Block h=%u: its parent is not known here; not evaluated", block->height);
        return VERIFY_NO_PARENT;
    }
    int rc = -1;
    uint8_t *order = NULL;
    uint32_t order_count = 0;
    if (parent.height != block->height - 1) {
        MXD_LOG_ERROR("accept", "Block h=%u names a parent stored at h=%u", block->height, parent.height);
        goto done;
    }
    /* The parent of the first v12 block is a pre-v12 block, stored by paths
     * that did not recompute its hash from its header or its roots from its
     * content. Its validator_scores are the order this block is judged
     * against, so the stored copy must be the block its hash names: a copy
     * with other scores is not what its proposer signed. If it is not, the
     * fault is in this node's copy, not in the block offered. (Genesis is
     * left out: its content was assembled before its roots meant this.) */
    if (!mxd_v12_applies(parent.height) && parent.height > 0) {
        uint8_t parent_hash[64];
        if (mxd_calculate_block_hash(&parent, parent_hash) != 0 ||
            memcmp(parent_hash, block->prev_block_hash, 64) != 0 ||
            mxd_verify_block_roots(&parent) != 0) {
            MXD_LOG_ERROR("accept", "Block h=%u: this node's copy of its parent (h=%u) is not the block its hash names; that block must be fetched again",
                          block->height, parent.height);
            not_evaluated();
            goto done;
        }
    }
    /* 5.7 Time does not run backwards along the chain. The day of the bridge
     * cap is taken from this timestamp; without the rule a block could pick
     * an earlier, unused day. Nothing is compared with the local clock. */
    if (block->timestamp < parent.timestamp) {
        MXD_LOG_ERROR("accept", "Block h=%u: its timestamp is earlier than its parent's", block->height);
        goto done;
    }

    /* 1.4 The committed order of the block comes from the parent. If it
     * cannot be derived the block is rejected, not waved through. */
    order = malloc((size_t)MXD_MAX_PROPOSER_ORDER * MXD_ADDR32_LEN);
    if (!order) {
        not_evaluated();
        goto done;
    }
    if (mxd_compute_proposer_order_from_parent(&parent, order, MXD_MAX_PROPOSER_ORDER, &order_count) != 0 ||
        order_count == 0) {
        MXD_LOG_ERROR("accept", "Block h=%u: the committed order cannot be derived from its parent", block->height);
        goto done;
    }

    /* 1.5 The proposer is the primary of that order or one of its fallbacks. */
    if (!proposer_is_admissible(order, order_count, block->height, block->proposer_id)) {
        MXD_LOG_ERROR("accept", "Block h=%u: its proposer is neither the primary nor a fallback of the committed order", block->height);
        goto done;
    }

    /* 6. The JOIN/EVICT entries respect the admission list of the network. */
    if (verify_admission(block, network, order, order_count) != 0) {
        goto done;
    }

    /* 1.6 - 1.8 The proposer signed position 0, every signer belongs to the
     * order and every signature verifies. No clock is involved. */
    if (verify_chain_against_parent(block, &parent, order, order_count) != 0) {
        goto done;
    }

    /* 1.9 The JOIN/EVICT entries are authentic (signature and address
     * derivation; a JOIN is a Dilithium5 identity since v10). Checked last:
     * these are the expensive signatures, and by now the block is known to
     * come from a proposer of the committed order. */
    if (mxd_verify_block_validator_entries(block) != 0) {
        goto done;
    }

    rc = 0;
done:
    free(order);
    if (rc == 0 && parent_out) {
        *parent_out = parent;            /* ownership moves to the caller */
    } else {
        mxd_free_block(&parent);
    }
    return rc;
}

int mxd_v12_verify_block(const mxd_block_t *block) {
    return verify_block(block, NULL) == 0 ? 0 : -1;
}

/* ---------------------------------------------------------------------------
 * Rule 2 - the transactions of the block, validated in block order against a
 * view of the state left by the parent. Each valid transaction leaves its
 * effects in the view before the next one is looked at; the first invalid one
 * makes the block invalid and the view is dropped.
 * ------------------------------------------------------------------------- */

#define UNDO_KEY_PREFIX         "undo:"
#define UNDO_KEY_PREFIX_LEN     5
#define UNDO_KEY_LEN            (UNDO_KEY_PREFIX_LEN + 64)
#define BRIDGE_TX_KEY_LEN       (10 + 32)      /* "bridge_tx:" + source_tx_hash */
#define BRIDGE_AUTH_KEY_LEN     (12 + 64)      /* "bridge_auth:" + contract hash */
#define ORACLE_SET_KEY          "admin:oracle_set"
#define ORACLE_SET_KEY_LEN      16

#define BRIDGE_DAY_KEY_LEN      (11 + 4)       /* "bridge_day:" + day (u32 BE) */

typedef struct {
    mxd_state_view_t   *view;
    const mxd_block_t  *block;
    const mxd_block_t  *parent;
    uint64_t            supply;      /* running total supply */
    mxd_network_type_t  network;
    mxd_bridge_limits_t limits;      /* bridge caps in force at this height */
    uint8_t             chain_id[32];/* identifier of this chain (from its genesis) */
    int                 have_chain_id;
} body_ctx_t;

static void body_ctx_init(body_ctx_t *c, mxd_state_view_t *view, const mxd_block_t *block,
                          const mxd_block_t *parent) {
    memset(c, 0, sizeof(*c));
    c->view = view;
    c->block = block;
    c->parent = parent;
    c->supply = parent->total_supply;
    c->network = mxd_get_network_type();
    c->limits = mxd_get_bridge_limits(c->network, block->height);

    /* SHA-512(genesis hash)[0..31]. Read here rather than through
     * mxd_get_chain_id, which answers with zeros when genesis is missing. */
    mxd_block_t genesis;
    memset(&genesis, 0, sizeof(genesis));
    if (mxd_retrieve_block_by_height(0, &genesis) == 0) {
        uint8_t full[64];
        if (mxd_sha512(genesis.block_hash, 64, full) == 0) {
            memcpy(c->chain_id, full, 32);
            c->have_chain_id = 1;
        }
        mxd_free_block(&genesis);
    } else {
        not_evaluated();     /* a database without its genesis cannot judge a mint */
    }
}

static int view_utxo_lookup(void *ctx, const uint8_t tx_hash[64], uint32_t output_index,
                            uint8_t owner[32], mxd_amount_t *amount, int *is_spent) {
    mxd_utxo_t utxo;
    memset(&utxo, 0, sizeof(utxo));
    if (uget((mxd_state_view_t *)ctx, tx_hash, output_index, &utxo) != 0) {
        return -1;
    }
    memcpy(owner, utxo.owner_key, 32);
    *amount = utxo.amount;
    *is_spent = utxo.is_spent ? 1 : 0;
    mxd_free_utxo(&utxo);
    return 0;
}

/* Create one output in the view. An unspent output already stored under the
 * same key is never overwritten: with canonical identifiers that cannot
 * happen for a valid transaction, and it must not be a way to destroy
 * somebody else's coins. (Defined on unspent outputs only: spent records may
 * have been pruned on some nodes and not on others.) */
static int create_output(body_ctx_t *c, const uint8_t tx_hash[64], uint32_t index,
                         const uint8_t owner[32], mxd_amount_t amount) {
    mxd_utxo_t existing;
    memset(&existing, 0, sizeof(existing));
    int have = uget(c->view, tx_hash, index, &existing);
    if (have < 0) return -1;
    if (have == 0) {
        int unspent = !existing.is_spent;
        mxd_free_utxo(&existing);
        if (unspent) {
            MXD_LOG_ERROR("accept", "Block h=%u: an output would overwrite an existing unspent output", c->block->height);
            return -1;
        }
    }
    mxd_utxo_t utxo;
    memset(&utxo, 0, sizeof(utxo));
    memcpy(utxo.tx_hash, tx_hash, 64);
    utxo.output_index = index;
    memcpy(utxo.owner_key, owner, 32);
    utxo.amount = amount;
    utxo.required_signatures = 1;
    return uput(c->view, &utxo);
}

/* A v2 transfer. */
static int apply_transfer(body_ctx_t *c, uint32_t index, const uint8_t *data, size_t len) {
    mxd_transaction_t tx;
    if (mxd_deserialize_transaction(data, len, &tx) != 0) {
        MXD_LOG_ERROR("accept", "Block h=%u: transaction %u does not parse", c->block->height, index);
        return -1;
    }
    int rc = -1;

    /* 2.1 Exact encoding: what was parsed serializes back to the same bytes. */
    size_t re_len = 0;
    uint8_t *re = mxd_serialize_transaction(&tx, &re_len);
    if (!re) not_evaluated();
    int exact = (re != NULL && re_len == len && memcmp(re, data, len) == 0);
    free(re);
    if (!exact) {
        MXD_LOG_ERROR("accept", "Block h=%u: transaction %u is not in its exact encoding", c->block->height, index);
        goto out;
    }

    /* 2.3 Nothing is created out of nothing after genesis. */
    if (tx.input_count == 0) {
        MXD_LOG_ERROR("accept", "Block h=%u: transaction %u has no inputs", c->block->height, index);
        goto out;
    }
    tx.is_coinbase = 0;

    /* 2.5 The identifier on the wire is the identifier of the content. */
    uint8_t canonical[64];
    if (mxd_calculate_tx_hash(&tx, canonical) != 0 || memcmp(canonical, tx.tx_hash, 64) != 0) {
        MXD_LOG_ERROR("accept", "Block h=%u: transaction %u carries an identifier that is not the hash of its content",
                      c->block->height, index);
        goto out;
    }

    /* 2.4, 2.6, 2.7 The rule set of admission, over the view. */
    if (mxd_validate_transaction_against(&tx, view_utxo_lookup, c->view) != 0) {
        MXD_LOG_ERROR("accept", "Block h=%u: transaction %u is not valid against the state left by the parent",
                      c->block->height, index);
        goto out;
    }

    /* Effects. The sums cannot overflow: validation checked them. */
    uint64_t in_sum = 0, out_sum = 0;
    for (uint32_t i = 0; i < tx.input_count; i++) {
        mxd_utxo_t utxo;
        memset(&utxo, 0, sizeof(utxo));
        if (uget(c->view, tx.inputs[i].prev_tx_hash, tx.inputs[i].output_index, &utxo) != 0) {
            goto out;
        }
        in_sum += utxo.amount;
        utxo.is_spent = 1;
        int put = uput(c->view, &utxo);
        mxd_free_utxo(&utxo);
        if (put != 0) goto out;
    }
    for (uint32_t i = 0; i < tx.output_count; i++) {
        out_sum += tx.outputs[i].amount;
        if (create_output(c, canonical, i, tx.outputs[i].recipient_addr, tx.outputs[i].amount) != 0) {
            goto out;
        }
    }

    /* 2.9 Whatever the inputs carry beyond the outputs (the tip and any
     * unassigned remainder) leaves the supply. */
    uint64_t burned = in_sum - out_sum;
    c->supply = (burned > c->supply) ? 0 : c->supply - burned;

    rc = 0;
out:
    mxd_free_transaction(&tx);
    return rc;
}

/* The oracle set recorded on chain, as the view has it. 0 = present,
 * 1 = no set recorded, -1 = error or unreadable. */
static int view_oracle_set(mxd_state_view_t *view, mxd_oracle_pubkey_entry_t **set,
                           uint32_t *count, uint32_t *threshold) {
    *set = NULL; *count = 0; *threshold = 0;
    uint8_t *val = NULL;
    size_t len = 0;
    int rc = vget(view, (const uint8_t *)ORACLE_SET_KEY, ORACLE_SET_KEY_LEN, &val, &len);
    if (rc != 0) return rc;
    rc = mxd_parse_oracle_set(val, len, set, count, threshold);
    free(val);
    return rc == 0 ? 0 : -1;
}

static void bridge_tx_key(const uint8_t source_tx_hash[32], uint8_t key[BRIDGE_TX_KEY_LEN]) {
    memcpy(key, "bridge_tx:", 10);
    memcpy(key + 10, source_tx_hash, 32);
}

/* A bridge mint: the only way coins are created after genesis. */
static int apply_bridge_mint(body_ctx_t *c, uint32_t index, const mxd_transaction_v3_t *tx) {
    const mxd_bridge_payload_t *bridge = tx->payload.bridge;
    if (!bridge) return -1;

    /* 5.1 The source chain is the one of this network. */
    uint32_t chain_id_be;
    memcpy(&chain_id_be, bridge->source_chain_id, sizeof(uint32_t));
    uint32_t source_chain = ntohl(chain_id_be);
    if (!mxd_bridge_source_chain_allowed(c->network, source_chain)) {
        MXD_LOG_ERROR("accept", "Block h=%u: mint %u names source chain %u, which is not the source chain of this network",
                      c->block->height, index, source_chain);
        return -1;
    }
    /* 5.2 The attestation was made for this chain. */
    if (!c->have_chain_id || memcmp(bridge->mxd_chain_id, c->chain_id, 32) != 0) {
        MXD_LOG_ERROR("accept", "Block h=%u: mint %u was attested for another MXD chain", c->block->height, index);
        return -1;
    }
    /* 5.3 The bridge contract is authorized on chain, as the view has it. */
    {
        uint8_t auth_key[BRIDGE_AUTH_KEY_LEN];
        memcpy(auth_key, "bridge_auth:", 12);
        memcpy(auth_key + 12, bridge->bridge_contract, 64);
        uint8_t *auth = NULL;
        size_t auth_len = 0;
        int have = vget(c->view, auth_key, sizeof(auth_key), &auth, &auth_len);
        int authorized = (have == 0 && auth_len > 0 && auth[0] == '1');
        free(auth);
        if (have < 0) return -1;
        if (!authorized) {
            MXD_LOG_ERROR("accept", "Block h=%u: mint %u comes from a bridge contract that is not authorized on chain",
                          c->block->height, index);
            return -1;
        }
    }
    /* 5.6 Per-mint cap. */
    if (c->limits.max_per_mint > 0 && bridge->amount > c->limits.max_per_mint) {
        MXD_LOG_ERROR("accept", "Block h=%u: mint %u exceeds the per-mint cap", c->block->height, index);
        return -1;
    }
    uint8_t zero_addr[MXD_ADDR32_LEN] = {0};
    if (bridge->amount == 0 || memcmp(bridge->recipient_addr, zero_addr, MXD_ADDR32_LEN) == 0) {
        MXD_LOG_ERROR("accept", "Block h=%u: mint %u has no amount or no recipient", c->block->height, index);
        return -1;
    }
    if (tx->input_count != 0 || tx->output_count != 1 || !tx->outputs ||
        memcmp(tx->outputs[0].recipient_addr, bridge->recipient_addr, MXD_ADDR32_LEN) != 0 ||
        tx->outputs[0].amount != bridge->amount) {
        MXD_LOG_ERROR("accept", "Block h=%u: mint %u does not have exactly the output its payload names", c->block->height, index);
        return -1;
    }

    /* 5.4 Attestations, against the oracle set recorded on chain as the view
     * has it. Without a recorded set there is nothing to attest against: the
     * node configuration is not consulted. */
    mxd_oracle_pubkey_entry_t *set = NULL;
    uint32_t set_count = 0, threshold = 0;
    if (view_oracle_set(c->view, &set, &set_count, &threshold) < 0) return -1;
    int attested = mxd_verify_bridge_attestations(bridge, set, set_count, threshold, 0);
    mxd_free_oracle_set(set, set_count);
    if (attested != 0) {
        MXD_LOG_ERROR("accept", "Block h=%u: mint %u is not attested by the oracle set", c->block->height, index);
        return -1;
    }

    /* One mint per source transaction. The mark lives in the view: it exists
     * only if the block that wrote it is part of the chain. */
    uint8_t key[BRIDGE_TX_KEY_LEN];
    bridge_tx_key(bridge->source_tx_hash, key);
    int marked = vget(c->view, key, sizeof(key), NULL, NULL);
    if (marked < 0) return -1;
    if (marked == 0) {
        MXD_LOG_ERROR("accept", "Block h=%u: mint %u repeats a source transaction already minted", c->block->height, index);
        return -1;
    }
    uint8_t mark[68];
    memcpy(mark, tx->tx_hash, 64);
    uint32_t height = c->block->height;
    memcpy(mark + 64, &height, 4);
    if (vput(c->view, key, sizeof(key), mark, sizeof(mark)) != 0) return -1;

    if (create_output(c, tx->tx_hash, 0, tx->outputs[0].recipient_addr, tx->outputs[0].amount) != 0) {
        return -1;
    }

    /* 5.6 Per-day cap: the mints of the UTC day of this block. The counter
     * is chain state: it is in the view, in the batch and in the undo record. */
    {
        uint32_t day = (uint32_t)(c->block->timestamp / 86400ULL);
        uint8_t day_key[BRIDGE_DAY_KEY_LEN];
        memcpy(day_key, "bridge_day:", 11);
        day_key[11] = (uint8_t)(day >> 24); day_key[12] = (uint8_t)(day >> 16);
        day_key[13] = (uint8_t)(day >> 8);  day_key[14] = (uint8_t)day;
        uint8_t *val = NULL;
        size_t val_len = 0;
        int have = vget(c->view, day_key, sizeof(day_key), &val, &val_len);
        if (have < 0) return -1;
        uint64_t minted = 0;
        if (have == 0 && val_len == 8) {
            for (int i = 0; i < 8; i++) minted = (minted << 8) | val[i];
        }
        free(val);
        if (bridge->amount > UINT64_MAX - minted) return -1;
        minted += bridge->amount;
        if (c->limits.max_per_day > 0 && minted > c->limits.max_per_day) {
            MXD_LOG_ERROR("accept", "Block h=%u: mint %u exceeds the per-day cap", c->block->height, index);
            return -1;
        }
        uint8_t out[8];
        for (int i = 0; i < 8; i++) out[i] = (uint8_t)(minted >> (56 - 8 * i));
        if (vput(c->view, day_key, sizeof(day_key), out, sizeof(out)) != 0) return -1;
    }

    /* 5.6 Cumulative cap, with checked arithmetic. */
    if (bridge->amount > UINT64_MAX - c->supply ||
        c->supply + bridge->amount > c->limits.max_total_supply) {
        MXD_LOG_ERROR("accept", "Block h=%u: mint %u would take the total supply over its cap", c->block->height, index);
        return -1;
    }
    c->supply += bridge->amount;
    return 0;
}

/* An admin transaction: bridge contract registry and oracle set. */
static int apply_admin(body_ctx_t *c, uint32_t index, const mxd_transaction_v3_t *tx) {
    const mxd_admin_payload_t *admin = tx->payload.admin;
    if (!admin) return -1;

    /* 5.9 Signed by the oracle set recorded on chain, as the view has it.
     * The one thing the configured list is still good for is to record the
     * first set of a chain that has none. */
    mxd_oracle_pubkey_entry_t *set = NULL;
    uint32_t set_count = 0, threshold = 0;
    int have_set = view_oracle_set(c->view, &set, &set_count, &threshold);
    if (have_set < 0) return -1;
    int bootstrap = (have_set == 1 && admin->op_type == MXD_TX_TYPE_ADMIN_UPDATE_ORACLE_SET);
    int ok = mxd_admin_tx_check_with_set(tx, set, set_count, bootstrap);
    mxd_free_oracle_set(set, set_count);
    if (ok != 0) {
        MXD_LOG_ERROR("accept", "Block h=%u: admin transaction %u is not signed by the oracle set", c->block->height, index);
        return -1;
    }

    /* 5.8 A (signer, nonce) pair authorizes one admin transaction, ever. */
    for (uint32_t i = 0; i < admin->sig_count; i++) {
        uint8_t key[MXD_ADMIN_NONCE_KEY_LEN];
        if (mxd_admin_nonce_key(&admin->sigs[i], admin->nonce, key) != 0) return -1;
        int used = vget(c->view, key, sizeof(key), NULL, NULL);
        if (used < 0) return -1;
        if (used == 0) {
            MXD_LOG_ERROR("accept", "Block h=%u: admin transaction %u reuses a nonce already spent by one of its signers",
                          c->block->height, index);
            return -1;
        }
    }

    if (admin->op_type == MXD_TX_TYPE_ADMIN_AUTHORIZE_BRIDGE ||
        admin->op_type == MXD_TX_TYPE_ADMIN_REVOKE_BRIDGE) {
        uint8_t key[BRIDGE_AUTH_KEY_LEN];
        memcpy(key, "bridge_auth:", 12);
        memcpy(key + 12, admin->bridge_contract, 64);
        int w = (admin->op_type == MXD_TX_TYPE_ADMIN_AUTHORIZE_BRIDGE)
            ? vput(c->view, key, sizeof(key), (const uint8_t *)"1", 1)
            : vdel(c->view, key, sizeof(key));
        if (w != 0) return -1;
    } else if (admin->op_type == MXD_TX_TYPE_ADMIN_UPDATE_ORACLE_SET) {
        uint8_t *val = NULL;
        size_t val_len = 0;
        if (mxd_admin_oracle_set_value(admin, &val, &val_len) != 0) return -1;
        int w = vput(c->view, (const uint8_t *)ORACLE_SET_KEY, ORACLE_SET_KEY_LEN, val, val_len);
        free(val);
        if (w != 0) return -1;
    } else {
        return -1;
    }

    for (uint32_t i = 0; i < admin->sig_count; i++) {
        uint8_t key[MXD_ADMIN_NONCE_KEY_LEN];
        if (mxd_admin_nonce_key(&admin->sigs[i], admin->nonce, key) != 0) return -1;
        if (vput(c->view, key, sizeof(key), (const uint8_t *)"1", 1) != 0) return -1;
    }
    return 0;
}

static int apply_v3(body_ctx_t *c, uint32_t index, const uint8_t *data, size_t len) {
    mxd_transaction_v3_t tx;
    if (mxd_deserialize_transaction_v3_from_block(data, len, &tx) != 0) {
        MXD_LOG_ERROR("accept", "Block h=%u: transaction %u does not parse", c->block->height, index);
        return -1;
    }
    int rc = -1;

    /* 2.1 Exact encoding. */
    size_t re_len = 0;
    uint8_t *re = mxd_serialize_transaction_v3_for_block(&tx, &re_len);
    if (!re) not_evaluated();
    int exact = (re != NULL && re_len == len && memcmp(re, data, len) == 0);
    free(re);
    if (!exact) {
        MXD_LOG_ERROR("accept", "Block h=%u: transaction %u is not in its exact encoding", c->block->height, index);
        goto out;
    }

    /* 2.5 Canonical identifier. */
    uint8_t canonical[64];
    if (mxd_calculate_tx_hash_v3(&tx, canonical) != 0 || memcmp(canonical, tx.tx_hash, 64) != 0) {
        MXD_LOG_ERROR("accept", "Block h=%u: transaction %u carries an identifier that is not the hash of its content",
                      c->block->height, index);
        goto out;
    }

    /* 2.2 The types a block may carry. BRIDGE_BURN is not one of them: it
     * spent outputs without any signature over the spend. */
    switch (tx.type) {
        case MXD_TX_TYPE_BRIDGE_MINT:
            rc = apply_bridge_mint(c, index, &tx);
            break;
        case MXD_TX_TYPE_ADMIN_AUTHORIZE_BRIDGE:
        case MXD_TX_TYPE_ADMIN_REVOKE_BRIDGE:
        case MXD_TX_TYPE_ADMIN_UPDATE_ORACLE_SET:
            rc = apply_admin(c, index, &tx);
            break;
        default:
            MXD_LOG_ERROR("accept", "Block h=%u: transaction %u is of a type (%d) a block may not carry",
                          c->block->height, index, (int)tx.type);
            break;
    }
out:
    mxd_free_transaction_v3(&tx);
    return rc;
}

static int apply_entry(body_ctx_t *c, uint32_t i) {
    const mxd_block_t *block = c->block;
    const uint8_t *data = block->transactions[i].data;
    size_t len = block->transactions[i].length;
    if (!data || len < 4) {
        MXD_LOG_ERROR("accept", "Block h=%u: transaction entry %u is empty", block->height, i);
        return -1;
    }
    uint32_t version = ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
                       ((uint32_t)data[2] << 8) | (uint32_t)data[3];
    if (version == 2) {
        return apply_transfer(c, i, data, len);
    }
    if (version == 3) {
        return apply_v3(c, i, data, len);
    }
    MXD_LOG_ERROR("accept", "Block h=%u: transaction %u has version %u", block->height, i, version);
    return -1;
}

static int apply_block_body(body_ctx_t *c) {
    const mxd_block_t *block = c->block;
    if (block->transaction_count > 0 && !block->transactions) return -1;

    for (uint32_t i = 0; i < block->transaction_count; i++) {
        if (apply_entry(c, i) != 0) return -1;
    }
    return 0;
}

/* ---------------------------------------------------------------------------
 * Rule 3 - the block and everything it changes land in one batch.
 * ------------------------------------------------------------------------- */

int mxd_v12_rebuild_derived_state(int enforce, mxd_v12_state_report_t *report);

static pthread_mutex_t g_accept_mutex;
static pthread_once_t g_accept_mutex_once = PTHREAD_ONCE_INIT;

static void init_accept_mutex(void) {
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&g_accept_mutex, &attr);
    pthread_mutexattr_destroy(&attr);
}

static void undo_key(const uint8_t block_hash[64], uint8_t key[UNDO_KEY_LEN]) {
    memcpy(key, UNDO_KEY_PREFIX, UNDO_KEY_PREFIX_LEN);
    memcpy(key + UNDO_KEY_PREFIX_LEN, block_hash, 64);
}

/* Validate `block` on top of `parent` inside `view` and, if it is valid, add
 * to the view its state changes, its undo record and its block record under
 * the height and hash keys. Returns 0 with *supply_out set, or -1 with the
 * view exactly as it was. */
static int apply_block_to_view(mxd_state_view_t *view, const mxd_block_t *block,
                               const mxd_block_t *parent, uint64_t *supply_out) {
    body_ctx_t c;
    body_ctx_init(&c, view, block, parent);

    if (mxd_state_view_journal_begin(view) != 0) return not_evaluated();
    if (apply_block_body(&c) != 0) {
        mxd_state_view_journal_rollback(view);
        return -1;
    }
    uint8_t *undo = NULL;
    size_t undo_len = 0;
    if (mxd_state_view_journal_end(view, &undo, &undo_len) != 0) return not_evaluated();

    uint8_t key[UNDO_KEY_LEN];
    undo_key(block->block_hash, key);
    int rc = vput(view, key, sizeof(key), undo, undo_len);
    free(undo);
    if (rc != 0) return -1;

    /* total_supply is not part of the hash: every node computes it. */
    mxd_block_t record = *block;        /* shallow: only the supply differs */
    record.total_supply = c.supply;
    if (mxd_db_view_put_block(view, &record, 1) != 0) return not_evaluated();

    *supply_out = c.supply;
    return 0;
}

/* The key of an identity that joins is recorded when its block becomes
 * part of the chain, whatever brought the block (extension or branch): the
 * signatures it makes later are verified with the key the chain recorded,
 * not with what a table in memory happened to see. */
static void record_join_keys(const mxd_block_t *block) {
    for (uint32_t i = 0; block->rapid_membership_entries && i < block->rapid_membership_count; i++) {
        const mxd_rapid_membership_entry_t *e = &block->rapid_membership_entries[i];
        if (mxd_store_validator_metadata(e->node_address, e->algo_id, e->public_key, e->public_key_length) != 0) {
            MXD_LOG_WARN("accept", "Block h=%u: the key of JOIN entry %u could not be recorded", block->height, i);
        }
    }
}

/* The transactions a stored block carried are no longer pending, here or
 * in the queue of mints and admin transactions: an entry another validator
 * included must not be what this node tries to propose next. */
static void drain_mempool(const mxd_block_t *block) {
    for (uint32_t i = 0; i < block->transaction_count; i++) {
        const uint8_t *data = block->transactions[i].data;
        size_t len = block->transactions[i].length;
        if (!data || len < 4 || data[0] != 0 || data[1] != 0 || data[2] != 0) continue;
        /* v2: version(4) chain_id(4) in(4) out(4) tip(8) ts(8) tx_hash(64) ... */
        if (data[3] == 2 && len >= 96) {
            mxd_remove_from_mempool(data + 32);
        } else if (data[3] == 3) {
            mxd_transaction_v3_t tx;
            if (mxd_deserialize_transaction_v3_from_block(data, len, &tx) == 0) {
                mxd_pending_bridge_remove(&tx);
                mxd_free_transaction_v3(&tx);
            }
        }
    }
}

static void hex_of(const uint8_t *in, size_t n, char *out);

/* An admin transaction is said in the log when its block becomes part of
 * the chain. A v12 block applies it through the view of the block, which
 * speaks only when it refuses; without this line a contract authorized or
 * revoked, or an oracle set replaced, after the activation height would
 * leave no trace on the node. The wording is that of the pre-v12 path, after
 * the height of the block. Returns how many it reported. */
static uint32_t report_admin_entries(const mxd_block_t *block) {
    uint32_t reported = 0;
    for (uint32_t i = 0; i < block->transaction_count; i++) {
        const uint8_t *data = block->transactions[i].data;
        size_t len = block->transactions[i].length;
        if (!data || len < 4 || data[0] != 0 || data[1] != 0 || data[2] != 0 || data[3] != 3) continue;
        mxd_transaction_v3_t tx;
        if (mxd_deserialize_transaction_v3_from_block(data, len, &tx) != 0) continue;
        const mxd_admin_payload_t *admin = tx.payload.admin;
        if (admin && (tx.type == MXD_TX_TYPE_ADMIN_AUTHORIZE_BRIDGE || tx.type == MXD_TX_TYPE_ADMIN_REVOKE_BRIDGE)) {
            char contract_hex[129];
            hex_of(admin->bridge_contract, 64, contract_hex);
            MXD_LOG_INFO("accept", "Block h=%u: Bridge contract %s via admin tx (nonce=%llu): %s",
                         block->height,
                         tx.type == MXD_TX_TYPE_ADMIN_AUTHORIZE_BRIDGE ? "AUTHORIZED" : "REVOKED",
                         (unsigned long long)admin->nonce, contract_hex);
            reported++;
        } else if (admin && tx.type == MXD_TX_TYPE_ADMIN_UPDATE_ORACLE_SET) {
            MXD_LOG_INFO("accept", "Block h=%u: Oracle set UPDATED via admin tx (count=%u, threshold=%u, nonce=%llu)",
                         block->height, admin->oracle_set_count, admin->oracle_set_threshold,
                         (unsigned long long)admin->nonce);
            reported++;
        }
        mxd_free_transaction_v3(&tx);
    }
    return reported;
}

static int chains_equal(const mxd_block_t *a, const mxd_block_t *b) {
    if (a->validation_count != b->validation_count) return 0;
    for (uint32_t i = 0; i < a->validation_count; i++) {
        const mxd_validator_signature_t *x = &a->validation_chain[i];
        const mxd_validator_signature_t *y = &b->validation_chain[i];
        if (memcmp(x->validator_id, y->validator_id, 32) != 0 ||
            x->signature_length != y->signature_length ||
            memcmp(x->signature, y->signature, x->signature_length) != 0) {
            return 0;
        }
    }
    return 1;
}

/* ---------------------------------------------------------------------------
 * Rule 3 (second half) - reorganization through the validated path.
 *
 * A block that does not extend the tip belongs to another branch: a sibling
 * of a block of the chain, or a descendant of one. Its branch replaces the
 * local one only if it wins the fork choice AND every block of it validates
 * against the state, in order, exactly like an appended block. Everything
 * happens in one view: the local blocks above the common ancestor are undone
 * with their undo records, the branch is applied on top, and the whole thing
 * is committed in one batch. If any block of the branch is invalid, nothing
 * changes and the candidate is remembered as invalid.
 * ------------------------------------------------------------------------- */

#define INVALID_KEY_PREFIX      "invalid:"
#define INVALID_KEY_PREFIX_LEN  8
#define INVALID_KEY_LEN         (INVALID_KEY_PREFIX_LEN + 64)
#define MAX_BRANCH_BLOCKS       (MXD_MAX_REORG_DEPTH + 1)

/* The mark is keyed by the block hash AND the transactions the block was
 * judged with: SHA-512(block_hash || body digest). A copy of the block with
 * another body, should one ever pass the checks above, is another key. */
static int invalid_key(const mxd_block_t *block, uint8_t key[INVALID_KEY_LEN]) {
    uint8_t both[128];
    memcpy(both, block->block_hash, 64);
    if (body_digest(block, both + 64) != 0) return -1;
    memcpy(key, INVALID_KEY_PREFIX, INVALID_KEY_PREFIX_LEN);
    return mxd_sha512(both, sizeof(both), key + INVALID_KEY_PREFIX_LEN) == 0 ? 0 : -1;
}

/* A candidate whose branch broke a rule is not evaluated again. */
static int known_invalid(const mxd_block_t *block) {
    uint8_t key[INVALID_KEY_LEN];
    if (invalid_key(block, key) != 0) return 0;
    mxd_state_view_t *view = mxd_state_view_create();
    if (!view) return 0;
    int rc = mxd_state_view_get(view, key, sizeof(key), NULL, NULL);
    mxd_state_view_destroy(view);
    return rc == 0;
}

static void remember_invalid(const mxd_block_t *block) {
    uint8_t key[INVALID_KEY_LEN];
    if (invalid_key(block, key) != 0) return;
    mxd_state_view_t *view = mxd_state_view_create();
    if (!view) return;
    if (mxd_state_view_put(view, key, sizeof(key), (const uint8_t *)"1", 1) == 0) {
        mxd_state_view_commit(view);
    }
    mxd_state_view_destroy(view);
}

/* Keep an authentic block that is not part of the chain under its hash. If
 * the hash is already stored, the stored transactions stay: the received
 * block can only bring a validation chain that is not shorter, and only when
 * its transactions are the stored ones. */
static int keep_alternate(const mxd_block_t *block) {
    mxd_block_t stored;
    memset(&stored, 0, sizeof(stored));
    mxd_block_t record = *block;                 /* shallow */
    int have = (mxd_retrieve_block_by_hash(block->block_hash, &stored) == 0);
    if (have) {
        if (!same_body(&stored, block)) {
            MXD_LOG_ERROR("accept", "Block h=%u: a block with this hash and other transactions is already stored; refused",
                          block->height);
            mxd_free_block(&stored);
            return MXD_ACCEPT_INVALID;
        }
        if (block->validation_count < stored.validation_count || chains_equal(block, &stored)) {
            mxd_free_block(&stored);
            return MXD_ACCEPT_ALTERNATE;         /* nothing to add */
        }
        record = stored;                         /* shallow: stored body, received signatures */
        record.validation_chain = block->validation_chain;
        record.validation_count = block->validation_count;
        record.validation_capacity = block->validation_capacity;
    }
    mxd_state_view_t *view = mxd_state_view_create();
    int ok = (view != NULL && mxd_db_view_put_block(view, &record, 0) == 0 && mxd_state_view_commit(view) == 0);
    mxd_state_view_destroy(view);
    /* A descendant of this block may be signed by an identity that joins in
     * it: its key is recorded with the block, alternate or not. */
    if (ok) record_join_keys(block);
    if (have) mxd_free_block(&stored);
    return ok ? MXD_ACCEPT_ALTERNATE : MXD_ACCEPT_UNEVALUATED;
}

/* Size of the committed order `parent` commits for its children, 0 if none. */
static uint32_t committed_order_size(const mxd_block_t *parent) {
    uint8_t *order = malloc((size_t)MXD_MAX_PROPOSER_ORDER * MXD_ADDR32_LEN);
    uint32_t n = 0;
    if (!order || mxd_compute_proposer_order_from_parent(parent, order, MXD_MAX_PROPOSER_ORDER, &n) != 0) {
        n = 0;
    }
    free(order);
    return n;
}

/* Fork choice between the two branches that leave `ancestor` (MXD-CONS-02
 * section 3), decided at their first blocks, which share the ancestor as parent and
 * so the committed validator set: a block with quorum beats one without;
 * then the one with more signatures; then the longer branch (validators
 * have built on it); then the lower hash. Returns 1 when theirs wins. */
static int branch_wins(const mxd_block_t *ancestor, const mxd_block_t *ours_first, uint32_t ours_len,
                       const mxd_block_t *theirs_first, uint32_t theirs_len) {
    uint32_t n = committed_order_size(ancestor);
    uint32_t quorum = mxd_quorum_threshold(n);
    int ours_q = (n > 0 && ours_first->validation_count >= quorum);
    int theirs_q = (n > 0 && theirs_first->validation_count >= quorum);
    if (theirs_q != ours_q) return theirs_q;
    if (theirs_first->validation_count != ours_first->validation_count) {
        return theirs_first->validation_count > ours_first->validation_count;
    }
    if (theirs_len != ours_len) return theirs_len > ours_len;
    return memcmp(theirs_first->block_hash, ours_first->block_hash, 64) < 0;
}

/* What a block that is not part of the chain carried goes back to where it
 * can be proposed again, if it is still valid on the current state: transfers
 * through the validated admission of the mempool, mints and admin
 * transactions through the check a submission gets. Used for the blocks a
 * reorganization demoted and for a block of this node that was not stored. */
static void requeue_block(const mxd_block_t *b) {
    uint32_t returned = 0, dropped = 0, lost = 0;
    for (uint32_t i = 0; i < b->transaction_count; i++) {
        const uint8_t *data = b->transactions[i].data;
        size_t len = b->transactions[i].length;
        if (!data || len < 4 || data[0] != 0 || data[1] != 0 || data[2] != 0) continue;
        if (data[3] == 2) {
            mxd_transaction_t tx;
            if (mxd_deserialize_transaction(data, len, &tx) != 0) continue;
            if (tx.input_count > 0 && mxd_mempool_admit_transaction(&tx, MXD_PRIORITY_MEDIUM) == 0) {
                returned++;
            } else {
                dropped++;
            }
            mxd_free_transaction(&tx);
        } else if (data[3] == 3) {
            mxd_transaction_v3_t tx;
            if (mxd_deserialize_transaction_v3_from_block(data, len, &tx) != 0) continue;
            t_not_evaluated = 0;
            int judged = mxd_v12_check_pending_mint(&tx);
            if (judged == 0 || t_not_evaluated) {
                /* Valid on the current state, or this node could not judge
                 * it: either way it is not thrown away. */
                if (mxd_queue_bridge_mint(&tx) == 0) returned++; else lost++;
            } else {
                dropped++;
            }
            mxd_free_transaction_v3(&tx);
        }
    }
    if (returned + dropped + lost > 0) {
        MXD_LOG_WARN("accept", "Block h=%u is not part of the chain: %u of its entries went back to the mempool or the pending queue, %u are no longer valid and were dropped, %u could not be queued",
                     b->height, returned, dropped, lost);
    }
}

void mxd_v12_requeue_block(const mxd_block_t *block) {
    if (!block) return;
    requeue_block(block);
}

/* `block` is authentic (verify_block passed, `parent` is its parent) and is
 * not an extension of the tip. Decide whether its branch replaces the local
 * one and, if so, do it. */
static int adopt_branch(const mxd_block_t *block, const mxd_block_t *parent, uint32_t count,
                        uint64_t *out_total_supply) {
    /* The branch, from the candidate back to a block of the chain. */
    const mxd_block_t *path[MAX_BRANCH_BLOCKS];
    mxd_block_t owned[MAX_BRANCH_BLOCKS];
    uint32_t path_len = 0, owned_len = 0;
    mxd_block_t *demoted = NULL;
    uint32_t demoted_count = 0;
    mxd_state_view_t *view = NULL;
    mxd_block_t ours_first;
    memset(&ours_first, 0, sizeof(ours_first));
    int result = MXD_ACCEPT_INVALID;

    path[path_len++] = block;
    const mxd_block_t *cursor = parent;
    while (!mxd_block_is_canonical(cursor)) {
        if (path_len >= MAX_BRANCH_BLOCKS || !mxd_v12_applies(cursor->height)) {
            /* Too long to evaluate here, or it forks below the v12 boundary. */
            result = keep_alternate(block);
            goto done;
        }
        path[path_len++] = cursor;
        memset(&owned[owned_len], 0, sizeof(mxd_block_t));
        if (mxd_retrieve_block_by_hash(cursor->prev_block_hash, &owned[owned_len]) != 0) {
            result = keep_alternate(block);
            goto done;
        }
        cursor = &owned[owned_len++];
    }
    const mxd_block_t *ancestor = cursor;
    uint32_t tip = count - 1;
    uint32_t floor_height = 0;
    int have_floor = mxd_last_checkpoint_height(mxd_get_network_type(), &floor_height);
    if (ancestor->height >= tip || !mxd_v12_applies(ancestor->height + 1) ||
        (have_floor && ancestor->height < floor_height)) {
        /* Nothing to replace, or the blocks to replace are pre-v12 history
         * or sit at or below the last checkpoint. */
        result = keep_alternate(block);
        goto done;
    }
    uint32_t depth = tip - ancestor->height;
    uint32_t theirs_len = block->height - ancestor->height;

    if (mxd_retrieve_block_by_height(ancestor->height + 1, &ours_first) != 0) {
        result = keep_alternate(block);
        goto done;
    }
    if (!branch_wins(ancestor, &ours_first, depth, path[path_len - 1], theirs_len)) {
        result = keep_alternate(block);
        goto done;
    }
    if (depth > MXD_MAX_REORG_DEPTH) {
        /* Beyond the depth cap only a candidate certified by a quorum of the
         * order its own parent commits is followed. */
        uint32_t n = committed_order_size(parent);
        if (n == 0 || block->validation_count < mxd_quorum_threshold(n)) {
            MXD_LOG_WARN("accept", "Block h=%u: its branch would replace %u blocks and it is not quorum-certified; kept as an alternate",
                         block->height, depth);
            result = keep_alternate(block);
            goto done;
        }
    }

    MXD_LOG_WARN("accept", "Reorganization: branch ending at h=%u wins over the local chain; replacing %u block(s) above h=%u",
                 block->height, depth, ancestor->height);

    view = mxd_state_view_create();
    demoted = calloc(depth, sizeof(mxd_block_t));
    if (!view || !demoted) {
        result = MXD_ACCEPT_UNEVALUATED;
        goto done;
    }

    /* Undo the local blocks, tip first. */
    for (uint32_t h = tip; h > ancestor->height; h--) {
        mxd_block_t *b = &demoted[demoted_count];
        if (mxd_retrieve_block_by_height(h, b) != 0) goto unreadable;
        demoted_count++;
        uint8_t key[UNDO_KEY_LEN];
        undo_key(b->block_hash, key);
        uint8_t *undo = NULL;
        size_t undo_len = 0;
        if (mxd_state_view_get(view, key, sizeof(key), &undo, &undo_len) != 0) goto unreadable;
        int rc = mxd_state_view_apply_undo(view, undo, undo_len);
        free(undo);
        if (rc != 0 ||
            mxd_state_view_delete(view, key, sizeof(key)) != 0 ||
            mxd_db_view_delete_height_key(view, h) != 0) {
            goto unreadable;
        }
    }

    /* Apply the branch, oldest block first, each on the state the previous
     * one left. The blocks kept as alternates were authenticated when they
     * were stored; they are authenticated again here, against their parent. */
    {
        mxd_block_t prev = *ancestor;       /* shallow, read-only */
        uint64_t supply = ancestor->total_supply;
        for (uint32_t k = path_len; k-- > 0; ) {
            const mxd_block_t *b = path[k];
            prev.total_supply = supply;
            t_not_evaluated = 0;
            int vb = (b != block) ? verify_block(b, NULL) : 0;
            if (vb == VERIFY_NO_PARENT) {
                not_evaluated();         /* its parent was just read: a read that fails now is a local failure */
            }
            if (vb != 0 || apply_block_to_view(view, b, &prev, &supply) != 0) {
                mxd_state_view_destroy(view);
                view = NULL;
                if (t_not_evaluated) {
                    /* Nothing is known against the branch: it is not marked,
                     * and it is judged again when it is offered again. */
                    MXD_LOG_ERROR("accept", "Reorganization abandoned: block h=%u of the candidate branch could not be evaluated on this node; the local chain is unchanged",
                                  b->height);
                    /* The candidate is authentic: it is kept under its hash,
                     * so the branch can be judged again without waiting for
                     * somebody to send the block once more. */
                    (void)keep_alternate(block);
                    result = MXD_ACCEPT_UNEVALUATED;
                    goto done;
                }
                MXD_LOG_ERROR("accept", "Reorganization abandoned: block h=%u of the candidate branch is not valid; the local chain is unchanged",
                              b->height);
                remember_invalid(block);
                if (b != block) remember_invalid(b);
                result = MXD_ACCEPT_INVALID;
                goto done;
            }
            prev = *b;
        }

        int rc = mxd_db_view_commit_with_height(view, block->height + 1);
        if (rc != 0) {
            result = (rc == MXD_ERR_IO) ? MXD_ERR_IO : MXD_ACCEPT_INVALID;
            goto done;
        }
        if (out_total_supply) *out_total_supply = supply;
    }

    for (uint32_t i = 0; i < block->validation_count; i++) {
        mxd_store_signature(block->height, block->validation_chain[i].validator_id,
                            block->validation_chain[i].signature,
                            block->validation_chain[i].signature_length);
    }
    for (uint32_t k = path_len; k-- > 0; ) record_join_keys(path[k]);
    for (uint32_t k = path_len; k-- > 0; ) (void)report_admin_entries(path[k]);
    for (uint32_t k = 0; k < path_len; k++) drain_mempool(path[k]);
    for (uint32_t d = 0; d < demoted_count; d++) requeue_block(&demoted[d]);
    MXD_LOG_WARN("accept", "Reorganization completed: new tip h=%u with %u signature(s)", block->height, block->validation_count);
    result = MXD_ACCEPT_STORED;
    goto done;

unreadable:
    MXD_LOG_ERROR("accept", "Reorganization abandoned: a local block above h=%u cannot be undone; the local chain is unchanged",
                  ancestor->height);
    result = keep_alternate(block);

done:
    mxd_state_view_destroy(view);
    for (uint32_t i = 0; i < demoted_count; i++) mxd_free_block(&demoted[i]);
    free(demoted);
    for (uint32_t i = 0; i < owned_len; i++) mxd_free_block(&owned[i]);
    mxd_free_block(&ours_first);
    return result;
}

static int accept_locked(const mxd_block_t *block, uint64_t *out_total_supply) {
    uint32_t count = 0;
    t_not_evaluated = 0;
    if (mxd_get_blockchain_height(&count) != 0) return MXD_ACCEPT_UNEVALUATED;
    if (block->height > count) {
        return MXD_ACCEPT_DEFERRED;      /* ahead of the tip: sync brings the blocks in order */
    }
    if (known_invalid(block)) {
        return MXD_ACCEPT_INVALID;       /* its branch already broke a rule here */
    }

    mxd_block_t parent;
    memset(&parent, 0, sizeof(parent));
    int v = verify_block(block, &parent);
    if (v == VERIFY_NO_PARENT) return MXD_ACCEPT_DEFERRED;
    if (v != 0) return t_not_evaluated ? MXD_ACCEPT_UNEVALUATED : MXD_ACCEPT_INVALID;

    int result = MXD_ACCEPT_INVALID;
    mxd_state_view_t *view = NULL;

    if (block->height < count) {
        mxd_block_t existing;
        memset(&existing, 0, sizeof(existing));
        if (mxd_retrieve_block_by_height(block->height, &existing) != 0) {
            result = MXD_ACCEPT_DEFERRED;        /* a gap below the tip: left to sync */
            goto done;
        }
        if (memcmp(existing.block_hash, block->block_hash, 64) == 0) {
            /* The block of the chain, possibly with a validation chain that
             * moved on. The chain it brings has just been verified against
             * the hash; the hash is all it is taken for. What stays stored
             * is the block this node validated and applied, with the
             * signatures of the received copy: the received transactions
             * are never written over the stored ones. */
            result = MXD_ACCEPT_DUPLICATE;
            if (!same_body(&existing, block)) {
                MXD_LOG_ERROR("accept", "Block h=%u: a copy of the block of the chain with other transactions; refused", block->height);
                result = MXD_ACCEPT_INVALID;
            } else if (block->validation_count >= existing.validation_count && !chains_equal(block, &existing)) {
                view = mxd_state_view_create();
                mxd_block_t record = existing;          /* shallow: stored body and supply */
                record.validation_chain = block->validation_chain;
                record.validation_count = block->validation_count;
                record.validation_capacity = block->validation_capacity;
                if (!view || mxd_db_view_put_block(view, &record, 1) != 0 || mxd_state_view_commit(view) != 0) {
                    result = MXD_ACCEPT_UNEVALUATED;
                } else {
                    /* The signatures the block now carries are known to this
                     * node: recorded like the ones of a new block, so the
                     * same signature relayed on its own later is recognized
                     * instead of being tried against the chain again. That
                     * includes this node's own signature, which reaches the
                     * stored block through here. */
                    for (uint32_t i = 0; i < block->validation_count; i++) {
                        mxd_store_signature(block->height, block->validation_chain[i].validator_id,
                                            block->validation_chain[i].signature,
                                            block->validation_chain[i].signature_length);
                    }
                }
            }
            mxd_free_block(&existing);
            goto done;
        }
        mxd_free_block(&existing);

        /* Another block at an occupied height: its branch replaces the local
         * one only through fork choice and full validation. */
        result = adopt_branch(block, &parent, count, out_total_supply);
        goto done;
    }

    /* block->height == count: the block extends the chain if its parent is
     * the tip; otherwise it extends another branch, judged as such. */
    if (!mxd_block_is_canonical(&parent)) {
        result = adopt_branch(block, &parent, count, out_total_supply);
        goto done;
    }

    /* The first v12 block is validated against bridge state, admin state and
     * a supply that are functions of the chain on every node: whatever the
     * pre-v12 paths left out of line is put right before it is applied. */
    if (!mxd_v12_applies(parent.height)) {
        /* The digest of the unspent outputs this node enters v12 with, in
         * its log at the moment of crossing: what was compared at start-up
         * may be several blocks old by now. */
        (void)mxd_v12_utxo_report(NULL, NULL, NULL);
        if (mxd_v12_rebuild_derived_state(1, NULL) != 0) {
            MXD_LOG_ERROR("accept", "Block h=%u: the chain-derived state could not be rebuilt; not applying it", block->height);
            result = MXD_ACCEPT_UNEVALUATED;
            goto done;
        }
        /* The rebuild may have corrected the supply recorded for the parent. */
        mxd_block_t fresh;
        memset(&fresh, 0, sizeof(fresh));
        if (mxd_retrieve_block_by_hash(parent.block_hash, &fresh) != 0) {
            result = MXD_ACCEPT_UNEVALUATED;
            goto done;
        }
        parent.total_supply = fresh.total_supply;
        mxd_free_block(&fresh);
    }

    view = mxd_state_view_create();
    uint64_t supply = 0;
    if (!view) {
        result = MXD_ACCEPT_UNEVALUATED;
        goto done;
    }
    if (apply_block_to_view(view, block, &parent, &supply) != 0) {
        result = t_not_evaluated ? MXD_ACCEPT_UNEVALUATED : MXD_ACCEPT_INVALID;
        goto done;
    }
    int rc = mxd_db_view_commit_with_height(view, count + 1);
    if (rc != 0) {
        result = (rc == MXD_ERR_IO) ? MXD_ERR_IO : MXD_ACCEPT_INVALID;
        goto done;
    }

    for (uint32_t i = 0; i < block->validation_count; i++) {
        mxd_store_signature(block->height, block->validation_chain[i].validator_id,
                            block->validation_chain[i].signature,
                            block->validation_chain[i].signature_length);
    }
    record_join_keys(block);
    (void)report_admin_entries(block);
    drain_mempool(block);
    if (out_total_supply) *out_total_supply = supply;
    result = MXD_ACCEPT_STORED;

done:
    mxd_state_view_destroy(view);
    mxd_free_block(&parent);
    return result;
}

int mxd_accept_block(const mxd_block_t *block, uint64_t *out_total_supply) {
    if (!block || !mxd_v12_applies(block->height)) {
        return MXD_ACCEPT_INVALID;
    }
    pthread_once(&g_accept_mutex_once, init_accept_mutex);
    pthread_mutex_lock(&g_accept_mutex);
    int result = accept_locked(block, out_total_supply);
    pthread_mutex_unlock(&g_accept_mutex);
    return result;
}

/* ---------------------------------------------------------------------------
 * Proposer side: a block that is valid by construction.
 * ------------------------------------------------------------------------- */

/* Takes out of a block being built the JOIN/EVICT entries rule 6 refuses.
 * Returns how many were dropped, -1 if the committed order cannot be derived. */
static int prune_entries(mxd_block_t *block, const mxd_block_t *parent, mxd_network_type_t network) {
    uint8_t *order = malloc((size_t)MXD_MAX_PROPOSER_ORDER * MXD_ADDR32_LEN);
    uint32_t order_count = 0;
    if (!order ||
        mxd_compute_proposer_order_from_parent(parent, order, MXD_MAX_PROPOSER_ORDER, &order_count) != 0) {
        free(order);
        return -1;
    }

    int dropped = 0;
    uint32_t kept = 0;
    if (block->rapid_membership_entries) {
        for (uint32_t i = 0; i < block->rapid_membership_count; i++) {
            if (join_is_admissible(network, block->height, &block->rapid_membership_entries[i])) {
                if (kept != i) {
                    block->rapid_membership_entries[kept] = block->rapid_membership_entries[i];
                }
                kept++;
            } else {
                dropped++;
            }
        }
    }
    block->rapid_membership_count = kept;

    kept = 0;
    if (block->rapid_eviction_entries) {
        for (uint32_t i = 0; i < block->rapid_eviction_count; i++) {
            if (evict_is_admissible(network, block->height, &block->rapid_eviction_entries[i], order, order_count)) {
                if (kept != i) {
                    block->rapid_eviction_entries[kept] = block->rapid_eviction_entries[i];
                }
                kept++;
            } else {
                dropped++;
            }
        }
    }
    block->rapid_eviction_count = kept;

    free(order);
    return dropped;
}

int mxd_v12_prune_block(mxd_block_t *block) {
    if (!block || block->transaction_set_frozen || !mxd_v12_applies(block->height)) {
        return -1;
    }
    mxd_network_type_t network = mxd_get_network_type();
    int check_entries = (block->rapid_membership_count > 0 || block->rapid_eviction_count > 0) &&
                        mxd_validator_admission_restricted(network, block->height);
    if (block->transaction_count == 0 && !check_entries) return 0;

    mxd_block_t parent;
    memset(&parent, 0, sizeof(parent));
    if (mxd_retrieve_block_by_hash(block->prev_block_hash, &parent) != 0) {
        return -1;
    }

    int dropped = 0;
    if (check_entries) {
        dropped = prune_entries(block, &parent, network);
        if (dropped < 0) {
            mxd_free_block(&parent);
            return -1;
        }
    }
    if (block->transaction_count == 0) {
        mxd_free_block(&parent);
        return dropped;
    }

    mxd_state_view_t *view = mxd_state_view_create();
    if (!view) {
        mxd_free_block(&parent);
        return -1;
    }

    body_ctx_t c;
    body_ctx_init(&c, view, block, &parent);

    /* Each entry is applied to a scratch view in block order. One that does
     * not validate is taken back out of the view and out of the block; the
     * ones after it are judged without it. */
    uint32_t kept = 0;
    for (uint32_t i = 0; i < block->transaction_count; i++) {
        uint64_t supply_before = c.supply;
        int ok = 0;
        if (mxd_state_view_journal_begin(view) == 0) {
            if (apply_entry(&c, i) == 0) {
                uint8_t *undo = NULL;
                size_t undo_len = 0;
                ok = (mxd_state_view_journal_end(view, &undo, &undo_len) == 0);
                free(undo);
            } else {
                mxd_state_view_journal_rollback(view);
            }
        }
        if (ok) {
            if (kept != i) {
                block->transactions[kept] = block->transactions[i];
                block->transactions[i].data = NULL;
                block->transactions[i].length = 0;
            }
            kept++;
        } else {
            c.supply = supply_before;
            free(block->transactions[i].data);
            block->transactions[i].data = NULL;
            block->transactions[i].length = 0;
            dropped++;
        }
    }
    block->transaction_count = kept;

    mxd_state_view_destroy(view);
    mxd_free_block(&parent);
    return dropped;
}

/* ---------------------------------------------------------------------------
 * State derived from the chain, rebuilt from the chain.
 *
 * The v12 rules read the bridge marks (bridge_tx:), the authorized contracts
 * (bridge_auth:), the oracle set (admin:oracle_set), the spent admin nonces
 * (admin_nonce:) and the total supply. From the first v12 block on these are
 * maintained exactly, in the same batch as the block. Before it they were
 * written by paths that could leave them out of line with the chain: a mark
 * written for a block that was never stored, admin effects skipped on a node
 * that adopted the block through a reorganization, a contract authorized
 * through the local HTTP route, a supply stored as zero after a failed apply.
 *
 * This walks the pre-v12 chain and recomputes all of it from the block
 * bytes. With enforce == 0 it only reports the differences (start-up); with
 * enforce != 0 it makes the database match (once, before the first v12 block
 * is applied), so that every node enters v12 with the same state.
 * ------------------------------------------------------------------------- */

typedef struct {
    uint8_t *key;
    size_t   key_len;
    uint8_t *val;
    size_t   val_len;
} kv_t;

typedef struct {
    kv_t  *items;
    size_t count;
    size_t capacity;
} kvlist_t;

static kv_t *kv_find(kvlist_t *l, const uint8_t *key, size_t key_len) {
    for (size_t i = 0; i < l->count; i++) {
        if (l->items[i].key_len == key_len && memcmp(l->items[i].key, key, key_len) == 0) {
            return &l->items[i];
        }
    }
    return NULL;
}

static int kv_set(kvlist_t *l, const uint8_t *key, size_t key_len, const uint8_t *val, size_t val_len) {
    kv_t *e = kv_find(l, key, key_len);
    if (!e) {
        if (l->count == l->capacity) {
            size_t cap = l->capacity ? l->capacity * 2 : 16;
            kv_t *grown = realloc(l->items, cap * sizeof(kv_t));
            if (!grown) return -1;
            l->items = grown;
            l->capacity = cap;
        }
        e = &l->items[l->count];
        memset(e, 0, sizeof(*e));
        e->key = malloc(key_len);
        if (!e->key) return -1;
        memcpy(e->key, key, key_len);
        e->key_len = key_len;
        l->count++;
    }
    uint8_t *copy = malloc(val_len ? val_len : 1);
    if (!copy) return -1;
    if (val_len) memcpy(copy, val, val_len);
    free(e->val);
    e->val = copy;
    e->val_len = val_len;
    return 0;
}

static void kv_remove(kvlist_t *l, const uint8_t *key, size_t key_len) {
    kv_t *e = kv_find(l, key, key_len);
    if (!e) return;
    free(e->key);
    free(e->val);
    *e = l->items[l->count - 1];
    l->count--;
}

static void kv_free(kvlist_t *l) {
    for (size_t i = 0; i < l->count; i++) {
        free(l->items[i].key);
        free(l->items[i].val);
    }
    free(l->items);
    memset(l, 0, sizeof(*l));
}

/* Compare the keys the database holds under `prefix` with the expected set.
 * Counts keys that should not be there and keys that are missing; with a
 * view, schedules the corrections in it. An existing key is left as it is
 * unless `match_value` asks for its value to be the expected one. */
static int reconcile_prefix(const char *prefix, kvlist_t *expected, int match_value,
                            mxd_state_view_t *view, uint32_t *stale, uint32_t *missing) {
    size_t plen = strlen(prefix);
    rocksdb_iterator_t *it = rocksdb_create_iterator(mxd_get_rocksdb_db(), mxd_get_rocksdb_readoptions());
    if (!it) return -1;
    int rc = 0;
    uint8_t *seen = calloc(expected->count ? expected->count : 1, 1);
    if (!seen) { rocksdb_iter_destroy(it); return -1; }

    for (rocksdb_iter_seek(it, prefix, plen); rocksdb_iter_valid(it); rocksdb_iter_next(it)) {
        size_t klen = 0, vlen = 0;
        const char *k = rocksdb_iter_key(it, &klen);
        if (klen < plen || memcmp(k, prefix, plen) != 0) break;
        const char *v = rocksdb_iter_value(it, &vlen);
        kv_t *e = kv_find(expected, (const uint8_t *)k, klen);
        if (!e) {
            (*stale)++;
            if (view && mxd_state_view_delete(view, (const uint8_t *)k, klen) != 0) rc = -1;
            continue;
        }
        seen[e - expected->items] = 1;
        if (match_value && (vlen != e->val_len || memcmp(v, e->val, vlen) != 0)) {
            (*missing)++;
            if (view && mxd_state_view_put(view, e->key, e->key_len, e->val, e->val_len) != 0) rc = -1;
        }
    }
    /* A read error in the middle of the prefix is not the end of the prefix. */
    {
        char *err = NULL;
        rocksdb_iter_get_error(it, &err);
        if (err) {
            MXD_LOG_ERROR("accept", "Chain-derived state: reading the keys under %s failed: %s", prefix, err);
            free(err);
            rc = -1;
        }
    }
    rocksdb_iter_destroy(it);

    for (size_t i = 0; i < expected->count; i++) {
        if (seen[i]) continue;
        (*missing)++;
        kv_t *e = &expected->items[i];
        if (view && mxd_state_view_put(view, e->key, e->key_len, e->val, e->val_len) != 0) rc = -1;
    }
    free(seen);
    return rc;
}

/* Supply change of a pre-v12 block as the pre-v12 path computed it, from the
 * block bytes alone: outputs of input-less transfers and of mints add,
 * tips and burns subtract. */
static int64_t legacy_supply_delta(const mxd_block_t *block) {
    int64_t delta = 0;
    for (uint32_t i = 0; i < block->transaction_count; i++) {
        const uint8_t *data = block->transactions[i].data;
        size_t len = block->transactions[i].length;
        if (!data || len < 4) continue;
        uint32_t version = ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
                           ((uint32_t)data[2] << 8) | (uint32_t)data[3];
        if (version == 3) {
            mxd_transaction_v3_t tx;
            if (mxd_deserialize_transaction_v3_from_block(data, len, &tx) != 0) continue;
            if (tx.type == MXD_TX_TYPE_BRIDGE_MINT) {
                for (uint32_t j = 0; j < tx.output_count; j++) delta += (int64_t)tx.outputs[j].amount;
            } else if (tx.type == MXD_TX_TYPE_BRIDGE_BURN) {
                for (uint32_t j = 0; j < tx.output_count; j++) delta -= (int64_t)tx.outputs[j].amount;
            }
            mxd_free_transaction_v3(&tx);
        } else if (version == 2) {
            mxd_transaction_t tx;
            if (mxd_deserialize_transaction(data, len, &tx) != 0) continue;
            if (tx.input_count == 0) {
                for (uint32_t j = 0; j < tx.output_count; j++) delta += (int64_t)tx.outputs[j].amount;
            } else if (tx.voluntary_tip > 0) {
                delta -= (int64_t)tx.voluntary_tip;
            }
            mxd_free_transaction(&tx);
        }
    }
    return delta;
}

static void hex_of(const uint8_t *in, size_t n, char *out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = digits[in[i] >> 4];
        out[2 * i + 1] = digits[in[i] & 0x0f];
    }
    out[2 * n] = '\0';
}

/* What the chain authorizes, by name: the operator reads it here instead of
 * inferring it from a count. `auth` holds the bridge_auth: keys and
 * `oracle_set` the stored form of the set (NULL when there is none). The
 * same lines are written before and after the activation height. */
static void report_authority(const kvlist_t *auth, const uint8_t *oracle_set, size_t oracle_set_len,
                             mxd_v12_state_report_t *report) {
    for (size_t i = 0; i < auth->count; i++) {
        if (auth->items[i].key_len != BRIDGE_AUTH_KEY_LEN) continue;
        char contract_hex[129];
        hex_of(auth->items[i].key + 12, 64, contract_hex);
        MXD_LOG_INFO("accept", "Bridge contract authorized on chain: %s", contract_hex);
        report->authorized_contracts++;
    }
    if (oracle_set) {
        mxd_oracle_pubkey_entry_t *recorded = NULL;
        uint32_t recorded_count = 0, recorded_threshold = 0;
        if (mxd_parse_oracle_set(oracle_set, oracle_set_len, &recorded, &recorded_count, &recorded_threshold) == 0) {
            MXD_LOG_INFO("accept", "Oracle set recorded on chain: %u key(s), a mint needs %u attestation(s)",
                         recorded_count, recorded_threshold);
            report->oracle_keys = recorded_count;
            report->oracle_threshold = recorded_threshold;
            mxd_free_oracle_set(recorded, recorded_count);
        } else {
            MXD_LOG_ERROR("accept", "The oracle set recorded on chain cannot be read: from the v12 activation height no mint is valid");
        }
    }
    if (!oracle_set) {
        MXD_LOG_WARN("accept", "No oracle set is recorded on chain: from the v12 activation height no mint is valid until an UPDATE_ORACLE_SET transaction is in a block");
    }
    if (report->authorized_contracts == 0) {
        MXD_LOG_WARN("accept", "No bridge contract is authorized on chain: from the v12 activation height no mint is valid until an AUTHORIZE_BRIDGE transaction is in a block");
    }
}

/* Past the activation height the state the v12 rules read is not recomputed:
 * the v12 path writes it with each block. A node that restarts there still
 * says what that state holds, read from the database. Nothing is written. */
static int report_stored_authority(uint32_t tip_height, mxd_v12_state_report_t *report) {
    kvlist_t auth = {0};
    uint8_t *oracle_set = NULL;
    size_t oracle_set_len = 0;
    int rc = 0;

    rocksdb_iterator_t *it = rocksdb_create_iterator(mxd_get_rocksdb_db(), mxd_get_rocksdb_readoptions());
    if (!it) return -1;
    for (rocksdb_iter_seek(it, "bridge_auth:", 12); rocksdb_iter_valid(it) && rc == 0; rocksdb_iter_next(it)) {
        size_t klen = 0;
        const char *k = rocksdb_iter_key(it, &klen);
        if (klen < 12 || memcmp(k, "bridge_auth:", 12) != 0) break;
        if (kv_set(&auth, (const uint8_t *)k, klen, (const uint8_t *)"1", 1) != 0) rc = -1;
    }
    {
        char *err = NULL;
        rocksdb_iter_get_error(it, &err);
        if (err) {
            MXD_LOG_ERROR("accept", "Chain-derived state: reading the keys under bridge_auth: failed: %s", err);
            free(err);
            rc = -1;
        }
    }
    rocksdb_iter_destroy(it);

    if (rc == 0) {
        mxd_state_view_t *probe = mxd_state_view_create();
        int have = probe ? mxd_state_view_get(probe, (const uint8_t *)ORACLE_SET_KEY, ORACLE_SET_KEY_LEN,
                                              &oracle_set, &oracle_set_len)
                         : -1;
        mxd_state_view_destroy(probe);
        if (have < 0) rc = -1;
        if (have != 0) { free(oracle_set); oracle_set = NULL; }
    }

    if (rc == 0) {
        MXD_LOG_INFO("accept", "Chain-derived state at h=%u is kept by the v12 rules and is not recomputed (%zu authorized contract(s), oracle set %s)",
                     tip_height, auth.count, oracle_set ? "recorded" : "not recorded");
        report_authority(&auth, oracle_set, oracle_set_len, report);
    }
    free(oracle_set);
    kv_free(&auth);
    return rc;
}

int mxd_v12_rebuild_derived_state(int enforce, mxd_v12_state_report_t *report) {
    mxd_v12_state_report_t local;
    if (!report) report = &local;
    memset(report, 0, sizeof(*report));

    if (!mxd_get_rocksdb_db()) return -1;
    uint32_t count = 0;
    if (mxd_get_blockchain_height(&count) != 0 || count == 0) {
        return 0;                       /* no chain yet: nothing to derive from */
    }
    uint32_t tip_height = count - 1;
    if (mxd_v12_applies(tip_height)) {
        /* Past the boundary the state is kept exact by the v12 path: there
         * is nothing to recompute. What it holds is still said at start-up. */
        report->height = tip_height;
        return enforce ? 0 : report_stored_authority(tip_height, report);
    }
    report->height = tip_height;

    kvlist_t marks = {0}, auth = {0}, nonces = {0}, none = {0};
    uint8_t *oracle_set = NULL;
    size_t oracle_set_len = 0;
    uint64_t supply = 0;
    mxd_block_t tip;
    memset(&tip, 0, sizeof(tip));
    mxd_state_view_t *view = NULL;
    int rc = -1;

    for (uint32_t h = 0; h <= tip_height; h++) {
        mxd_block_t block;
        memset(&block, 0, sizeof(block));
        if (mxd_retrieve_block_by_height(h, &block) != 0) {
            MXD_LOG_ERROR("accept", "Chain-derived state: block %u is missing from the height index", h);
            goto done;
        }
        supply = (uint64_t)((int64_t)supply + legacy_supply_delta(&block));

        for (uint32_t i = 0; i < block.transaction_count; i++) {
            const uint8_t *data = block.transactions[i].data;
            size_t len = block.transactions[i].length;
            if (!data || len < 4 || data[0] != 0 || data[1] != 0 || data[2] != 0 || data[3] != 3) continue;
            mxd_transaction_v3_t tx;
            if (mxd_deserialize_transaction_v3_from_block(data, len, &tx) != 0) continue;
            int bad = 0;
            if (tx.type == MXD_TX_TYPE_BRIDGE_MINT && tx.payload.bridge) {
                uint8_t key[BRIDGE_TX_KEY_LEN];
                bridge_tx_key(tx.payload.bridge->source_tx_hash, key);
                uint8_t mark[68];
                memcpy(mark, tx.tx_hash, 64);
                memcpy(mark + 64, &h, 4);
                bad = kv_set(&marks, key, sizeof(key), mark, sizeof(mark));
            } else if ((tx.type == MXD_TX_TYPE_ADMIN_AUTHORIZE_BRIDGE ||
                        tx.type == MXD_TX_TYPE_ADMIN_REVOKE_BRIDGE ||
                        tx.type == MXD_TX_TYPE_ADMIN_UPDATE_ORACLE_SET) && tx.payload.admin) {
                const mxd_admin_payload_t *admin = tx.payload.admin;
                if (admin->op_type == MXD_TX_TYPE_ADMIN_UPDATE_ORACLE_SET) {
                    uint8_t *val = NULL;
                    size_t val_len = 0;
                    if (mxd_admin_oracle_set_value(admin, &val, &val_len) == 0) {
                        free(oracle_set);
                        oracle_set = val;
                        oracle_set_len = val_len;
                    } else {
                        bad = -1;
                    }
                } else {
                    uint8_t key[BRIDGE_AUTH_KEY_LEN];
                    memcpy(key, "bridge_auth:", 12);
                    memcpy(key + 12, admin->bridge_contract, 64);
                    if (admin->op_type == MXD_TX_TYPE_ADMIN_AUTHORIZE_BRIDGE) {
                        bad = kv_set(&auth, key, sizeof(key), (const uint8_t *)"1", 1);
                    } else {
                        kv_remove(&auth, key, sizeof(key));
                    }
                }
                for (uint32_t s = 0; s < admin->sig_count && !bad; s++) {
                    uint8_t key[MXD_ADMIN_NONCE_KEY_LEN];
                    if (mxd_admin_nonce_key(&admin->sigs[s], admin->nonce, key) == 0) {
                        bad = kv_set(&nonces, key, sizeof(key), (const uint8_t *)"1", 1);
                    }
                }
            }
            mxd_free_transaction_v3(&tx);
            if (bad) { mxd_free_block(&block); goto done; }
        }

        if (h == tip_height) {
            tip = block;                /* keep the tip: its record may need the supply corrected */
        } else {
            mxd_free_block(&block);
        }
    }
    report->supply = supply;

    if (enforce) {
        view = mxd_state_view_create();
        if (!view) goto done;
    }

    uint32_t day_stale = 0, day_missing = 0;
    if (reconcile_prefix("bridge_tx:", &marks, 0, view, &report->marks_stale, &report->marks_missing) != 0 ||
        reconcile_prefix("bridge_auth:", &auth, 1, view, &report->auth_stale, &report->auth_missing) != 0 ||
        reconcile_prefix("admin_nonce:", &nonces, 0, view, &report->nonces_stale, &report->nonces_missing) != 0 ||
        reconcile_prefix("bridge_day:", &none, 0, view, &day_stale, &day_missing) != 0) {
        goto done;
    }

    {
        uint8_t *stored = NULL;
        size_t stored_len = 0;
        mxd_state_view_t *probe = view ? view : mxd_state_view_create();
        if (!probe) goto done;
        int have = mxd_state_view_get(probe, (const uint8_t *)ORACLE_SET_KEY, ORACLE_SET_KEY_LEN, &stored, &stored_len);
        if (!view) mxd_state_view_destroy(probe);
        if (have < 0) goto done;
        int same = oracle_set ? (have == 0 && stored_len == oracle_set_len && memcmp(stored, oracle_set, stored_len) == 0)
                              : (have == 1);
        free(stored);
        if (!same) {
            report->oracle_set_differs = 1;
            if (view) {
                int w = oracle_set
                    ? mxd_state_view_put(view, (const uint8_t *)ORACLE_SET_KEY, ORACLE_SET_KEY_LEN, oracle_set, oracle_set_len)
                    : mxd_state_view_delete(view, (const uint8_t *)ORACLE_SET_KEY, ORACLE_SET_KEY_LEN);
                if (w != 0) goto done;
            }
        }
    }

    if (tip.total_supply != supply) {
        report->supply_differs = 1;
        if (view) {
            mxd_block_t record = tip;       /* shallow: only the supply differs */
            record.total_supply = supply;
            if (mxd_db_view_put_block(view, &record, 1) != 0) goto done;
        }
    }

    int differences = report->marks_stale || report->marks_missing || report->auth_stale || report->auth_missing ||
                      report->nonces_stale || report->nonces_missing || report->oracle_set_differs ||
                      report->supply_differs || day_stale;
    if (differences) {
        MXD_LOG_WARN("accept",
                     "Chain-derived state at h=%u %s: bridge marks not backed by the chain=%u, missing=%u; "
                     "authorized contracts not backed by the chain=%u, missing=%u; admin nonces stale=%u, missing=%u; "
                     "oracle set %s; recorded supply %s (chain says %llu)",
                     tip_height, enforce ? "CORRECTED" : "differs from the chain (will be corrected before the first v12 block)",
                     report->marks_stale, report->marks_missing, report->auth_stale, report->auth_missing,
                     report->nonces_stale, report->nonces_missing,
                     report->oracle_set_differs ? "differs" : "matches",
                     report->supply_differs ? "differs" : "matches", (unsigned long long)supply);
        if (report->auth_stale > 0) {
            MXD_LOG_WARN("accept",
                         "%u bridge contract(s) are authorized on this node only, not by an AUTHORIZE_BRIDGE transaction on chain. "
                         "From the v12 activation height a mint through them is invalid until that transaction is in a block.",
                         report->auth_stale);
        }
    } else {
        MXD_LOG_INFO("accept", "Chain-derived state at h=%u matches the chain (supply %llu, %zu bridge mark(s), %zu authorized contract(s), oracle set %s)",
                     tip_height, (unsigned long long)supply, marks.count, auth.count, oracle_set ? "recorded" : "not recorded");
    }
    report_authority(&auth, oracle_set, oracle_set_len, report);

    if (view && mxd_state_view_commit_durable(view) != 0) goto done;
    rc = 0;

done:
    mxd_state_view_destroy(view);
    mxd_free_block(&tip);
    kv_free(&marks);
    kv_free(&auth);
    kv_free(&nonces);
    free(oracle_set);
    return rc;
}

/* ---------------------------------------------------------------------------
 * Start-up checks.
 * ------------------------------------------------------------------------- */

int mxd_v12_startup_check(uint32_t *checkpoints_verified) {
    if (checkpoints_verified) *checkpoints_verified = 0;
    if (!mxd_get_rocksdb_db()) return -1;
    uint32_t count = 0;
    if (mxd_get_blockchain_height(&count) != 0 || count == 0) {
        return 0;
    }
    mxd_network_type_t network = mxd_get_network_type();

    /* The chain in the database is the checkpointed one. A node that holds
     * another block at a checkpointed height is on another history: it does
     * not start, rather than follow or serve it. */
    /* A check that passes says so: a start-up without a line about a
     * checkpoint must not be read as a start-up that verified it. */
    uint32_t checkpoints = mxd_checkpoint_count(network);
    uint32_t verified = 0;
    if (checkpoints == 0) {
        MXD_LOG_INFO("accept", "Start-up: this network carries no checkpoint");
    }
    for (uint32_t i = 0; i < checkpoints; i++) {
        mxd_checkpoint_t cp;
        if (mxd_checkpoint_get(network, i, &cp) != 0) continue;
        {
            static const uint8_t no_hash[64] = {0};
            if (memcmp(cp.hash, no_hash, 64) == 0) {
                MXD_LOG_ERROR("accept", "Start-up: the checkpoint table of this network has a row (height %u) with an empty hash", cp.height);
                return -1;
            }
        }
        if (cp.height >= count) {
            MXD_LOG_WARN("accept", "Start-up: the chain (tip h=%u) has not reached the checkpoint at height %u; the block of that height is checked when it arrives",
                         count - 1, cp.height);
            continue;
        }
        mxd_block_t block;
        memset(&block, 0, sizeof(block));
        if (mxd_retrieve_block_by_height(cp.height, &block) != 0) {
            MXD_LOG_ERROR("accept", "Start-up: the block at checkpoint height %u is missing", cp.height);
            return -1;
        }
        int same = (memcmp(block.block_hash, cp.hash, 64) == 0);
        mxd_free_block(&block);
        if (!same) {
            MXD_LOG_ERROR("accept", "Start-up: the block at height %u is not the checkpointed block of this network; "
                                    "this database follows another history and must be resynchronized", cp.height);
            return -1;
        }
        verified++;
        {
            char cp_hex[17];
            hex_of(cp.hash, 8, cp_hex);
            MXD_LOG_INFO("accept", "Start-up: the block at height %u is the checkpointed block of this network (%s...)",
                         cp.height, cp_hex);
        }
    }
    if (checkpoints_verified) *checkpoints_verified = verified;

    /* Blocks at v12 heights that are not v12 blocks were produced by a
     * binary without v12 after the activation height: a node upgraded late.
     * The network rejected them. The chain is cut back to the last block
     * every v12 node shares and sync brings the rest. They are pre-v12
     * blocks and are undone the pre-v12 way. */
    mxd_activation_heights_t heights = mxd_get_activation_heights(network);
    uint32_t first_v12 = heights.v12_activation_height > 0 ? heights.v12_activation_height : 1;
    for (uint32_t h = first_v12; h < count; h++) {
        mxd_block_t block;
        memset(&block, 0, sizeof(block));
        if (mxd_retrieve_block_by_height(h, &block) != 0) break;
        uint32_t version = block.version;
        mxd_free_block(&block);
        if (version != mxd_get_required_protocol_version(h, network)) {
            if (h == 0) return -1;
            MXD_LOG_WARN("accept", "Start-up: block %u is a v%u block at a v12 height (%u block(s) built without v12 after the activation); "
                                   "cutting the chain back to h=%u and resynchronizing",
                         h, version, count - h, h - 1);
            if (mxd_rollback_to_height(h - 1) != 0) {
                MXD_LOG_ERROR("accept", "Start-up: could not cut the chain back to h=%u", h - 1);
                return -1;
            }
            return (int)(count - h);
        }
    }
    return 0;
}

/* ---------------------------------------------------------------------------
 * Submission side: would the next block accept this mint?
 * ------------------------------------------------------------------------- */

int mxd_v12_check_pending_mint(const mxd_transaction_v3_t *tx) {
    if (!tx || !mxd_get_rocksdb_db()) return -1;
    uint32_t count = 0;
    if (mxd_get_blockchain_height(&count) != 0 || count == 0 || !mxd_v12_applies(count)) {
        return 0;                       /* the next block is not a v12 block: these rules do not govern it */
    }

    mxd_block_t tip;
    memset(&tip, 0, sizeof(tip));
    if (mxd_retrieve_block_by_height(count - 1, &tip) != 0) return not_evaluated();

    size_t len = 0;
    uint8_t *data = mxd_serialize_transaction_v3_for_block(tx, &len);
    mxd_state_view_t *view = mxd_state_view_create();
    int rc = -1;
    if (data && view) {
        /* The block the mint would go into: next height, on the tip, with
         * the timestamp a proposer would give it now. */
        mxd_block_transaction_t entry;
        entry.data = data;
        entry.length = len;
        mxd_block_t next;
        memset(&next, 0, sizeof(next));
        next.version = MXD_PROTOCOL_VERSION_12;
        next.height = count;
        next.timestamp = mxd_now_ms() / 1000;
        if (next.timestamp < tip.timestamp) next.timestamp = tip.timestamp;
        next.transactions = &entry;
        next.transaction_count = 1;

        body_ctx_t c;
        body_ctx_init(&c, view, &next, &tip);
        rc = (apply_entry(&c, 0) == 0) ? 0 : -1;
    } else {
        not_evaluated();
    }
    mxd_state_view_destroy(view);      /* nothing is written */
    free(data);
    mxd_free_block(&tip);
    return rc;
}

/* ---------------------------------------------------------------------------
 * Start-up report of the unspent outputs.
 * ------------------------------------------------------------------------- */

int mxd_v12_utxo_report(uint8_t digest[64], uint64_t *count, uint64_t *total) {
    uint8_t d[64];
    uint64_t n = 0;
    mxd_amount_t sum = 0;
    if (mxd_utxo_unspent_digest(d, &n, &sum) != 0) {
        MXD_LOG_ERROR("accept", "The unspent outputs of this node could not be read");
        return -1;
    }
    if (digest) memcpy(digest, d, 64);
    if (count) *count = n;
    if (total) *total = (uint64_t)sum;

    static const char digits[] = "0123456789abcdef";
    char hex[129], tip_hex[17];
    for (int i = 0; i < 64; i++) {
        hex[2 * i] = digits[d[i] >> 4];
        hex[2 * i + 1] = digits[d[i] & 0x0f];
    }
    hex[128] = 0;

    uint32_t next = 0;
    mxd_block_t tip;
    memset(&tip, 0, sizeof(tip));
    if (mxd_get_blockchain_height(&next) != 0 || next == 0 ||
        mxd_retrieve_block_by_height(next - 1, &tip) != 0) {
        MXD_LOG_INFO("accept", "Unspent outputs (no chain yet): %llu output(s), %llu base units, digest %s",
                     (unsigned long long)n, (unsigned long long)sum, hex);
        /* A genesis this node creates commits no validator order. Said here,
         * before there is a genesis, and not only when a node restarts. */
        if (mxd_get_network_type() == MXD_NETWORK_DEVNET && mxd_v12_applies(1)) {
            MXD_LOG_WARN("accept", "On this devnet v12 governs block 1. A genesis created by the node commits no validator order, so no block could follow it: start every node with MXD_DEVNET_V12_ACTIVATION_HEIGHT=2 or more");
        }
        return 0;
    }
    for (int i = 0; i < 8; i++) {
        tip_hex[2 * i] = digits[tip.block_hash[i] >> 4];
        tip_hex[2 * i + 1] = digits[tip.block_hash[i] & 0x0f];
    }
    tip_hex[16] = 0;
    /* Below the activation height this is the line the operator compares
     * across the validators: it is written whatever the log level. */
    if (!mxd_v12_applies(tip.height)) {
        MXD_LOG_WARN("accept", "Unspent outputs at h=%u (block %s...): %llu output(s), %llu base units, digest %s",
                     tip.height, tip_hex, (unsigned long long)n, (unsigned long long)sum, hex);
    } else {
        MXD_LOG_INFO("accept", "Unspent outputs at h=%u (block %s...): %llu output(s), %llu base units, digest %s",
                     tip.height, tip_hex, (unsigned long long)n, (unsigned long long)sum, hex);
    }
    /* D-01: a genesis that commits no order cannot be followed by a v12 block. */
    if (tip.height == 0 && mxd_v12_applies(1)) {
        uint8_t *gorder = malloc((size_t)MXD_MAX_PROPOSER_ORDER * MXD_ADDR32_LEN);
        uint32_t gcount = 0;
        if (!gorder || mxd_compute_proposer_order_from_parent(&tip, gorder, MXD_MAX_PROPOSER_ORDER, &gcount) != 0 || gcount == 0) {
            MXD_LOG_ERROR("accept", "The genesis block commits no validator order and v12 governs block 1: no block can follow it. On a devnet, start every node with MXD_DEVNET_V12_ACTIVATION_HEIGHT=2 or more");
        }
        free(gorder);
    }
    if (!mxd_v12_applies(tip.height) && tip.height > 0) {
        /* What the first v12 block is judged against: the tip as its hash
         * names it, committing an order. */
        uint8_t tip_hash[64];
        uint8_t *order = malloc((size_t)MXD_MAX_PROPOSER_ORDER * MXD_ADDR32_LEN);
        uint32_t order_count = 0;
        if (mxd_calculate_block_hash(&tip, tip_hash) != 0 || memcmp(tip_hash, tip.block_hash, 64) != 0 ||
            mxd_verify_block_roots(&tip) != 0) {
            MXD_LOG_ERROR("accept", "The stored tip (h=%u) is not the block its hash names: no v12 block will be accepted on top of this copy; fetch the block again",
                          tip.height);
        } else if (!order ||
                   mxd_compute_proposer_order_from_parent(&tip, order, MXD_MAX_PROPOSER_ORDER, &order_count) != 0 ||
                   order_count == 0) {
            MXD_LOG_ERROR("accept", "The tip (h=%u) commits no validator order: no v12 block can follow it", tip.height);
        }
        free(order);
    }
    if (!mxd_v12_applies(tip.height)) {
        MXD_LOG_WARN("accept", "Compare the line above on every validator before the v12 activation height. Validators at the same block with different digests hold different outputs, and from that height the first transaction that spends one of them splits the chain");
    }
    if ((uint64_t)sum != tip.total_supply) {
        MXD_LOG_WARN("accept", "The unspent outputs of this node add up to %llu base units and the supply recorded for the tip is %llu",
                     (unsigned long long)sum, (unsigned long long)tip.total_supply);
    }
    mxd_free_block(&tip);
    return 0;
}

/* ---------------------------------------------------------------------------
 * Start-up report of the pre-v12 history.
 *
 * A block below the v12 activation height is stored only if its hash and
 * its roots are those of its content (mxd_store_block). That rule is younger
 * than the chain: a block stored by an earlier binary was not checked. This
 * walks the stored pre-v12 blocks and says which do not pass. It changes
 * nothing; a block that fails on this node only is a bad copy to fetch again.
 * ------------------------------------------------------------------------- */

int mxd_v12_history_report(uint32_t *checked_out, uint32_t *mismatched_out) {
    if (checked_out) *checked_out = 0;
    if (mismatched_out) *mismatched_out = 0;
    if (!mxd_get_rocksdb_db()) return -1;
    uint32_t count = 0;
    if (mxd_get_blockchain_height(&count) != 0) return -1;
    uint32_t first_v12 = mxd_get_activation_heights(mxd_get_network_type()).v12_activation_height;
    uint32_t end = count < first_v12 ? count : first_v12;

    uint32_t checked = 0, mismatched = 0;
    for (uint32_t h = 0; h < end; h++) {
        mxd_block_t block;
        memset(&block, 0, sizeof(block));
        if (mxd_retrieve_block_by_height(h, &block) != 0) {
            MXD_LOG_WARN("accept", "Pre-v12 history: block %u is missing from the height index", h);
            mismatched++;
            continue;
        }
        uint8_t hash[64];
        int ok = (mxd_calculate_block_hash(&block, hash) == 0 && memcmp(hash, block.block_hash, 64) == 0 &&
                  mxd_verify_block_roots(&block) == 0);
        mxd_free_block(&block);
        checked++;
        if (!ok) {
            mismatched++;
            if (mismatched <= 16) {
                MXD_LOG_WARN("accept", "Pre-v12 history: the stored block %u does not match its own hash or roots", h);
            }
        }
    }
    if (mismatched == 0) {
        MXD_LOG_INFO("accept", "Pre-v12 history: %u block(s) checked, every one matches its own hash and roots", checked);
    } else {
        MXD_LOG_WARN("accept", "Pre-v12 history: %u block(s) checked, %u do not match their own hash or roots. Compare this line across the validators: a block that fails on every node was produced that way; one that fails on this node only is a bad copy",
                     checked, mismatched);
    }
    if (checked_out) *checked_out = checked;
    if (mismatched_out) *mismatched_out = mismatched;
    return 0;
}

/* ---------------------------------------------------------------------------
 * Start-up report of the admission list (rule 6).
 * ------------------------------------------------------------------------- */

static void hex32(const uint8_t in[32], char out[65]) {
    static const char digits[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[2 * i] = digits[in[i] >> 4];
        out[2 * i + 1] = digits[in[i] & 0x0f];
    }
    out[64] = '\0';
}

int mxd_v12_admission_report(uint32_t *compared) {
    if (compared) *compared = 0;
    mxd_network_type_t network = mxd_get_network_type();
    uint32_t start = 0;
    if (!mxd_validator_admission_start(network, &start)) {
        MXD_LOG_INFO("accept", "Validator admission is not restricted on this network");
        return 0;
    }

    /* The list is read at the height of the next block, or at the height the
     * restriction starts when the chain has not reached it. */
    uint32_t next = 0;
    if (mxd_get_blockchain_height(&next) != 0) {
        next = 0;
    }
    uint32_t at = next > start ? next : start;

    uint32_t rows = mxd_validator_listing_count(network);
    uint32_t listed = 0;
    for (uint32_t i = 0; i < rows; i++) {
        mxd_validator_listing_t row;
        if (mxd_validator_listing_get(network, i, &row) == 0 &&
            at >= row.from_height && (row.until_height == UINT32_MAX || at < row.until_height)) {
            listed++;
        }
    }
    MXD_LOG_INFO("accept", "Validator admission is restricted from height %u: %u address(es) listed at height %u",
                 start, listed, at);
    int empty = (listed == 0);
    if (empty) {
        MXD_LOG_ERROR("accept", "The admission list is empty at height %u: no address can join, and any validator of the committed order can evict any other. A node of a network that restricts admission does not start without its list",
                      at);
    }
    if (next == 0) {
        return empty ? MXD_ADMISSION_EMPTY : 0;
    }

    /* Silence must not mean two things. The comparison either ran, and a
     * line says against how many validators, or it did not, and a line says
     * so. */
    mxd_block_t tip;
    memset(&tip, 0, sizeof(tip));
    if (mxd_retrieve_block_by_height(next - 1, &tip) != 0) {
        MXD_LOG_WARN("accept", "The tip (h=%u) could not be read: the admission list was NOT compared with the validators it commits",
                     next - 1);
        return empty ? MXD_ADMISSION_EMPTY : -1;
    }
    int unlisted = -1;
    uint32_t order_count = 0;
    uint8_t *order = malloc((size_t)MXD_MAX_PROPOSER_ORDER * MXD_ADDR32_LEN);
    if (order &&
        mxd_compute_proposer_order_from_parent(&tip, order, MXD_MAX_PROPOSER_ORDER, &order_count) == 0 &&
        order_count > 0) {
        char hex[65];
        unlisted = 0;
        for (uint32_t i = 0; i < order_count; i++) {
            const uint8_t *addr = order + (size_t)i * MXD_ADDR32_LEN;
            if (!mxd_validator_listed(network, at, addr)) {
                hex32(addr, hex);
                MXD_LOG_WARN("accept", "Validator %s is in the committed order but not on the admission list: another validator can evict it and it cannot join again",
                             hex);
                unlisted++;
            }
        }
        for (uint32_t i = 0; i < rows; i++) {
            mxd_validator_listing_t row;
            if (mxd_validator_listing_get(network, i, &row) != 0 ||
                !mxd_validator_listed(network, at, row.address) ||
                order_contains(order, order_count, row.address)) {
                continue;
            }
            hex32(row.address, hex);
            MXD_LOG_INFO("accept", "Listed address %s is not in the committed order", hex);
        }
        if (compared) *compared = order_count;
        if (unlisted == 0) {
            MXD_LOG_INFO("accept", "The tip (h=%u) commits %u validator(s) and every one of them is on the admission list",
                         next - 1, order_count);
        } else {
            MXD_LOG_WARN("accept", "The tip (h=%u) commits %u validator(s) and %d of them are not on the admission list",
                         next - 1, order_count, unlisted);
        }
    } else {
        MXD_LOG_WARN("accept", "The validator order the tip (h=%u) commits could not be read: the admission list was NOT compared with it",
                     next - 1);
    }
    free(order);
    mxd_free_block(&tip);
    return empty ? MXD_ADMISSION_EMPTY : unlisted;
}
