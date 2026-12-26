/*
 * test_proposer_timeout.c — the fallback-proposer clock runs only with work pending.
 *
 * Two validators; for height 1 the other one is the primary and the local
 * node is fallback #1. Drives the real consensus tick.
 *
 *   A. Idle chain: however long nothing happens, the local node stays at
 *      retry 0. When a transaction then arrives it does NOT propose — the
 *      first slot belongs to the primary alone.
 *   B. Liveness: with the transaction still pending and no block from the
 *      primary for a full slot, the local node becomes fallback #1 and
 *      proposes.
 *   C. A slot that runs out with only uninclusable entries pending does not
 *      pass the turn on.
 */

#include "../include/mxd_blockchain.h"
#include "../include/mxd_blockchain_db.h"
#include "../include/mxd_block_proposer.h"
#include "../include/mxd_mempool.h"
#include "../include/mxd_rsc.h"
#include "../include/mxd_transaction.h"
#include "../include/mxd_utxo.h"
#include "../include/mxd_protocol_version.h"
#include "../include/mxd_crypto.h"
#include "../include/mxd_address.h"
#include "test_utils.h"

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DB_PATH "test_proposer_timeout_db"
#define FUNDS 1000000ULL
#define ONE_SLOT_MS (MXD_PROPOSER_TIMEOUT_MS + 10000)   /* a slot, with margin for wall-clock adjustments */

typedef struct {
    uint8_t pub[32];
    uint8_t priv[64];
    uint8_t addr[32];
} wallet_t;

static wallet_t local, other, alice, bob;
static mxd_rapid_table_t table;
static uint8_t next_seed = 1;

static void make_wallet(wallet_t *w) {
    TEST_ASSERT(mxd_sig_keygen(MXD_SIGALG_ED25519, w->pub, w->priv) == 0, "keygen");
    TEST_ASSERT(mxd_derive_address(MXD_SIGALG_ED25519, w->pub, 32, w->addr) == 0, "derive address");
}

static void fund(const wallet_t *owner, uint8_t out_hash[64]) {
    mxd_utxo_t utxo;
    memset(&utxo, 0, sizeof(utxo));
    memset(utxo.tx_hash, next_seed++, 64);
    utxo.output_index = 0;
    memcpy(utxo.owner_key, owner->addr, 32);
    utxo.amount = FUNDS;
    utxo.required_signatures = 1;
    TEST_ASSERT(mxd_add_utxo(&utxo) == 0, "add utxo");
    memcpy(out_hash, utxo.tx_hash, 64);
}

static void build_tx(mxd_transaction_t *tx, const uint8_t prev[64], mxd_amount_t out) {
    TEST_ASSERT(mxd_create_transaction(tx) == 0, "create tx");
    TEST_ASSERT(mxd_add_tx_input(tx, prev, 0, MXD_SIGALG_ED25519, alice.pub, 32) == 0, "add input");
    tx->inputs[0].amount = 0;
    TEST_ASSERT(mxd_add_tx_output(tx, bob.addr, out) == 0, "add output");
    tx->timestamp = 1790000000ULL;
    TEST_ASSERT(mxd_sign_tx_input(tx, 0, MXD_SIGALG_ED25519, alice.priv) == 0, "sign input");
    TEST_ASSERT(mxd_calculate_tx_hash(tx, tx->tx_hash) == 0, "tx hash");
}

static mxd_node_stake_t *table_nodes[2];
static size_t table_node_count = 0;

static void add_table_node(const wallet_t *w) {
    mxd_node_stake_t *node = calloc(1, sizeof(mxd_node_stake_t));
    TEST_ASSERT(node != NULL, "alloc node");
    TEST_ASSERT(table_node_count < 2, "room for the node");
    table_nodes[table_node_count++] = node;
    for (int i = 0; i < 32; i++) snprintf(node->node_id + i * 2, 3, "%02x", w->addr[i]);
    memcpy(node->node_address, w->addr, 32);
    node->stake_amount = 1000;
    node->active = 1;
    TEST_ASSERT(mxd_add_to_rapid_table(&table, node, NULL) == 0, "validator in the table");
}

/* Genesis committing both validators with equal scores: the committed order is
 * by address, so the primary of height 1 is order[1 % 2], the larger address. */
static void store_genesis(void) {
    uint8_t prev[64] = {0};
    mxd_block_t g;
    memset(&g, 0, sizeof(g));
    TEST_ASSERT(mxd_init_block(&g, prev) == 0, "init genesis");
    g.version = mxd_get_required_protocol_version(0, mxd_get_network_type());
    g.height = 0;
    g.timestamp = 1790000000ULL;
    g.total_supply = 100 * FUNDS;
    memcpy(g.proposer_id, local.addr, 32);
    g.validator_scores = calloc(2, sizeof(mxd_validator_score_entry_t));
    TEST_ASSERT(g.validator_scores != NULL, "alloc scores");
    g.validator_scores_count = 2;
    g.validator_scores_capacity = 2;
    memcpy(g.validator_scores[0].validator_address, local.addr, 32);
    memcpy(g.validator_scores[1].validator_address, other.addr, 32);
    for (int i = 0; i < 2; i++) {
        g.validator_scores[i].stake_amount = 1000;
        g.validator_scores[i].blocks_since_joined = 1;
    }
    TEST_ASSERT(mxd_calculate_merkle_root(&g, g.merkle_root) == 0, "merkle root");
    TEST_ASSERT(mxd_calculate_contracts_state_root(&g, g.contracts_state_root) == 0, "contracts state root");
    TEST_ASSERT(mxd_calculate_validator_scores_root(&g, g.validator_scores_root) == 0, "scores root");
    TEST_ASSERT(mxd_calculate_block_hash(&g, g.block_hash) == 0, "hash genesis");
    TEST_ASSERT(mxd_store_block(&g) == 0, "store genesis");
    mxd_free_block(&g);
}

static int tick(void) {
    return mxd_consensus_tick(&table, local.addr, local.pub, local.priv, MXD_SIGALG_ED25519);
}

static int tick_until_closed(void) {
    for (int i = 0; i < 100; i++) {
        int r = tick();
        if (r != 0) return r;
        usleep(200 * 1000);
    }
    return 0;
}

static uint32_t chain_height(void) {
    uint32_t h = 0;
    TEST_ASSERT(mxd_get_blockchain_height(&h) == 0, "read height");
    return h;
}

static void test_idle_then_work(void) {
    TEST_START("A: after an idle period only the primary may propose");
    TEST_ASSERT(tick() == 0, "first tick at height 1");
    TEST_ASSERT(mxd_get_timeout_height() == 1 && mxd_get_timeout_retry_count() == 0, "clock tracks height 1, retry 0");

    /* Hours of inactivity, seen as three full slots. */
    for (int slot = 0; slot < 3; slot++) {
        mxd_test_age_height_timeout(ONE_SLOT_MS);
        TEST_ASSERT(tick() == 0, "idle tick");
        TEST_ASSERT(mxd_get_timeout_retry_count() == 0, "an idle slot does not pass the turn to a fallback");
    }
    TEST_ASSERT(mxd_get_current_block() == NULL, "nothing proposed while idle");

    /* The idle time just before the work appears must not count either: the
     * clock is held on every idle tick, not merely restarted at slot ends. */
    mxd_test_age_height_timeout(MXD_PROPOSER_TIMEOUT_MS - 2000);
    TEST_ASSERT(tick() == 0, "idle tick late in what would have been a slot");

    /* A transaction arrives. */
    uint8_t u[64];
    fund(&alice, u);
    mxd_transaction_t tx;
    build_tx(&tx, u, FUNDS - 10);
    TEST_ASSERT(mxd_add_to_mempool(&tx, MXD_PRIORITY_MEDIUM) == 0, "transaction pending");
    mxd_free_transaction(&tx);

    TEST_ASSERT(tick() == 0, "tick with work pending");
    TEST_ASSERT(mxd_get_timeout_retry_count() == 0, "still the primary's slot");
    TEST_ASSERT(mxd_get_current_block() == NULL, "the fallback does not propose alongside the primary");

    /* A few seconds into the slot the primary's block is still on its way. */
    mxd_test_age_height_timeout(5000);
    TEST_ASSERT(tick() == 0 && mxd_get_timeout_retry_count() == 0, "the slot is counted from the arrival of the work");
    TEST_ASSERT(mxd_get_current_block() == NULL, "the fallback still does not propose");
    TEST_END("A");
}

static void test_fallback_after_a_full_slot(void) {
    TEST_START("B: a full slot without a block from the primary activates the fallback");
    TEST_ASSERT(mxd_get_mempool_size() == 1, "the transaction is still pending");

    mxd_test_age_height_timeout(ONE_SLOT_MS);
    TEST_ASSERT(tick() == 0, "tick after the slot ran out");
    TEST_ASSERT(mxd_get_timeout_retry_count() == 1, "fallback #1 is active");
    const mxd_block_t *blk = mxd_get_current_block();
    TEST_ASSERT(blk != NULL && blk->height == 1 && blk->transaction_count == 1, "the local node proposes as fallback #1");

    TEST_ASSERT(tick_until_closed() == 1, "the fallback's block is closed and stored");
    TEST_ASSERT(chain_height() == 2 && mxd_get_mempool_size() == 0, "height advanced, mempool drained");

    TEST_ASSERT(tick() == 0, "tick at the new height");
    TEST_ASSERT(mxd_get_timeout_height() == 2 && mxd_get_timeout_retry_count() == 0, "new height starts at retry 0");
    TEST_END("B");
}

/* 1 when the committed order makes the local node the primary of `height`. */
static int local_is_primary(uint32_t height) {
    static uint8_t order[MXD_MAX_PROPOSER_ORDER * 32];
    uint32_t count = 0;
    TEST_ASSERT(mxd_compute_proposer_order(height, order, MXD_MAX_PROPOSER_ORDER, &count) == 0 && count == 2, "committed order");
    return memcmp(order + (size_t)(height % count) * 32, local.addr, 32) == 0;
}

static void test_stale_entries_are_not_work(void) {
    TEST_START("C: a slot with only uninclusable entries pending does not pass the turn");
    mxd_transaction_t tx;
    uint8_t u[64], u3[64];

    /* Reach a height whose primary is the other validator: while the local
     * node is the primary, let it produce the block. */
    for (int guard = 0; guard < 4 && local_is_primary(chain_height()); guard++) {
        uint32_t h = chain_height();
        fund(&alice, u);
        build_tx(&tx, u, FUNDS - 10);
        TEST_ASSERT(mxd_add_to_mempool(&tx, MXD_PRIORITY_MEDIUM) == 0, "transaction pending");
        mxd_free_transaction(&tx);
        TEST_ASSERT(tick() == 0 && mxd_get_current_block() != NULL, "the primary proposes at once");
        TEST_ASSERT(tick_until_closed() == 1 && chain_height() == h + 1, "block stored");
    }
    uint32_t height = chain_height();
    TEST_ASSERT(!local_is_primary(height), "the other validator is the primary of this height");
    TEST_ASSERT(tick() == 0 && mxd_get_timeout_height() == height && mxd_get_timeout_retry_count() == 0, "clock tracks the height");

    /* An entry whose input gets spent elsewhere while it waits. */
    fund(&alice, u3);
    build_tx(&tx, u3, FUNDS - 10);
    TEST_ASSERT(mxd_add_to_mempool(&tx, MXD_PRIORITY_MEDIUM) == 0, "entry pending");
    mxd_free_transaction(&tx);
    TEST_ASSERT(mxd_mark_utxo_spent(u3, 0) == 0, "its input is spent meanwhile");

    mxd_test_age_height_timeout(ONE_SLOT_MS);
    TEST_ASSERT(tick() == 0, "tick after the slot ran out");
    TEST_ASSERT(mxd_get_mempool_size() == 0, "the stale entry was dropped");
    TEST_ASSERT(mxd_get_timeout_retry_count() == 0, "the turn did not pass to a fallback");
    TEST_ASSERT(mxd_get_current_block() == NULL, "nothing proposed");
    TEST_END("C");
}

int main(void) {
    printf("=== Fallback proposer clock tests ===\n");
    if (system("rm -rf " DB_PATH) != 0) {
        printf("warning: could not remove stale test database\n");
    }
    mxd_network_type_t saved = mxd_get_network_type();
    mxd_set_network_type(MXD_NETWORK_DEVNET);

    TEST_ASSERT(mxd_init_utxo_db(DB_PATH) == 0, "init DB");
    TEST_ASSERT(mxd_init_transaction_validation() == 0, "init validation");
    TEST_ASSERT(mxd_init_mempool() == 0, "init mempool");

    /* The local node takes the smaller address: fallback #1 of height 1. */
    wallet_t a, b;
    make_wallet(&a);
    make_wallet(&b);
    if (memcmp(a.addr, b.addr, 32) < 0) { local = a; other = b; } else { local = b; other = a; }
    make_wallet(&alice);
    make_wallet(&bob);
    mxd_test_clear_validator_pubkeys();
    TEST_ASSERT(mxd_test_register_validator_pubkey(local.addr, local.pub, 32) == 0, "register local key");
    TEST_ASSERT(mxd_test_register_validator_pubkey(other.addr, other.pub, 32) == 0, "register other key");

    TEST_ASSERT(mxd_init_rapid_table(&table, 10) == 0, "init table");
    add_table_node(&local);
    add_table_node(&other);

    store_genesis();

    test_idle_then_work();
    test_fallback_after_a_full_slot();
    test_stale_entries_are_not_work();

    mxd_stop_block_proposal();
    mxd_init_mempool();
    mxd_free_rapid_table(&table);
    for (size_t i = 0; i < table_node_count; i++) free(table_nodes[i]);
    mxd_test_clear_validator_pubkeys();
    mxd_close_utxo_db();
    mxd_set_network_type(saved);
    if (system("rm -rf " DB_PATH) != 0) {
        printf("warning: could not remove test database\n");
    }
    printf("\nAll fallback proposer clock tests passed.\n");
    return 0;
}
