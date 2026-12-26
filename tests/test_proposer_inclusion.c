/*
 * test_proposer_inclusion.c — what a proposer lets into its own block.
 *
 *   A. mxd_include_transaction_in_block: the identifier written to the block
 *      is recomputed from the content; a transaction that does not validate
 *      against the current state is refused; two transactions of the same
 *      block cannot spend the same input.
 *   B. Consensus tick, end to end: an invalid mempool entry is dropped and
 *      the block is produced with the valid transaction only, under its
 *      canonical identifier.
 *   C. A mempool holding only invalid entries does not start a proposal.
 *   D. A block of this node that does not apply to the local state is
 *      discarded: neither stored nor counted as the new tip.
 */

#include "../include/mxd_blockchain.h"
#include "../include/mxd_blockchain_db.h"
#include "../include/mxd_block_proposer.h"
#include "../include/mxd_mempool.h"
#include "../include/mxd_rsc.h"
#include "../include/mxd_rocksdb_globals.h"
#include <rocksdb/c.h>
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

#define DB_PATH "test_proposer_inclusion_db"
#define FUNDS 1000000ULL

typedef struct {
    uint8_t pub[32];
    uint8_t priv[64];
    uint8_t addr[32];
} wallet_t;

static wallet_t validator, alice, bob;
static mxd_rapid_table_t table;
static uint8_t genesis_hash[64];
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

/* Alice spends (prev_a,0) and, when given, (prev_b,0); pays `out` to bob. */
static void build_tx(mxd_transaction_t *tx, const uint8_t prev_a[64], const uint8_t *prev_b, mxd_amount_t out) {
    TEST_ASSERT(mxd_create_transaction(tx) == 0, "create tx");
    TEST_ASSERT(mxd_add_tx_input(tx, prev_a, 0, MXD_SIGALG_ED25519, alice.pub, 32) == 0, "add input");
    if (prev_b) TEST_ASSERT(mxd_add_tx_input(tx, prev_b, 0, MXD_SIGALG_ED25519, alice.pub, 32) == 0, "add second input");
    for (uint32_t i = 0; i < tx->input_count; i++) tx->inputs[i].amount = 0;
    TEST_ASSERT(mxd_add_tx_output(tx, bob.addr, out) == 0, "add output");
    tx->timestamp = 1790000000ULL;
    for (uint32_t i = 0; i < tx->input_count; i++) {
        TEST_ASSERT(mxd_sign_tx_input(tx, i, MXD_SIGALG_ED25519, alice.priv) == 0, "sign input");
    }
    TEST_ASSERT(mxd_calculate_tx_hash(tx, tx->tx_hash) == 0, "tx hash");
}

/* Genesis with the validator as the only committed member: it is the primary
 * proposer of every height. */
static void store_genesis(void) {
    uint8_t prev[64] = {0};
    mxd_block_t g;
    memset(&g, 0, sizeof(g));
    TEST_ASSERT(mxd_init_block(&g, prev) == 0, "init genesis");
    g.version = mxd_get_required_protocol_version(0, mxd_get_network_type());
    g.height = 0;
    g.timestamp = 1790000000ULL;
    g.total_supply = 100 * FUNDS;
    memcpy(g.proposer_id, validator.addr, 32);
    g.validator_scores = calloc(1, sizeof(mxd_validator_score_entry_t));
    TEST_ASSERT(g.validator_scores != NULL, "alloc scores");
    g.validator_scores_count = 1;
    g.validator_scores_capacity = 1;
    memcpy(g.validator_scores[0].validator_address, validator.addr, 32);
    g.validator_scores[0].stake_amount = 1000;
    g.validator_scores[0].blocks_since_joined = 1;
    TEST_ASSERT(mxd_calculate_merkle_root(&g, g.merkle_root) == 0, "merkle root");
    TEST_ASSERT(mxd_calculate_contracts_state_root(&g, g.contracts_state_root) == 0, "contracts state root");
    TEST_ASSERT(mxd_calculate_validator_scores_root(&g, g.validator_scores_root) == 0, "scores root");
    TEST_ASSERT(mxd_calculate_block_hash(&g, g.block_hash) == 0, "hash genesis");
    TEST_ASSERT(mxd_store_block(&g) == 0, "store genesis");
    memcpy(genesis_hash, g.block_hash, 64);
    mxd_free_block(&g);
}

static int tick(void) {
    return mxd_consensus_tick(&table, validator.addr, validator.pub, validator.priv, MXD_SIGALG_ED25519);
}

/* Keep ticking (as the consensus thread does, every 200 ms) until the open
 * proposal is closed one way or the other. Returns the first non-zero tick
 * result, or 0 if the block never closed. */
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

/* tx_hash field of a serialized transaction: after the 32-byte fixed header. */
static const uint8_t *wire_tx_hash(const mxd_block_t *b, uint32_t index) {
    TEST_ASSERT(index < b->transaction_count && b->transactions[index].length >= 96, "tx present");
    return b->transactions[index].data + 32;
}

static void test_include_checks(void) {
    TEST_START("A: checks before a transaction enters the block");
    uint8_t u1[64], u2[64], u3[64];
    fund(&alice, u1); fund(&alice, u2); fund(&alice, u3);

    TEST_ASSERT(mxd_init_block_proposer(validator.addr) == 0, "init proposer");
    mxd_transaction_t t1;
    build_tx(&t1, u1, NULL, FUNDS - 10);
    TEST_ASSERT(mxd_include_transaction_in_block(&t1) == MXD_INCLUDE_ERROR, "nothing is added without an open proposal");
    TEST_ASSERT(mxd_start_block_proposal(genesis_hash, 1) == 0, "open proposal");
    const mxd_block_t *blk = mxd_get_current_block();
    TEST_ASSERT(blk != NULL && blk->transaction_count == 0, "empty block");

    /* Valid transaction whose tx_hash field names something else. */
    uint8_t canonical[64];
    memcpy(canonical, t1.tx_hash, 64);
    memset(t1.tx_hash, 0xEE, 64);
    TEST_ASSERT(mxd_include_transaction_in_block(&t1) == MXD_INCLUDE_OK, "valid transaction included");
    TEST_ASSERT(blk->transaction_count == 1, "one transaction in the block");
    TEST_ASSERT(memcmp(t1.tx_hash, canonical, 64) == 0, "tx_hash normalised in place");
    TEST_ASSERT(memcmp(wire_tx_hash(blk, 0), canonical, 64) == 0, "the block carries the canonical identifier");

    /* Same input again: the same transaction, and a different one. */
    TEST_ASSERT(mxd_include_transaction_in_block(&t1) == MXD_INCLUDE_CONFLICT, "the same transaction is not added twice");
    mxd_transaction_t t1b;
    build_tx(&t1b, u1, NULL, FUNDS - 20);
    TEST_ASSERT(mxd_include_transaction_in_block(&t1b) == MXD_INCLUDE_CONFLICT, "second spender of the same input refused");
    mxd_free_transaction(&t1b);

    /* Two inputs, one of them already spent in this block. */
    mxd_transaction_t t12;
    build_tx(&t12, u2, u1, 2 * FUNDS - 10);
    TEST_ASSERT(mxd_include_transaction_in_block(&t12) == MXD_INCLUDE_CONFLICT, "conflict detected on any input");
    mxd_free_transaction(&t12);

    /* Signature that does not verify. */
    mxd_transaction_t bad;
    build_tx(&bad, u2, NULL, FUNDS - 10);
    bad.inputs[0].signature[7] ^= 0x01;
    TEST_ASSERT(mxd_include_transaction_in_block(&bad) == MXD_INCLUDE_INVALID, "bad signature refused");
    mxd_free_transaction(&bad);

    /* Input spent since the transaction was admitted. */
    mxd_transaction_t stale;
    build_tx(&stale, u3, NULL, FUNDS - 10);
    TEST_ASSERT(mxd_mark_utxo_spent(u3, 0) == 0, "spend the input behind its back");
    TEST_ASSERT(mxd_include_transaction_in_block(&stale) == MXD_INCLUDE_INVALID, "spent input refused");
    mxd_free_transaction(&stale);

    /* No inputs. */
    mxd_transaction_t mint;
    TEST_ASSERT(mxd_create_transaction(&mint) == 0, "create tx");
    TEST_ASSERT(mxd_add_tx_output(&mint, bob.addr, FUNDS) == 0, "add output");
    mint.timestamp = 1790000000ULL;
    TEST_ASSERT(mxd_include_transaction_in_block(&mint) == MXD_INCLUDE_INVALID, "transaction without inputs refused");
    mint.is_coinbase = 1;
    TEST_ASSERT(mxd_include_transaction_in_block(&mint) == MXD_INCLUDE_INVALID, "coinbase refused");
    mxd_free_transaction(&mint);

    TEST_ASSERT(blk->transaction_count == 1, "nothing else reached the block");

    mxd_transaction_t t2;
    build_tx(&t2, u2, NULL, FUNDS - 10);
    TEST_ASSERT(mxd_include_transaction_in_block(&t2) == MXD_INCLUDE_OK, "a second, independent transaction is included");
    TEST_ASSERT(blk->transaction_count == 2, "two transactions in the block");
    mxd_free_transaction(&t2);

    /* The record of spent inputs belongs to one block. */
    TEST_ASSERT(mxd_stop_block_proposal() == 0, "stop proposal");
    TEST_ASSERT(mxd_start_block_proposal(genesis_hash, 1) == 0, "open a new proposal");
    TEST_ASSERT(mxd_include_transaction_in_block(&t1) == MXD_INCLUDE_OK, "the input is free again in a new block");
    TEST_ASSERT(mxd_stop_block_proposal() == 0, "stop proposal");
    mxd_free_transaction(&t1);
    TEST_END("A");
}

static void test_tick_builds_clean_block(void) {
    TEST_START("B: the tick drops an invalid entry and proposes the valid one under its canonical id");
    uint8_t u_ok[64], u_bad[64];
    fund(&alice, u_ok); fund(&alice, u_bad);

    mxd_transaction_t ok, bad;
    build_tx(&ok, u_ok, NULL, FUNDS - 10);
    uint8_t canonical[64], foreign[64];
    memcpy(canonical, ok.tx_hash, 64);
    memset(foreign, 0xEE, 64);
    memcpy(ok.tx_hash, foreign, 64);                       /* as left by an older admission path */
    build_tx(&bad, u_bad, NULL, FUNDS - 10);
    bad.inputs[0].signature[3] ^= 0x01;
    TEST_ASSERT(mxd_add_to_mempool(&ok, MXD_PRIORITY_MEDIUM) == 0, "valid entry in the mempool");
    TEST_ASSERT(mxd_add_to_mempool(&bad, MXD_PRIORITY_MEDIUM) == 0, "invalid entry in the mempool");
    mxd_free_transaction(&ok); mxd_free_transaction(&bad);

    TEST_ASSERT(chain_height() == 1, "only genesis so far");
    TEST_ASSERT(tick() == 0, "tick starts the proposal");
    const mxd_block_t *blk = mxd_get_current_block();
    TEST_ASSERT(blk != NULL && blk->height == 1, "proposal open at height 1");
    TEST_ASSERT(blk->transaction_count == 1, "only the valid transaction was taken");
    TEST_ASSERT(mxd_get_mempool_size() == 0, "the invalid entry was dropped, the valid one moved to the block");

    TEST_ASSERT(tick_until_closed() == 1, "a later tick closes, signs, applies and stores the block");
    TEST_ASSERT(chain_height() == 2, "height advanced");

    mxd_block_t stored;
    memset(&stored, 0, sizeof(stored));
    TEST_ASSERT(mxd_retrieve_block_by_height(1, &stored) == 0, "block stored at height 1");
    TEST_ASSERT(stored.transaction_count == 1, "one transaction");
    TEST_ASSERT(memcmp(wire_tx_hash(&stored, 0), canonical, 64) == 0, "stored under the canonical identifier");
    mxd_free_block(&stored);

    mxd_utxo_t out;
    TEST_ASSERT(mxd_get_utxo(canonical, 0, &out) == 0 && out.amount == FUNDS - 10, "output created under the canonical identifier");
    TEST_ASSERT(mxd_get_utxo(foreign, 0, &out) != 0, "nothing created under the foreign identifier");
    TEST_ASSERT(mxd_get_utxo(u_ok, 0, &out) == 0 && out.is_spent, "input spent");
    TEST_ASSERT(mxd_get_utxo(u_bad, 0, &out) == 0 && !out.is_spent, "the invalid transaction spent nothing");
    TEST_END("B");
}

static void test_invalid_only_stays_dormant(void) {
    TEST_START("C: a mempool with only invalid entries does not start a proposal");
    uint8_t u[64];
    fund(&alice, u);
    mxd_transaction_t bad;
    build_tx(&bad, u, NULL, FUNDS + 1);                    /* spends more than it has */
    TEST_ASSERT(mxd_add_to_mempool(&bad, MXD_PRIORITY_MEDIUM) == 0, "invalid entry in the mempool");
    mxd_free_transaction(&bad);

    TEST_ASSERT(tick() == 0, "tick");
    TEST_ASSERT(mxd_get_current_block() == NULL, "no proposal was started");
    TEST_ASSERT(mxd_get_mempool_size() == 0, "the entry was dropped");
    TEST_ASSERT(chain_height() == 2, "height unchanged");
    TEST_END("C");
}

static void test_unclean_own_block_is_discarded(void) {
    TEST_START("D: an own block that does not apply to the local state is discarded");
    uint8_t ua[64], ub[64];
    fund(&alice, ua); fund(&alice, ub);
    mxd_transaction_t tx;
    build_tx(&tx, ua, ub, 2 * FUNDS - 10);
    TEST_ASSERT(mxd_add_to_mempool(&tx, MXD_PRIORITY_MEDIUM) == 0, "valid two-input transaction");
    mxd_free_transaction(&tx);

    TEST_ASSERT(tick() == 0, "tick starts the proposal");
    const mxd_block_t *blk = mxd_get_current_block();
    TEST_ASSERT(blk != NULL && blk->height == 2 && blk->transaction_count == 1, "transaction taken into the proposal");

    /* While the block is open, another block spends the second input. */
    TEST_ASSERT(mxd_mark_utxo_spent(ub, 0) == 0, "second input spent meanwhile");

    TEST_ASSERT(tick_until_closed() == -1, "the closing tick reports the failed proposal");
    TEST_ASSERT(mxd_get_current_block() == NULL, "proposal closed");
    TEST_ASSERT(chain_height() == 2, "the block did not become the tip");
    TEST_ASSERT(mxd_block_exists_at_height(2) == 0, "the block was not stored");

    mxd_utxo_t out;
    TEST_ASSERT(mxd_get_utxo(ua, 0, &out) == 0 && !out.is_spent, "the first input was left untouched");
    TEST_END("D");
}

static void test_abandoned_proposal_keeps_the_height(void) {
    TEST_START("E: a proposal abandoned because nothing valid was left does not use up the height");
    /* D left this node with a proposal it abandoned at height 2. Work that
     * arrives afterwards is proposed at that same height. */
    uint8_t u[64];
    fund(&alice, u);
    mxd_transaction_t tx;
    build_tx(&tx, u, NULL, FUNDS - 10);
    TEST_ASSERT(mxd_add_to_mempool(&tx, MXD_PRIORITY_MEDIUM) == 0, "a valid transaction arrives");
    mxd_free_transaction(&tx);

    TEST_ASSERT(tick_until_closed() == 1, "the node proposes again at the height it had abandoned");
    TEST_ASSERT(chain_height() == 3, "and the block becomes the tip");
    TEST_END("E");
}

static void test_taken_height_is_not_contested(void) {
    TEST_START("F: a proposal whose height is taken by another block is dropped and gives its transaction back");
    uint8_t u[64];
    fund(&alice, u);
    mxd_transaction_t tx;
    build_tx(&tx, u, NULL, FUNDS - 10);
    TEST_ASSERT(mxd_add_to_mempool(&tx, MXD_PRIORITY_MEDIUM) == 0, "a valid transaction");
    mxd_free_transaction(&tx);

    uint32_t h = chain_height();
    TEST_ASSERT(tick() == 0, "tick starts the proposal");
    const mxd_block_t *blk = mxd_get_current_block();
    TEST_ASSERT(blk != NULL && blk->height == h && blk->transaction_count == 1, "transaction taken into the proposal");
    TEST_ASSERT(mxd_get_mempool_size() == 0, "and out of the mempool");

    /* Another block arrives at that height while the proposal is open. */
    mxd_block_t tip, other;
    memset(&tip, 0, sizeof(tip));
    memset(&other, 0, sizeof(other));
    TEST_ASSERT(mxd_retrieve_block_by_height(h - 1, &tip) == 0, "read the tip");
    TEST_ASSERT(mxd_init_block(&other, tip.block_hash) == 0, "init the other block");
    other.version = tip.version;
    other.height = h;
    other.timestamp = tip.timestamp + 1;
    other.total_supply = tip.total_supply;
    memcpy(other.proposer_id, validator.addr, 32);
    other.validator_scores = calloc(1, sizeof(mxd_validator_score_entry_t));
    TEST_ASSERT(other.validator_scores != NULL, "alloc scores");
    other.validator_scores_count = other.validator_scores_capacity = 1;
    memcpy(other.validator_scores[0].validator_address, validator.addr, 32);
    other.validator_scores[0].stake_amount = 1000;
    other.validator_scores[0].blocks_since_joined = 1;
    TEST_ASSERT(mxd_calculate_validator_scores_root(&other, other.validator_scores_root) == 0, "scores root");
    TEST_ASSERT(mxd_calculate_block_hash(&other, other.block_hash) == 0, "hash");
    TEST_ASSERT(mxd_test_store_block_unconditional(&other) == 0, "the other block takes the height");
    TEST_ASSERT(chain_height() == h + 1, "the chain moved");

    TEST_ASSERT(tick_until_closed() == -1, "the proposal is dropped");
    TEST_ASSERT(mxd_get_current_block() == NULL, "proposal closed");
    TEST_ASSERT(chain_height() == h + 1, "no second block at that height");
    mxd_block_t at;
    memset(&at, 0, sizeof(at));
    TEST_ASSERT(mxd_retrieve_block_by_height(h, &at) == 0 && memcmp(at.block_hash, other.block_hash, 64) == 0,
                "the block that took the height is still the one there");
    TEST_ASSERT(mxd_get_mempool_size() == 1, "the transaction is back in the mempool");
    mxd_free_block(&at); mxd_free_block(&tip); mxd_free_block(&other);

    TEST_ASSERT(tick_until_closed() == 1, "and is proposed at the next height");
    TEST_ASSERT(chain_height() == h + 2, "where its block becomes the tip");
    TEST_END("F");
}

static void test_rearm_after_retries(void) {
    TEST_START("G: a node that used up its retries at a height proposes there again after the re-arm delay");
    uint8_t u[64];
    fund(&alice, u);
    mxd_transaction_t tx;
    build_tx(&tx, u, NULL, FUNDS - 10);
    TEST_ASSERT(mxd_add_to_mempool(&tx, MXD_PRIORITY_MEDIUM) == 0, "a valid transaction");
    mxd_free_transaction(&tx);
    uint32_t h = chain_height();

    /* The node loses the key its own signature is verified with: its block
     * cannot be evaluated, here or anywhere it is offered. */
    mxd_test_clear_validator_pubkeys();
    {
        char meta_key[42];
        memcpy(meta_key, "validator:", 10);
        memcpy(meta_key + 10, validator.addr, 32);
        char *err = NULL;
        rocksdb_delete(mxd_get_rocksdb_db(), mxd_get_rocksdb_writeoptions(), meta_key, sizeof(meta_key), &err);
        TEST_ASSERT(err == NULL, "drop the stored key");
    }
    for (int i = 0; i < 4; i++) {
        TEST_ASSERT(tick_until_closed() == -1, "the own block is not accepted");
    }
    TEST_ASSERT(chain_height() == h, "no block was stored");
    for (int i = 0; i < 10; i++) {
        TEST_ASSERT(tick() == 0, "tick");
        TEST_ASSERT(mxd_get_current_block() == NULL, "after its retries the node proposes no more at that height");
    }

    TEST_ASSERT(mxd_test_register_validator_pubkey(validator.addr, validator.pub, 32) == 0, "the key is back");
    mxd_test_set_own_block_rearm_ms(100);
    usleep(300 * 1000);
    TEST_ASSERT(tick_until_closed() == 1, "after the re-arm delay the node proposes again at that height");
    TEST_ASSERT(chain_height() == h + 1, "and its block becomes the tip");
    mxd_test_set_own_block_rearm_ms(60000);
    TEST_END("G");
}

int main(void) {
    printf("=== Proposer inclusion tests ===\n");
    if (system("rm -rf " DB_PATH) != 0) {
        printf("warning: could not remove stale test database\n");
    }
    mxd_network_type_t saved = mxd_get_network_type();
    mxd_set_network_type(MXD_NETWORK_DEVNET);

    TEST_ASSERT(mxd_init_utxo_db(DB_PATH) == 0, "init DB");
    TEST_ASSERT(mxd_init_transaction_validation() == 0, "init validation");
    TEST_ASSERT(mxd_init_mempool() == 0, "init mempool");

    make_wallet(&validator);
    make_wallet(&alice);
    make_wallet(&bob);
    mxd_test_clear_validator_pubkeys();
    TEST_ASSERT(mxd_test_register_validator_pubkey(validator.addr, validator.pub, 32) == 0, "register validator key");

    TEST_ASSERT(mxd_init_rapid_table(&table, 10) == 0, "init table");
    mxd_node_stake_t *node = calloc(1, sizeof(mxd_node_stake_t));
    TEST_ASSERT(node != NULL, "alloc node");
    for (int i = 0; i < 32; i++) snprintf(node->node_id + i * 2, 3, "%02x", validator.addr[i]);
    memcpy(node->node_address, validator.addr, 32);
    node->stake_amount = 1000;
    node->active = 1;
    TEST_ASSERT(mxd_add_to_rapid_table(&table, node, NULL) == 0, "validator in the table");

    store_genesis();

    test_include_checks();
    test_tick_builds_clean_block();
    test_invalid_only_stays_dormant();
    test_unclean_own_block_is_discarded();
    test_abandoned_proposal_keeps_the_height();
    test_taken_height_is_not_contested();
    test_rearm_after_retries();

    mxd_stop_block_proposal();
    mxd_init_mempool();
    mxd_free_rapid_table(&table);
    mxd_test_clear_validator_pubkeys();
    mxd_close_utxo_db();
    mxd_set_network_type(saved);
    if (system("rm -rf " DB_PATH) != 0) {
        printf("warning: could not remove test database\n");
    }
    printf("\nAll proposer inclusion tests passed.\n");
    return 0;
}
