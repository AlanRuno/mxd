/*
 * test_block_size_budget.c — a proposer never builds a block that cannot
 * travel.
 *
 * A block is sent between nodes as one message, when its proposer broadcasts
 * it and when it is served to a node that is catching up, and a message
 * carries at most MXD_MAX_MESSAGE_SIZE bytes.
 *
 *   A. mxd_block_serialized_size is the length of the network serialization,
 *      with every kind of entry present.
 *   B. Filling a block from the mempool: transactions enter until the block
 *      would pass its budget, the next one is left for the next block, a
 *      smaller one still enters, and one that could not fit in a block of its
 *      own is refused for good. The room kept free is exactly what the block
 *      gains when it is scored and signed.
 *   C. The budget follows the size of the validator set.
 *   D. Bridge mints use the headroom mempool transactions leave, up to what
 *      one message carries, and mempool transactions do not take it back.
 *   E. mxd_block_fits_message on finished blocks.
 *   F. Consensus tick, end to end: more pending payments than one block may
 *      carry become two blocks, each of which fits in one message.
 *   G. Consensus tick: a valid transaction larger than a block's budget is
 *      dropped, and the proposal it started ends without an empty block and
 *      without using up the height.
 *   H. Consensus tick: bridge mints enter in queue order up to what one
 *      message carries; the first that does not fit, and those behind it,
 *      keep their place in the queue.
 */

#include "../include/mxd_blockchain.h"
#include "../include/mxd_blockchain_db.h"
#include "../include/mxd_block_proposer.h"
#include "../include/mxd_mempool.h"
#include "../include/mxd_p2p.h"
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

#define DB_PATH "test_block_size_budget_db"
#define FUNDS 1000000ULL

/* A payment with eight ML-DSA-87 inputs and 160 outputs: 96 bytes of header,
 * 7292 per input, 40 per output. */
#define HEAVY_INPUTS   8
#define HEAVY_OUTPUTS  160
#define HEAVY_TX_BYTES 64832
#define HEAVY_COUNT    24

#define DILITHIUM5_PUB_LEN 2592

/* What one validator adds to a block after its content is chosen. */
#define PER_VALIDATOR_BYTES \
    ((size_t)MXD_BLOCK_SCORE_ENTRY_SIZE + MXD_BLOCK_SIGNATURE_ENTRY_OVERHEAD + MXD_SIGNATURE_MAX)

typedef struct {
    uint8_t algo;
    uint16_t pub_len;
    uint8_t pub[MXD_PUBKEY_MAX_LEN];
    uint8_t priv[MXD_PRIVKEY_MAX_LEN];
    uint8_t addr[32];
} wallet_t;

static wallet_t validator, alice, bob, carol;
static mxd_rapid_table_t table;
static uint8_t genesis_hash[64];
static uint16_t next_utxo = 1;
static mxd_transaction_t heavy[HEAVY_COUNT];

static void make_wallet(wallet_t *w, uint8_t algo) {
    memset(w, 0, sizeof(*w));
    w->algo = algo;
    w->pub_len = (algo == MXD_SIGALG_DILITHIUM5) ? DILITHIUM5_PUB_LEN : 32;
    TEST_ASSERT(mxd_sig_keygen(algo, w->pub, w->priv) == 0, "keygen");
    TEST_ASSERT(mxd_derive_address(algo, w->pub, w->pub_len, w->addr) == 0, "derive address");
}

static void fund(const wallet_t *owner, uint8_t out_hash[64]) {
    mxd_utxo_t utxo;
    memset(&utxo, 0, sizeof(utxo));
    memset(utxo.tx_hash, 0x5A, 64);
    utxo.tx_hash[0] = (uint8_t)(next_utxo >> 8);
    utxo.tx_hash[1] = (uint8_t)(next_utxo & 0xFF);
    next_utxo++;
    utxo.output_index = 0;
    memcpy(utxo.owner_key, owner->addr, 32);
    utxo.amount = FUNDS;
    utxo.required_signatures = 1;
    TEST_ASSERT(mxd_add_utxo(&utxo) == 0, "add utxo");
    memcpy(out_hash, utxo.tx_hash, 64);
}

/* `from` spends `inputs` fresh outputs of its own and pays `outputs` times to bob. */
static void build_payment(mxd_transaction_t *tx, const wallet_t *from, uint32_t inputs, uint32_t outputs) {
    TEST_ASSERT(mxd_create_transaction(tx) == 0, "create tx");
    for (uint32_t i = 0; i < inputs; i++) {
        uint8_t prev[64];
        fund(from, prev);
        TEST_ASSERT(mxd_add_tx_input(tx, prev, 0, from->algo, from->pub, from->pub_len) == 0, "add input");
        tx->inputs[i].amount = 0;
    }
    for (uint32_t o = 0; o < outputs; o++) {
        TEST_ASSERT(mxd_add_tx_output(tx, bob.addr, 10) == 0, "add output");
    }
    tx->timestamp = 1790000000ULL;
    for (uint32_t i = 0; i < inputs; i++) {
        TEST_ASSERT(mxd_sign_tx_input(tx, i, from->algo, from->priv) == 0, "sign input");
    }
    TEST_ASSERT(mxd_calculate_tx_hash(tx, tx->tx_hash) == 0, "tx hash");
}

/* Not signed and spending nothing that exists: only its size matters. */
static void build_giant(mxd_transaction_t *tx, uint32_t inputs) {
    TEST_ASSERT(mxd_create_transaction(tx) == 0, "create tx");
    for (uint32_t i = 0; i < inputs; i++) {
        uint8_t prev[64];
        memset(prev, 0xC3, 64);
        prev[0] = (uint8_t)i;
        TEST_ASSERT(mxd_add_tx_input(tx, prev, 0, MXD_SIGALG_DILITHIUM5, alice.pub, DILITHIUM5_PUB_LEN) == 0, "add input");
        tx->inputs[i].signature = calloc(1, MXD_SIGNATURE_MAX);
        TEST_ASSERT(tx->inputs[i].signature != NULL, "alloc signature");
        tx->inputs[i].signature_length = MXD_SIGNATURE_MAX;
    }
    TEST_ASSERT(mxd_add_tx_output(tx, bob.addr, 10) == 0, "add output");
    tx->timestamp = 1790000000ULL;
}

/* A bridge mint carrying five ML-DSA-87 sized attestations that no oracle
 * made: it is not a valid mint, and only the bytes it adds to a block and its
 * place in the queue matter. `seed` tells one from another. */
static void build_mint(mxd_transaction_v3_t *tx, uint8_t seed) {
    mxd_bridge_payload_t p;
    memset(&p, 0, sizeof(p));
    memset(p.bridge_contract, 0x11, 64);
    memset(p.source_tx_hash, seed, 32);
    memcpy(p.recipient_addr, bob.addr, 32);
    p.amount = 1000;
    p.oracle_count = 5;
    for (uint32_t i = 0; i < p.oracle_count; i++) {
        p.oracles[i].algo_id = MXD_SIGALG_DILITHIUM5;
        p.oracles[i].pubkey_length = DILITHIUM5_PUB_LEN;
        p.oracles[i].pubkey = calloc(1, DILITHIUM5_PUB_LEN);
        p.oracles[i].sig_length = MXD_SIGNATURE_MAX;
        p.oracles[i].signature = calloc(1, MXD_SIGNATURE_MAX);
        TEST_ASSERT(p.oracles[i].pubkey != NULL && p.oracles[i].signature != NULL, "alloc attestation");
    }
    TEST_ASSERT(mxd_create_bridge_mint_tx(tx, &p) == 0, "create mint");
    tx->timestamp = 1790000000ULL;
    TEST_ASSERT(mxd_calculate_tx_hash_v3(tx, tx->tx_hash) == 0, "mint identifier");
    for (uint32_t i = 0; i < p.oracle_count; i++) {
        free(p.oracles[i].pubkey);
        free(p.oracles[i].signature);
    }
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
    g.total_supply = 1000 * FUNDS;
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
 * proposal is closed one way or the other. */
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

/* Length of the message that carries `b` to another node. */
static size_t wire_length(const mxd_block_t *b) {
    uint8_t *data = NULL;
    size_t len = 0;
    TEST_ASSERT(mxd_serialize_block_for_network(b, &data, &len) == 0 && data != NULL, "serialize block");
    free(data);
    return len;
}

/* Open a proposal on top of genesis for a set of `validators` signers. */
static mxd_block_t *open_proposal(uint32_t validators) {
    TEST_ASSERT(mxd_stop_block_proposal() == 0, "no proposal left open");
    TEST_ASSERT(mxd_start_block_proposal(genesis_hash, 1) == 0, "open proposal");
    mxd_set_block_validators(validators);
    mxd_block_t *blk = mxd_get_current_block();
    TEST_ASSERT(blk != NULL && blk->transaction_count == 0, "empty block");
    return blk;
}

/* Give `blk` the score entries and the signatures of `validators` signers,
 * each signature at its largest. */
static void score_and_sign(mxd_block_t *blk, uint32_t validators) {
    /* An open proposal comes with an empty signature array of its own. */
    free(blk->validator_scores);
    free(blk->validation_chain);
    blk->validator_scores = calloc(validators, sizeof(mxd_validator_score_entry_t));
    blk->validation_chain = calloc(validators, sizeof(mxd_validator_signature_t));
    TEST_ASSERT(blk->validator_scores != NULL && blk->validation_chain != NULL, "alloc entries");
    blk->validator_scores_count = blk->validator_scores_capacity = validators;
    blk->validation_count = blk->validation_capacity = validators;
    for (uint32_t i = 0; i < validators; i++) {
        blk->validation_chain[i].algo_id = MXD_SIGALG_DILITHIUM5;
        blk->validation_chain[i].signature_length = MXD_SIGNATURE_MAX;
        blk->validation_chain[i].chain_position = i;
    }
}

static void unscore_and_unsign(mxd_block_t *blk) {
    free(blk->validator_scores);
    free(blk->validation_chain);
    blk->validator_scores = NULL;
    blk->validation_chain = NULL;
    blk->validator_scores_count = blk->validator_scores_capacity = 0;
    blk->validation_count = blk->validation_capacity = 0;
}

static void test_serialized_size(void) {
    TEST_START("A: mxd_block_serialized_size is the length of the network serialization");
    uint8_t prev[64] = {0};
    mxd_block_t b;
    memset(&b, 0, sizeof(b));
    TEST_ASSERT(mxd_init_block(&b, prev) == 0, "init block");
    b.version = mxd_get_required_protocol_version(1, mxd_get_network_type());
    b.height = 1;
    TEST_ASSERT(b.version >= 8, "a version that carries every kind of entry");
    TEST_ASSERT(mxd_block_serialized_size(NULL) == 0, "no block, no bytes");
    /* The fields of a block of version 8 or later that holds nothing:
     * version 4, parent 64, merkle root 64, timestamp 8, difficulty 4,
     * nonce 8, hash 64, proposer 32, height 4, three counters of 4 each
     * (signatures, JOIN, transactions), supply 8, two roots of 64, frozen
     * flag 1, EVICT counter 4, score counter 4, next proposer 32. */
    const size_t bare = 4 + 64 + 64 + 8 + 4 + 8 + 64 + 32 + 4 + 3 * 4 + 8 + 2 * 64 + 1 + 4 + 4 + 32;
    TEST_ASSERT(bare == 441, "a block that holds nothing is 441 bytes");
    TEST_ASSERT(mxd_block_serialized_size(&b) == bare && wire_length(&b) == bare, "empty block");

    uint8_t payload[3000];
    memset(payload, 0x77, sizeof(payload));
    TEST_ASSERT(mxd_add_transaction(&b, payload, 100) == 0, "transaction of 100 bytes");
    TEST_ASSERT(mxd_add_transaction(&b, payload, 3000) == 0, "transaction of 3000 bytes");
    TEST_ASSERT(mxd_add_transaction(&b, payload, 1) == 0, "transaction of 1 byte");
    const size_t with_txs = bare + (4 + 100) + (4 + 3000) + (4 + 1);
    TEST_ASSERT(mxd_block_serialized_size(&b) == with_txs && wire_length(&b) == with_txs,
                "each transaction adds its bytes and a 4-byte length");

    b.validation_chain = calloc(2, sizeof(mxd_validator_signature_t));
    b.rapid_membership_entries = calloc(1, sizeof(mxd_rapid_membership_entry_t));
    b.rapid_eviction_entries = calloc(1, sizeof(mxd_rapid_eviction_entry_t));
    b.validator_scores = calloc(3, sizeof(mxd_validator_score_entry_t));
    TEST_ASSERT(b.validation_chain && b.rapid_membership_entries && b.rapid_eviction_entries && b.validator_scores,
                "alloc entries");
    b.validation_count = b.validation_capacity = 2;
    b.validation_chain[0].algo_id = MXD_SIGALG_ED25519;
    b.validation_chain[0].signature_length = 64;
    b.validation_chain[1].algo_id = MXD_SIGALG_DILITHIUM5;
    b.validation_chain[1].signature_length = MXD_SIGNATURE_MAX;
    b.rapid_membership_count = b.rapid_membership_capacity = 1;
    b.rapid_membership_entries[0].algo_id = MXD_SIGALG_DILITHIUM5;
    b.rapid_membership_entries[0].public_key_length = DILITHIUM5_PUB_LEN;
    b.rapid_membership_entries[0].signature_length = MXD_SIGNATURE_MAX;
    b.rapid_eviction_count = b.rapid_eviction_capacity = 1;
    b.rapid_eviction_entries[0].evictor_algo_id = MXD_SIGALG_ED25519;
    b.rapid_eviction_entries[0].evictor_public_key_length = 32;
    b.rapid_eviction_entries[0].signature_length = 64;
    b.validator_scores_count = b.validator_scores_capacity = 3;

    /* Signature: 47 + its length. JOIN: 45 + key + signature. EVICT: 77 +
     * key + signature. Score: 60. */
    const size_t size = with_txs + (47 + 64) + (47 + 4627) + (45 + 2592 + 4627) + (77 + 32 + 64) + 3 * 60;
    TEST_ASSERT(mxd_block_serialized_size(&b) == size, "signatures, JOIN, EVICT and score entries add their bytes");
    TEST_ASSERT(wire_length(&b) == size, "and that is the length of the serialization");

    uint8_t *data = NULL;
    size_t len = 0;
    mxd_block_t back;
    memset(&back, 0, sizeof(back));
    TEST_ASSERT(mxd_serialize_block_for_network(&b, &data, &len) == 0, "serialize");
    TEST_ASSERT(mxd_deserialize_block_from_network(data, len, &back) == 0, "the serialization reads back");
    TEST_ASSERT(back.transaction_count == 3 && back.validation_count == 2 && back.rapid_membership_count == 1 &&
                back.rapid_eviction_count == 1 && back.validator_scores_count == 3,
                "with every entry it was given");
    TEST_ASSERT(back.transactions[1].length == 3000 && back.validation_chain[1].signature_length == MXD_SIGNATURE_MAX,
                "each with its length");
    TEST_ASSERT(mxd_block_serialized_size(&back) == size, "and measures the same");
    free(data);
    mxd_free_block(&back);
    mxd_free_block(&b);
    TEST_END("A");
}

static void test_mempool_budget(void) {
    TEST_START("B: mempool transactions fill a block up to its budget and no further");
    const uint32_t validators = 5;
    mxd_block_t *blk = open_proposal(validators);
    const size_t bare = mxd_block_serialized_size(blk);
    const size_t budget = MXD_MAX_BLOCK_BYTES - MXD_BLOCK_PROTOCOL_HEADROOM;
    const size_t per_tx = (size_t)HEAVY_TX_BYTES + MXD_BLOCK_TRANSACTION_OVERHEAD;
    const uint32_t fit = (uint32_t)((budget - bare) / per_tx);
    TEST_ASSERT(fit >= 2 && fit < HEAVY_COUNT, "the block takes some of the payments and not all");
    TEST_ASSERT(mxd_block_bytes_still_to_come(blk, validators) == validators * PER_VALIDATOR_BYTES,
                "an open block still gains a score entry and a signature per validator");

    /* One transaction larger than the transactions of a whole block may be. */
    mxd_transaction_t giant;
    build_giant(&giant, 120);
    TEST_ASSERT(mxd_include_transaction_in_block(&giant) == MXD_INCLUDE_TOO_LARGE,
                "a transaction no block could carry is refused for good");
    TEST_ASSERT(blk->transaction_count == 0, "and nothing entered the block");
    mxd_free_transaction(&giant);

    for (uint32_t i = 0; i < fit; i++) {
        TEST_ASSERT(mxd_include_transaction_in_block(&heavy[i]) == MXD_INCLUDE_OK, "payment included");
    }
    TEST_ASSERT(blk->transaction_count == fit, "as many payments as fit");
    TEST_ASSERT(blk->transactions[0].length == HEAVY_TX_BYTES, "each payment has the expected size");
    size_t used = mxd_block_serialized_size(blk);
    TEST_ASSERT(used == bare + fit * per_tx && used <= budget, "the block is within its budget");
    TEST_ASSERT(used + per_tx > budget, "and one more payment would pass it");

    TEST_ASSERT(mxd_include_transaction_in_block(&heavy[fit]) == MXD_INCLUDE_NO_ROOM,
                "the next payment is left for the next block");
    TEST_ASSERT(blk->transaction_count == fit && mxd_block_serialized_size(blk) == used, "the block did not change");

    /* The entry point that checks nothing else still keeps the hard limit:
     * what one message carries once the block is signed. */
    const uint32_t hard_fit = (uint32_t)((MXD_MAX_BLOCK_BYTES - bare - validators * PER_VALIDATOR_BYTES) / per_tx);
    TEST_ASSERT(hard_fit > fit && hard_fit < HEAVY_COUNT, "one message carries more than the mempool may fill");
    for (uint32_t i = fit; i < hard_fit; i++) {
        TEST_ASSERT(mxd_add_transaction_to_block(&heavy[i]) == 0, "added below the hard limit");
    }
    TEST_ASSERT(mxd_add_transaction_to_block(&heavy[hard_fit]) == -1, "refused at the hard limit");
    TEST_ASSERT(blk->transaction_count == hard_fit && mxd_block_fits_message(blk, validators),
                "and the block still fits in one message once signed");

    blk = open_proposal(validators);
    for (uint32_t i = 0; i < fit; i++) {
        TEST_ASSERT(mxd_include_transaction_in_block(&heavy[i]) == MXD_INCLUDE_OK, "payment included");
    }

    /* What is left of the budget goes to a transaction that fits. */
    mxd_transaction_t small;
    build_payment(&small, &carol, 1, 1);
    TEST_ASSERT(mxd_include_transaction_in_block(&small) == MXD_INCLUDE_OK, "a smaller transaction still enters");
    TEST_ASSERT(blk->transaction_count == fit + 1, "one more transaction in the block");
    mxd_free_transaction(&small);
    used = mxd_block_serialized_size(blk);
    TEST_ASSERT(used <= budget, "still within the budget");

    /* The headroom is for the protocol's own entries. */
    TEST_ASSERT(mxd_block_has_room(MXD_BLOCK_MEMBERSHIP_ENTRY_OVERHEAD + DILITHIUM5_PUB_LEN + MXD_SIGNATURE_MAX),
                "a JOIN entry has room in a block the mempool filled");
    TEST_ASSERT(!mxd_block_has_room(MXD_MAX_BLOCK_BYTES), "nothing has room for a whole message more");

    /* Scored and signed by every validator, the block is still one message. */
    TEST_ASSERT(mxd_block_fits_message(blk, validators), "the block fits in one message once signed");
    size_t to_come = mxd_block_bytes_still_to_come(blk, validators);
    score_and_sign(blk, validators);
    size_t complete = mxd_block_serialized_size(blk);
    TEST_ASSERT(complete == used + to_come, "the room kept free is exactly what the block gained");
    TEST_ASSERT(mxd_block_bytes_still_to_come(blk, validators) == 0, "and nothing more is to come");
    TEST_ASSERT(wire_length(blk) == complete && complete <= MXD_MAX_MESSAGE_SIZE,
                "the complete block can be sent as one message");
    unscore_and_unsign(blk);

    /* The payment that did not fit is the first of the next block. */
    blk = open_proposal(validators);
    TEST_ASSERT(mxd_include_transaction_in_block(&heavy[fit]) == MXD_INCLUDE_OK, "what was left enters the next block");
    TEST_ASSERT(mxd_stop_block_proposal() == 0, "stop proposal");
    TEST_ASSERT(mxd_include_transaction_in_block(&heavy[0]) == MXD_INCLUDE_ERROR, "nothing is added without an open proposal");
    TEST_ASSERT(!mxd_block_has_room(1), "and no proposal has no room");
    TEST_END("B");
}

static void test_validator_set_size(void) {
    TEST_START("C: the budget follows the size of the validator set");
    /* With 100 signers the block gains more than the fixed headroom. */
    uint32_t validators = 100;
    mxd_block_t *blk = open_proposal(validators);
    size_t bare = mxd_block_serialized_size(blk);
    size_t to_come = mxd_block_bytes_still_to_come(blk, validators);
    TEST_ASSERT(to_come == validators * PER_VALIDATOR_BYTES && to_come > MXD_BLOCK_PROTOCOL_HEADROOM,
                "100 validators need more than the fixed headroom");
    const size_t per_tx = (size_t)HEAVY_TX_BYTES + MXD_BLOCK_TRANSACTION_OVERHEAD;
    uint32_t fit = (uint32_t)((MXD_MAX_BLOCK_BYTES - bare - to_come) / per_tx);
    TEST_ASSERT(fit >= 1 && fit < HEAVY_COUNT, "fewer payments fit");
    for (uint32_t i = 0; i < fit; i++) {
        TEST_ASSERT(mxd_include_transaction_in_block(&heavy[i]) == MXD_INCLUDE_OK, "payment included");
    }
    TEST_ASSERT(mxd_include_transaction_in_block(&heavy[fit]) == MXD_INCLUDE_NO_ROOM, "the next one waits");
    TEST_ASSERT(mxd_block_fits_message(blk, validators), "the block fits in one message once signed");
    size_t used = mxd_block_serialized_size(blk);
    score_and_sign(blk, validators);
    TEST_ASSERT(mxd_block_serialized_size(blk) == used + to_come, "the room kept free is what 100 validators add");
    TEST_ASSERT(wire_length(blk) <= MXD_MAX_MESSAGE_SIZE, "the complete block can be sent as one message");
    unscore_and_unsign(blk);

    /* A set whose signatures alone pass one message leaves room for nothing. */
    validators = 300;
    blk = open_proposal(validators);
    TEST_ASSERT(!mxd_block_fits_message(blk, validators), "300 signatures do not fit in one message");
    TEST_ASSERT(!mxd_block_has_room(1), "so the block has room for nothing");
    mxd_transaction_t small;
    build_payment(&small, &carol, 1, 1);
    TEST_ASSERT(mxd_include_transaction_in_block(&small) == MXD_INCLUDE_TOO_LARGE, "and takes no transaction");
    TEST_ASSERT(blk->transaction_count == 0, "the block stays empty");
    mxd_free_transaction(&small);

    /* A proposal that was not told its validators keeps the fixed headroom. */
    TEST_ASSERT(mxd_stop_block_proposal() == 0, "stop proposal");
    TEST_ASSERT(mxd_start_block_proposal(genesis_hash, 1) == 0, "open proposal");
    TEST_ASSERT(mxd_get_block_validators() == 0, "a new proposal starts with no validators set");
    blk = mxd_get_current_block();
    fit = (uint32_t)((MXD_MAX_BLOCK_BYTES - MXD_BLOCK_PROTOCOL_HEADROOM - bare) / per_tx);
    for (uint32_t i = 0; i < fit; i++) {
        TEST_ASSERT(mxd_include_transaction_in_block(&heavy[i]) == MXD_INCLUDE_OK, "payment included");
    }
    TEST_ASSERT(mxd_include_transaction_in_block(&heavy[fit]) == MXD_INCLUDE_NO_ROOM, "the fixed headroom is kept");
    TEST_ASSERT(mxd_stop_block_proposal() == 0, "stop proposal");
    TEST_END("C");
}

static void test_protocol_entries_use_headroom(void) {
    TEST_START("D: bridge mints use the headroom, up to what one message carries");
    const uint32_t validators = 5;
    mxd_block_t *blk = open_proposal(validators);
    const size_t budget = MXD_MAX_BLOCK_BYTES - MXD_BLOCK_PROTOCOL_HEADROOM;
    const size_t per_tx = (size_t)HEAVY_TX_BYTES + MXD_BLOCK_TRANSACTION_OVERHEAD;
    const uint32_t fit = (uint32_t)((budget - mxd_block_serialized_size(blk)) / per_tx);
    for (uint32_t i = 0; i < fit; i++) {
        TEST_ASSERT(mxd_include_transaction_in_block(&heavy[i]) == MXD_INCLUDE_OK, "payment included");
    }
    TEST_ASSERT(mxd_include_transaction_in_block(&heavy[fit]) == MXD_INCLUDE_NO_ROOM, "the mempool filled its part");

    mxd_transaction_v3_t mint;
    build_mint(&mint, 0x22);
    size_t mint_len = 0;
    uint8_t *mint_bytes = mxd_serialize_transaction_v3_for_block(&mint, &mint_len);
    TEST_ASSERT(mint_bytes != NULL && mint_len > 5 * (DILITHIUM5_PUB_LEN + MXD_SIGNATURE_MAX), "a mint with five attestations");
    free(mint_bytes);

    size_t used = mxd_block_serialized_size(blk);
    size_t to_come = mxd_block_bytes_still_to_come(blk, validators);
    uint32_t mints_fit = (uint32_t)((MXD_MAX_BLOCK_BYTES - used - to_come) / (mint_len + MXD_BLOCK_TRANSACTION_OVERHEAD));
    TEST_ASSERT(mints_fit >= 1, "at least one mint fits in the headroom");
    for (uint32_t i = 0; i < mints_fit; i++) {
        TEST_ASSERT(mxd_add_transaction_v3_to_block(&mint) == 0, "mint added to a block the mempool filled");
    }
    TEST_ASSERT(blk->transaction_count == fit + mints_fit, "payments and mints in the block");
    TEST_ASSERT(mxd_add_transaction_v3_to_block(&mint) == MXD_INCLUDE_NO_ROOM, "one mint more does not fit and waits");
    TEST_ASSERT(blk->transaction_count == fit + mints_fit, "the block did not change");
    mxd_free_transaction_v3(&mint);

    mxd_transaction_t small;
    build_payment(&small, &carol, 1, 1);
    TEST_ASSERT(mxd_include_transaction_in_block(&small) == MXD_INCLUDE_NO_ROOM,
                "a mempool transaction does not enter the headroom, however small");
    mxd_free_transaction(&small);

    TEST_ASSERT(mxd_block_fits_message(blk, validators), "the block fits in one message once signed");
    score_and_sign(blk, validators);
    TEST_ASSERT(wire_length(blk) <= MXD_MAX_MESSAGE_SIZE, "the complete block can be sent as one message");
    unscore_and_unsign(blk);
    TEST_ASSERT(mxd_stop_block_proposal() == 0, "stop proposal");
    TEST_END("D");
}

static void test_fits_message(void) {
    TEST_START("E: mxd_block_fits_message on finished blocks");
    TEST_ASSERT(!mxd_block_fits_message(NULL, 0), "no block does not fit");

    uint8_t prev[64] = {0};
    mxd_block_t b;
    memset(&b, 0, sizeof(b));
    TEST_ASSERT(mxd_init_block(&b, prev) == 0, "init block");
    b.version = mxd_get_required_protocol_version(1, mxd_get_network_type());
    b.height = 1;
    b.validator_scores = calloc(5, sizeof(mxd_validator_score_entry_t));
    TEST_ASSERT(b.validator_scores != NULL, "alloc scores");
    b.validator_scores_count = b.validator_scores_capacity = 5;
    const size_t bare = mxd_block_serialized_size(&b);
    const size_t one_signature = (size_t)MXD_BLOCK_SIGNATURE_ENTRY_OVERHEAD + MXD_SIGNATURE_MAX;

    /* One transaction sized so that the block is exactly one message once
     * five validators have signed it. */
    size_t tx_len = MXD_MAX_BLOCK_BYTES - bare - MXD_BLOCK_TRANSACTION_OVERHEAD - 5 * one_signature;
    uint8_t *payload = calloc(1, tx_len + 1);
    TEST_ASSERT(payload != NULL, "alloc payload");
    TEST_ASSERT(mxd_add_transaction(&b, payload, tx_len) == 0, "add transaction");
    TEST_ASSERT(mxd_block_bytes_still_to_come(&b, 5) == 5 * one_signature, "a scored block still gains its signatures");
    TEST_ASSERT(mxd_block_fits_message(&b, 5), "exactly one message once signed: it fits");
    TEST_ASSERT(!mxd_block_fits_message(&b, 6), "a sixth signature would not fit");

    /* The same block one byte larger. */
    free(b.transactions[0].data);
    b.transactions[0].data = payload;
    b.transactions[0].length = tx_len + 1;
    TEST_ASSERT(mxd_block_serialized_size(&b) <= MXD_MAX_MESSAGE_SIZE, "it could be broadcast today");
    TEST_ASSERT(!mxd_block_fits_message(&b, 5), "but not served once signed: it does not fit");
    TEST_ASSERT(mxd_block_fits_message(&b, 4), "with four validators it would");

    /* Signatures already present are not counted twice. */
    b.validation_chain = calloc(5, sizeof(mxd_validator_signature_t));
    TEST_ASSERT(b.validation_chain != NULL, "alloc signatures");
    b.validation_count = b.validation_capacity = 5;
    for (uint32_t i = 0; i < 5; i++) b.validation_chain[i].signature_length = MXD_SIGNATURE_MAX;
    TEST_ASSERT(mxd_block_bytes_still_to_come(&b, 5) == 0, "a fully signed block gains nothing");
    TEST_ASSERT(mxd_block_serialized_size(&b) == MXD_MAX_BLOCK_BYTES + 1 && !mxd_block_fits_message(&b, 5),
                "one byte above one message does not fit");
    b.transactions[0].length = tx_len;
    TEST_ASSERT(mxd_block_serialized_size(&b) == MXD_MAX_BLOCK_BYTES && mxd_block_fits_message(&b, 5),
                "exactly one message fits");
    TEST_ASSERT(wire_length(&b) == MXD_MAX_MESSAGE_SIZE, "and that is the length that travels");
    mxd_free_block(&b);
    TEST_END("E");
}

static void test_tick_splits_pending_work(void) {
    TEST_START("F: the tick turns more pending payments than one block may carry into two blocks");
    const size_t budget = MXD_MAX_BLOCK_BYTES - MXD_BLOCK_PROTOCOL_HEADROOM;
    const size_t per_tx = (size_t)HEAVY_TX_BYTES + MXD_BLOCK_TRANSACTION_OVERHEAD;
    TEST_ASSERT(mxd_stop_block_proposal() == 0, "no proposal left open");
    TEST_ASSERT(mxd_init_mempool() == 0, "reset mempool");
    for (uint32_t i = 0; i < HEAVY_COUNT; i++) {
        TEST_ASSERT(mxd_add_to_mempool(&heavy[i], MXD_PRIORITY_MEDIUM) == 0, "payment in the mempool");
    }
    TEST_ASSERT(HEAVY_COUNT * per_tx > MXD_MAX_MESSAGE_SIZE, "together they are larger than one message");

    const uint32_t h = chain_height();
    TEST_ASSERT(tick() == 0, "tick starts the proposal");
    const mxd_block_t *blk = mxd_get_current_block();
    TEST_ASSERT(blk != NULL && blk->height == h, "proposal open");
    const uint32_t fit = (uint32_t)((budget - (mxd_block_serialized_size(blk) - blk->transaction_count * per_tx)) / per_tx);
    TEST_ASSERT(fit < HEAVY_COUNT && blk->transaction_count == fit, "the block took the payments that fit");
    TEST_ASSERT(mxd_get_mempool_size() == HEAVY_COUNT - fit, "the rest is still in the mempool");

    TEST_ASSERT(tick_until_closed() == 1, "the block is closed, signed and stored");
    TEST_ASSERT(chain_height() == h + 1, "height advanced");
    TEST_ASSERT(mxd_get_mempool_size() == HEAVY_COUNT - fit, "what did not fit was not dropped");

    mxd_block_t stored;
    memset(&stored, 0, sizeof(stored));
    TEST_ASSERT(mxd_retrieve_block_by_height(h, &stored) == 0, "first block stored");
    TEST_ASSERT(stored.transaction_count == fit, "with the payments that fit");
    TEST_ASSERT(mxd_block_serialized_size(&stored) <= budget + stored.validation_count * PER_VALIDATOR_BYTES,
                "within its budget, signature and scores aside");
    TEST_ASSERT(wire_length(&stored) <= MXD_MAX_MESSAGE_SIZE, "it can be sent as one message");
    TEST_ASSERT(mxd_block_fits_message(&stored, (uint32_t)table.count), "also once fully signed");
    mxd_free_block(&stored);

    uint32_t blocks = 1;
    while (mxd_get_mempool_size() > 0 && blocks < 10) {
        TEST_ASSERT(tick_until_closed() == 1, "the next block takes what was left");
        blocks++;
        memset(&stored, 0, sizeof(stored));
        TEST_ASSERT(mxd_retrieve_block_by_height(h + blocks - 1, &stored) == 0, "block stored");
        TEST_ASSERT(stored.transaction_count >= 1, "it carries payments");
        TEST_ASSERT(wire_length(&stored) <= MXD_MAX_MESSAGE_SIZE, "it can be sent as one message");
        TEST_ASSERT(mxd_block_fits_message(&stored, (uint32_t)table.count), "also once fully signed");
        mxd_free_block(&stored);
    }
    TEST_ASSERT(mxd_get_mempool_size() == 0, "every payment was taken");
    TEST_ASSERT(blocks == (HEAVY_COUNT + fit - 1) / fit, "in as many blocks as it takes and no more");
    TEST_ASSERT(chain_height() == h + blocks, "one height per block");

    for (uint32_t i = 0; i < HEAVY_COUNT; i++) {
        for (uint32_t j = 0; j < heavy[i].input_count; j++) {
            mxd_utxo_t out;
            TEST_ASSERT(mxd_get_utxo(heavy[i].inputs[j].prev_tx_hash, 0, &out) == 0 && out.is_spent,
                        "every input of every payment is spent");
        }
    }
    TEST_END("F");
}

static void test_tick_refuses_oversized_without_empty_block(void) {
    TEST_START("G: a valid transaction above a block's budget is dropped and leaves no empty block");
    /* 108 ML-DSA-87 inputs: valid, and larger than the mempool's part of a
     * block that holds nothing else. */
    mxd_transaction_t giant;
    build_payment(&giant, &alice, 108, 1);
    TEST_ASSERT(mxd_stop_block_proposal() == 0, "no proposal left open");
    TEST_ASSERT(mxd_init_mempool() == 0, "reset mempool");
    TEST_ASSERT(mxd_add_to_mempool(&giant, MXD_PRIORITY_MEDIUM) == 0, "the mempool admits it");

    const uint32_t h = chain_height();
    TEST_ASSERT(tick() == 0, "tick starts the proposal: the transaction is valid");
    const mxd_block_t *blk = mxd_get_current_block();
    TEST_ASSERT(blk != NULL && blk->height == h, "proposal open");
    const size_t budget = MXD_MAX_BLOCK_BYTES - MXD_BLOCK_PROTOCOL_HEADROOM - mxd_block_serialized_size(blk);
    TEST_ASSERT((size_t)(96 + 108 * 7292 + 40) + MXD_BLOCK_TRANSACTION_OVERHEAD > budget, "it is above the budget of a whole block");
    TEST_ASSERT((size_t)(96 + 108 * 7292 + 40) < MXD_MAX_BLOCK_BYTES, "and below what one message carries");
    TEST_ASSERT(blk->transaction_count == 0, "it did not enter the block");
    TEST_ASSERT(mxd_get_mempool_size() == 0, "and was dropped from the mempool");

    TEST_ASSERT(tick_until_closed() == -1, "the proposal ends without a block");
    TEST_ASSERT(mxd_get_current_block() == NULL, "proposal closed");
    TEST_ASSERT(chain_height() == h, "no empty block became the tip");
    TEST_ASSERT(mxd_block_exists_at_height(h) == 0, "and none was stored");
    mxd_utxo_t out;
    TEST_ASSERT(mxd_get_utxo(giant.inputs[0].prev_tx_hash, 0, &out) == 0 && !out.is_spent, "nothing was spent");
    mxd_free_transaction(&giant);

    /* The height was not used up. */
    mxd_transaction_t small;
    build_payment(&small, &carol, 1, 1);
    TEST_ASSERT(mxd_add_to_mempool(&small, MXD_PRIORITY_MEDIUM) == 0, "a payment arrives");
    mxd_free_transaction(&small);
    TEST_ASSERT(tick_until_closed() == 1, "it is proposed at the height the dropped transaction left free");
    TEST_ASSERT(chain_height() == h + 1, "and its block becomes the tip");
    TEST_END("G");
}

static void test_tick_keeps_mint_queue_order(void) {
    TEST_START("H: mints enter in queue order; what does not fit keeps its place in the queue");
    TEST_ASSERT(mxd_stop_block_proposal() == 0, "no proposal left open");
    TEST_ASSERT(mxd_init_mempool() == 0, "reset mempool");
    TEST_ASSERT(mxd_pending_bridge_count() == 0, "the queue of mints starts empty");

    /* The queue API on its own. */
    TEST_ASSERT(mxd_peek_bridge_mints(NULL, 1, NULL) == -1, "peek needs somewhere to copy to");
    mxd_transaction_v3_t probe;
    size_t probed = 7;
    TEST_ASSERT(mxd_peek_bridge_mints(&probe, 1, &probed) == 0 && probed == 0, "nothing to peek at in an empty queue");

    /* How many of these mints one message carries, for the one validator of
     * this chain, and four more than that. */
    mxd_transaction_v3_t sample;
    build_mint(&sample, 1);
    size_t mint_len = 0;
    uint8_t *mint_bytes = mxd_serialize_transaction_v3_for_block(&sample, &mint_len);
    TEST_ASSERT(mint_bytes != NULL, "serialize mint");
    free(mint_bytes);
    mxd_free_transaction_v3(&sample);
    const size_t per_mint = mint_len + MXD_BLOCK_TRANSACTION_OVERHEAD;
    const uint32_t fit = (uint32_t)((MXD_MAX_BLOCK_BYTES - 441 - table.count * PER_VALIDATOR_BYTES) / per_mint);
    const uint32_t total = fit + 4;
    TEST_ASSERT(fit > 16 && total <= MXD_MAX_PENDING_BRIDGE_TXS && total < 250, "more mints than two passes take, within the queue");

    mxd_transaction_v3_t *mints = calloc(total, sizeof(mxd_transaction_v3_t));
    TEST_ASSERT(mints != NULL, "alloc mints");
    for (uint32_t i = 0; i < total; i++) {
        build_mint(&mints[i], (uint8_t)(i + 1));
        TEST_ASSERT(mxd_queue_bridge_mint(&mints[i]) == 0, "mint queued");
    }
    TEST_ASSERT(mxd_pending_bridge_count() == total, "all of them are pending");

    mxd_transaction_v3_t seen[4];
    size_t n = 0;
    TEST_ASSERT(mxd_peek_bridge_mints(seen, 2, &n) == 0 && n == 2, "peek copies the two oldest");
    TEST_ASSERT(memcmp(seen[0].tx_hash, mints[0].tx_hash, 64) == 0 && memcmp(seen[1].tx_hash, mints[1].tx_hash, 64) == 0,
                "oldest first");
    TEST_ASSERT(mxd_pending_bridge_count() == total, "and leaves them in the queue");
    mxd_free_transaction_v3(&seen[0]);
    mxd_free_transaction_v3(&seen[1]);

    /* The tick: sixteen per pass, in order, until the block is one message. */
    const uint32_t h = chain_height();
    TEST_ASSERT(tick() == 0, "tick starts the proposal and takes the first sixteen");
    const mxd_block_t *blk = mxd_get_current_block();
    TEST_ASSERT(blk != NULL && blk->height == h && blk->transaction_count == 16, "sixteen mints in the block");
    TEST_ASSERT(mxd_pending_bridge_count() == total - 16, "and out of the queue");
    for (int pass = 0; pass < 20 && blk->transaction_count < fit; pass++) {
        TEST_ASSERT(tick() == 0, "another pass");
    }
    TEST_ASSERT(blk->transaction_count == fit, "the block took the mints one message carries");
    TEST_ASSERT(mxd_block_fits_message(blk, (uint32_t)table.count), "and still fits in one message once signed");
    TEST_ASSERT(mxd_pending_bridge_count() == 4, "the rest is still queued");
    TEST_ASSERT(mxd_peek_bridge_mints(seen, 4, &n) == 0 && n == 4, "peek at the rest");
    for (uint32_t i = 0; i < 4; i++) {
        TEST_ASSERT(memcmp(seen[i].tx_hash, mints[fit + i].tx_hash, 64) == 0, "in the order they were queued");
        mxd_free_transaction_v3(&seen[i]);
    }
    for (uint32_t i = 0; i < blk->transaction_count; i++) {
        TEST_ASSERT(blk->transactions[i].length == mint_len, "every entry of the block is a mint");
    }
    TEST_ASSERT(tick() == 0, "third pass");
    TEST_ASSERT(blk->transaction_count == fit && mxd_pending_bridge_count() == 4, "which changes nothing");

    /* None of these mints is valid, so nothing is left when the block closes. */
    TEST_ASSERT(tick_until_closed() == -1, "the proposal ends without a block");
    TEST_ASSERT(chain_height() == h && mxd_block_exists_at_height(h) == 0, "no block was stored");
    TEST_ASSERT(mxd_pending_bridge_count() == 4, "what the block refused was dropped, what waited still waits");

    for (uint32_t i = 0; i < total; i++) {
        mxd_pending_bridge_remove(&mints[i]);
        mxd_free_transaction_v3(&mints[i]);
    }
    free(mints);
    TEST_ASSERT(mxd_pending_bridge_count() == 0, "the queue is empty again");
    TEST_ASSERT(mxd_stop_block_proposal() == 0, "no proposal left open");
    TEST_END("H");
}

int main(void) {
    printf("=== Block size budget tests ===\n");
    if (system("rm -rf " DB_PATH) != 0) {
        printf("warning: could not remove stale test database\n");
    }
    mxd_network_type_t saved = mxd_get_network_type();
    mxd_set_network_type(MXD_NETWORK_DEVNET);

    TEST_ASSERT(mxd_init_utxo_db(DB_PATH) == 0, "init DB");
    TEST_ASSERT(mxd_init_transaction_validation() == 0, "init validation");
    TEST_ASSERT(mxd_init_mempool() == 0, "init mempool");

    make_wallet(&validator, MXD_SIGALG_ED25519);
    make_wallet(&alice, MXD_SIGALG_DILITHIUM5);
    make_wallet(&bob, MXD_SIGALG_ED25519);
    make_wallet(&carol, MXD_SIGALG_ED25519);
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
    TEST_ASSERT(mxd_init_block_proposer(validator.addr) == 0, "init proposer");

    for (uint32_t i = 0; i < HEAVY_COUNT; i++) {
        build_payment(&heavy[i], &alice, HEAVY_INPUTS, HEAVY_OUTPUTS);
    }

    test_serialized_size();
    test_mempool_budget();
    test_validator_set_size();
    test_protocol_entries_use_headroom();
    test_fits_message();
    test_tick_splits_pending_work();
    test_tick_refuses_oversized_without_empty_block();
    test_tick_keeps_mint_queue_order();

    for (uint32_t i = 0; i < HEAVY_COUNT; i++) {
        mxd_free_transaction(&heavy[i]);
    }
    mxd_stop_block_proposal();
    mxd_init_mempool();
    mxd_free_rapid_table(&table);
    mxd_test_clear_validator_pubkeys();
    mxd_close_utxo_db();
    mxd_set_network_type(saved);
    if (system("rm -rf " DB_PATH) != 0) {
        printf("warning: could not remove test database\n");
    }
    printf("\nAll block size budget tests passed.\n");
    return 0;
}
