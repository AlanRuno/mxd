/*
 * test_tx_admission.c — admission of transactions that arrive from peers.
 *
 * A MXD_MSG_TRANSACTIONS payload goes through mxd_mempool_admit_wire_transaction:
 *   A. the tx_hash field of the wire format is replaced by the identifier
 *      recomputed from the content, in the mempool and in the relayed copy;
 *      what is relayed is the canonical serialization, not the received bytes;
 *   B. the transaction must pass the same validation as the HTTP submission
 *      path (signature, existing and unspent inputs, ownership, conservation
 *      with overflow checks, chain_id); anything else is dropped and is
 *      neither stored nor relayed.
 */

#include "../include/mxd_mempool.h"
#include "../include/mxd_transaction.h"
#include "../include/mxd_utxo.h"
#include "../include/mxd_crypto.h"
#include "../include/mxd_address.h"
#include "../include/mxd_chain.h"
#include "test_utils.h"

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define DB_PATH "test_tx_admission_utxo.db"
#define FUNDS 1000000ULL

typedef struct {
    uint8_t pub[32];
    uint8_t priv[64];
    uint8_t addr[32];
} wallet_t;

static wallet_t alice, bob;
static uint8_t next_seed = 1;

static void make_wallet(wallet_t *w) {
    TEST_ASSERT(mxd_sig_keygen(MXD_SIGALG_ED25519, w->pub, w->priv) == 0, "keygen");
    TEST_ASSERT(mxd_derive_address(MXD_SIGALG_ED25519, w->pub, 32, w->addr) == 0, "derive address");
}

/* Create an unspent output of `amount` owned by `owner`; returns its tx hash. */
static void fund(const wallet_t *owner, mxd_amount_t amount, uint8_t out_hash[64]) {
    mxd_utxo_t utxo;
    memset(&utxo, 0, sizeof(utxo));
    memset(utxo.tx_hash, next_seed++, 64);
    utxo.output_index = 0;
    memcpy(utxo.owner_key, owner->addr, 32);
    utxo.amount = amount;
    utxo.required_signatures = 1;
    TEST_ASSERT(mxd_add_utxo(&utxo) == 0, "add utxo");
    memcpy(out_hash, utxo.tx_hash, 64);
}

/* One-input transaction spending (prev,0) with `signer`'s key, paying out1 (and
 * out2 when non-zero) to bob. tx_hash is left canonical. */
static void build_tx(mxd_transaction_t *tx, const uint8_t prev[64], const wallet_t *signer,
                     mxd_amount_t out1, mxd_amount_t out2, mxd_amount_t tip) {
    TEST_ASSERT(mxd_create_transaction(tx) == 0, "create tx");
    TEST_ASSERT(mxd_add_tx_input(tx, prev, 0, MXD_SIGALG_ED25519, signer->pub, 32) == 0, "add input");
    tx->inputs[0].amount = 0;   /* as after deserialization: the amount is not on the wire */
    TEST_ASSERT(mxd_add_tx_output(tx, bob.addr, out1) == 0, "add output");
    if (out2) TEST_ASSERT(mxd_add_tx_output(tx, bob.addr, out2) == 0, "add second output");
    TEST_ASSERT(mxd_set_voluntary_tip(tx, tip) == 0, "set tip");
    tx->timestamp = 1790000000ULL;
    TEST_ASSERT(mxd_sign_tx_input(tx, 0, MXD_SIGALG_ED25519, signer->priv) == 0, "sign input");
    TEST_ASSERT(mxd_calculate_tx_hash(tx, tx->tx_hash) == 0, "tx hash");
}

static int admit(const mxd_transaction_t *tx) {
    size_t len = 0;
    uint8_t *wire = mxd_serialize_transaction(tx, &len);
    TEST_ASSERT(wire != NULL, "serialize");
    uint8_t *relay = NULL;
    size_t relay_len = 0;
    int rc = mxd_mempool_admit_wire_transaction(wire, len, &relay, &relay_len);
    if (rc != 0) {
        TEST_ASSERT(relay == NULL && relay_len == 0, "a rejected transaction is not relayed");
    }
    free(relay);
    free(wire);
    return rc;
}

static void test_canonical_identifier(void) {
    TEST_START("A: the wire tx_hash is replaced by the canonical identifier; relay is canonical");
    uint8_t prev[64];
    fund(&alice, FUNDS, prev);

    mxd_transaction_t tx;
    build_tx(&tx, prev, &alice, FUNDS - 100, 0, 100);
    uint8_t canonical[64];
    memcpy(canonical, tx.tx_hash, 64);
    size_t canonical_len = 0;
    uint8_t *canonical_wire = mxd_serialize_transaction(&tx, &canonical_len);
    TEST_ASSERT(canonical_wire != NULL, "canonical serialization");

    /* What a peer sends: a tx_hash field naming some other transaction, plus trailing bytes. */
    memset(tx.tx_hash, 0xEE, 64);
    size_t len = 0;
    uint8_t *wire = mxd_serialize_transaction(&tx, &len);
    TEST_ASSERT(wire != NULL && len == canonical_len, "serialize with a foreign tx_hash");
    uint8_t *padded = malloc(len + 16);
    TEST_ASSERT(padded != NULL, "alloc");
    memcpy(padded, wire, len);
    memset(padded + len, 0x77, 16);

    uint8_t *relay = NULL;
    size_t relay_len = 0;
    TEST_ASSERT(mxd_mempool_admit_wire_transaction(padded, len + 16, &relay, &relay_len) == 0, "valid transaction admitted");
    TEST_ASSERT(mxd_get_mempool_size() == 1, "one transaction in the mempool");

    mxd_transaction_t held;
    memset(&held, 0, sizeof(held));
    TEST_ASSERT(mxd_get_from_mempool(canonical, &held) == 0, "found under the canonical identifier");
    TEST_ASSERT(memcmp(held.tx_hash, canonical, 64) == 0, "the mempool copy carries the canonical tx_hash, not the wire value");
    mxd_free_transaction(&held);

    TEST_ASSERT(relay != NULL && relay_len == canonical_len, "relay has the canonical length (trailing bytes dropped)");
    TEST_ASSERT(memcmp(relay, canonical_wire, canonical_len) == 0, "relay is the canonical serialization");

    /* The relayed copy is itself accepted nowhere twice: a second arrival is a duplicate. */
    uint8_t *relay2 = NULL;
    size_t relay2_len = 0;
    TEST_ASSERT(mxd_mempool_admit_wire_transaction(relay, relay_len, &relay2, &relay2_len) != 0, "duplicate not admitted again");
    TEST_ASSERT(relay2 == NULL && mxd_get_mempool_size() == 1, "duplicate neither stored nor relayed");

    TEST_ASSERT(mxd_remove_from_mempool(canonical) == 0, "removable by canonical identifier");
    free(relay); free(padded); free(wire); free(canonical_wire);
    mxd_free_transaction(&tx);
    TEST_END("A");
}

static void test_validation(void) {
    TEST_START("B: invalid transactions from peers are dropped");
    uint8_t prev[64];
    mxd_transaction_t tx;
    TEST_ASSERT(mxd_get_mempool_size() == 0, "mempool starts empty");

    /* Signature that does not verify, on a real unspent output. */
    fund(&alice, FUNDS, prev);
    build_tx(&tx, prev, &alice, FUNDS - 100, 0, 100);
    tx.inputs[0].signature[5] ^= 0x01;
    TEST_ASSERT(admit(&tx) != 0, "bad signature rejected");
    mxd_free_transaction(&tx);

    /* Valid signature by a key that does not own the output. */
    build_tx(&tx, prev, &bob, FUNDS - 100, 0, 100);
    TEST_ASSERT(admit(&tx) != 0, "spend by a non-owner rejected");
    mxd_free_transaction(&tx);

    /* Input that does not exist. */
    uint8_t ghost[64]; memset(ghost, 0xFD, 64);
    build_tx(&tx, ghost, &alice, FUNDS - 100, 0, 100);
    TEST_ASSERT(admit(&tx) != 0, "missing input rejected");
    mxd_free_transaction(&tx);

    /* Input already spent (a transaction that was mined before and is sent again). */
    uint8_t spent[64];
    fund(&alice, FUNDS, spent);
    build_tx(&tx, spent, &alice, FUNDS - 100, 0, 100);
    TEST_ASSERT(mxd_mark_utxo_spent(spent, 0) == 0, "mark spent");
    TEST_ASSERT(admit(&tx) != 0, "spent input rejected");
    mxd_free_transaction(&tx);

    /* Outputs whose sum wraps around 2^64. */
    build_tx(&tx, prev, &alice, 1ULL << 63, 1ULL << 63, 0);
    TEST_ASSERT(admit(&tx) != 0, "output sum overflow rejected");
    mxd_free_transaction(&tx);

    /* Tip that wraps the outputs + tip sum. */
    build_tx(&tx, prev, &alice, FUNDS, 0, UINT64_MAX - 10);
    TEST_ASSERT(admit(&tx) != 0, "outputs + tip overflow rejected");
    mxd_free_transaction(&tx);

    /* Outputs above the inputs. */
    build_tx(&tx, prev, &alice, FUNDS + 1, 0, 0);
    TEST_ASSERT(admit(&tx) != 0, "outputs above inputs rejected");
    mxd_free_transaction(&tx);

    /* Signed for another chain. */
    TEST_ASSERT(mxd_create_transaction(&tx) == 0, "create tx");
    tx.chain_id = (mxd_get_configured_chain_id() == MXD_CHAIN_ID_TESTNET) ? MXD_CHAIN_ID_MAINNET : MXD_CHAIN_ID_TESTNET;
    TEST_ASSERT(mxd_add_tx_input(&tx, prev, 0, MXD_SIGALG_ED25519, alice.pub, 32) == 0, "add input");
    tx.inputs[0].amount = 0;
    TEST_ASSERT(mxd_add_tx_output(&tx, bob.addr, FUNDS - 100) == 0, "add output");
    tx.timestamp = 1790000000ULL;
    TEST_ASSERT(mxd_sign_tx_input(&tx, 0, MXD_SIGALG_ED25519, alice.priv) == 0, "sign");
    TEST_ASSERT(mxd_calculate_tx_hash(&tx, tx.tx_hash) == 0, "hash");
    TEST_ASSERT(admit(&tx) != 0, "foreign chain_id rejected");
    mxd_free_transaction(&tx);

    /* No inputs at all (coinbase-shaped). */
    TEST_ASSERT(mxd_create_transaction(&tx) == 0, "create tx");
    TEST_ASSERT(mxd_add_tx_output(&tx, bob.addr, FUNDS) == 0, "add output");
    tx.timestamp = 1790000000ULL;
    TEST_ASSERT(mxd_calculate_tx_hash(&tx, tx.tx_hash) == 0, "hash");
    TEST_ASSERT(admit(&tx) != 0, "transaction without inputs rejected");
    mxd_free_transaction(&tx);

    /* Key buffers shorter than the declared algorithm's key: refused before any
     * verifier reads them (under AddressSanitizer an over-read aborts here). */
    static const struct { uint8_t algo; size_t key_len; size_t sig_len; } odd[] = {
        { MXD_SIGALG_DILITHIUM5, 32, 4627 },   /* ML-DSA-87 declared, 32-byte key */
        { MXD_SIGALG_ED25519, 5, 64 },         /* Ed25519 declared, 5-byte key */
        { MXD_SIGALG_ED25519, 0, 64 },         /* no key at all */
        { 9, 32, 64 },                         /* unknown algorithm */
    };
    for (size_t k = 0; k < sizeof(odd) / sizeof(odd[0]); k++) {
        TEST_ASSERT(mxd_create_transaction(&tx) == 0, "create tx");
        TEST_ASSERT(mxd_add_tx_input(&tx, prev, 0, odd[k].algo, alice.pub, odd[k].key_len) == 0, "add input");
        tx.inputs[0].amount = 0;
        tx.inputs[0].signature = calloc(1, odd[k].sig_len);
        TEST_ASSERT(tx.inputs[0].signature != NULL, "alloc signature");
        tx.inputs[0].signature_length = (uint16_t)odd[k].sig_len;
        TEST_ASSERT(mxd_add_tx_output(&tx, bob.addr, FUNDS - 100) == 0, "add output");
        tx.timestamp = 1790000000ULL;
        TEST_ASSERT(mxd_calculate_tx_hash(&tx, tx.tx_hash) == 0, "hash");
        TEST_ASSERT(admit(&tx) != 0, "input key of the wrong length for its algorithm rejected");
        mxd_free_transaction(&tx);
    }

    /* Bytes that are not a transaction. */
    uint8_t junk[200];
    memset(junk, 0xAB, sizeof(junk));
    TEST_ASSERT(mxd_mempool_admit_wire_transaction(junk, sizeof(junk), NULL, NULL) != 0, "garbage rejected");
    TEST_ASSERT(mxd_mempool_admit_wire_transaction(junk, 10, NULL, NULL) != 0, "truncated payload rejected");
    TEST_ASSERT(mxd_mempool_admit_wire_transaction(NULL, 0, NULL, NULL) != 0, "empty payload rejected");

    TEST_ASSERT(mxd_get_mempool_size() == 0, "nothing invalid reached the mempool");

    /* The untouched output is still spendable by its owner. */
    build_tx(&tx, prev, &alice, FUNDS - 100, 0, 100);
    TEST_ASSERT(admit(&tx) == 0, "valid spend of the same output admitted");
    TEST_ASSERT(mxd_get_mempool_size() == 1, "one transaction in the mempool");
    mxd_free_transaction(&tx);
    TEST_END("B");
}

int main(void) {
    printf("=== Peer transaction admission tests ===\n");
    if (system("rm -rf " DB_PATH) != 0) {
        printf("warning: could not remove stale test database\n");
    }
    TEST_ASSERT(mxd_init_utxo_db(DB_PATH) == 0, "init UTXO DB");
    TEST_ASSERT(mxd_init_transaction_validation() == 0, "init validation");
    TEST_ASSERT(mxd_init_mempool() == 0, "init mempool");

    make_wallet(&alice);
    make_wallet(&bob);

    test_canonical_identifier();
    test_validation();

    mxd_init_mempool();
    mxd_close_utxo_db();
    if (system("rm -rf " DB_PATH) != 0) {
        printf("warning: could not remove test database\n");
    }
    printf("\nAll peer transaction admission tests passed.\n");
    return 0;
}
