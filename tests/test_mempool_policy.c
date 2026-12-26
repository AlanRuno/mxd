/*
 * test_mempool_policy.c — mempool admission conflicts, expiry and memory.
 *
 *   A. An output can be spent by one pending transaction only: a second
 *      transaction spending an input already used in the mempool is refused.
 *   B. Entries expire: mxd_mempool_maintain removes what is older than
 *      MXD_MEMPOOL_MAX_AGE_SEC, at most once per sweep interval, and the
 *      consensus tick runs it.
 *   C. Removing, expiring or resetting entries releases their whole deep copy
 *      (public keys and signatures of every input included).
 */

#include "../include/mxd_mempool.h"
#include "../include/mxd_transaction.h"
#include "../include/mxd_rsc.h"
#include "../include/mxd_crypto.h"
#include "test_utils.h"

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static uint8_t pub[MXD_PUBKEY_MAX_LEN];
static uint8_t recipient[32];

static void outpoint(uint8_t hash[64], uint8_t seed) {
    memset(hash, seed, 64);
}

/* Unsigned transaction spending (seed_a,0) and, when seed_b != 0, (seed_b,0).
 * `salt` makes otherwise identical transactions distinct. */
static void build_tx(mxd_transaction_t *tx, uint8_t seed_a, uint8_t seed_b, mxd_amount_t salt) {
    uint8_t prev[64];
    TEST_ASSERT(mxd_create_transaction(tx) == 0, "create tx");
    outpoint(prev, seed_a);
    TEST_ASSERT(mxd_add_tx_input(tx, prev, 0, MXD_SIGALG_ED25519, pub, 32) == 0, "add input");
    if (seed_b) {
        outpoint(prev, seed_b);
        TEST_ASSERT(mxd_add_tx_input(tx, prev, 0, MXD_SIGALG_ED25519, pub, 32) == 0, "add second input");
    }
    TEST_ASSERT(mxd_add_tx_output(tx, recipient, 1000 + salt) == 0, "add output");
    tx->timestamp = 1790000000ULL;
}

static int add(uint8_t seed_a, uint8_t seed_b, mxd_amount_t salt, uint8_t hash_out[64]) {
    mxd_transaction_t tx;
    build_tx(&tx, seed_a, seed_b, salt);
    if (hash_out) TEST_ASSERT(mxd_calculate_tx_hash(&tx, hash_out) == 0, "tx hash");
    int rc = mxd_add_to_mempool(&tx, MXD_PRIORITY_MEDIUM);
    mxd_free_transaction(&tx);
    return rc;
}

static void test_conflicts(void) {
    TEST_START("A: one pending spender per output");
    TEST_ASSERT(mxd_init_mempool() == 0, "reset mempool");
    uint8_t h1[64];

    TEST_ASSERT(add(0x01, 0, 0, h1) == 0, "first spender of output 01 accepted");
    TEST_ASSERT(add(0x01, 0, 0, NULL) != 0, "the same transaction is not stored twice");
    TEST_ASSERT(add(0x01, 0, 7, NULL) != 0, "a different transaction spending output 01 is refused");
    TEST_ASSERT(add(0x02, 0x01, 0, NULL) != 0, "refused when any of its inputs is already used");
    TEST_ASSERT(mxd_get_mempool_size() == 1, "only the first spender is pending");

    TEST_ASSERT(add(0x02, 0, 0, NULL) == 0, "a transaction spending another output is accepted");
    TEST_ASSERT(add(0x03, 0x04, 0, NULL) == 0, "two free inputs accepted");
    TEST_ASSERT(add(0x04, 0, 0, NULL) != 0, "output 04 is now taken");
    TEST_ASSERT(mxd_get_mempool_size() == 3, "three pending transactions");

    /* The same output index of a different transaction is a different output. */
    mxd_transaction_t other;
    uint8_t prev[64];
    TEST_ASSERT(mxd_create_transaction(&other) == 0, "create tx");
    outpoint(prev, 0x01);
    TEST_ASSERT(mxd_add_tx_input(&other, prev, 1, MXD_SIGALG_ED25519, pub, 32) == 0, "add input (01, index 1)");
    TEST_ASSERT(mxd_add_tx_output(&other, recipient, 1000) == 0, "add output");
    other.timestamp = 1790000000ULL;
    TEST_ASSERT(mxd_add_to_mempool(&other, MXD_PRIORITY_MEDIUM) == 0, "another index of the same transaction is not a conflict");
    mxd_free_transaction(&other);

    /* Once the first spender leaves, the output is free again. */
    TEST_ASSERT(mxd_remove_from_mempool(h1) == 0, "remove the first spender");
    TEST_ASSERT(add(0x01, 0, 7, NULL) == 0, "output 01 can be spent by a new pending transaction");
    TEST_END("A");
}

static void test_expiry(void) {
    TEST_START("B: entries expire after MXD_MEMPOOL_MAX_AGE_SEC");
    TEST_ASSERT(mxd_init_mempool() == 0, "reset mempool");
    uint8_t ha[64], hb[64];

    TEST_ASSERT(add(0x11, 0, 0, ha) == 0, "transaction A pending");
    mxd_mempool_maintain();                                   /* a sweep has just run */
    TEST_ASSERT(mxd_get_mempool_size() == 1, "a fresh entry survives a sweep");

    mxd_test_mempool_age(MXD_MEMPOOL_MAX_AGE_SEC - 30);
    TEST_ASSERT(add(0x12, 0, 0, hb) == 0, "transaction B pending, much younger");
    TEST_ASSERT(mxd_mempool_maintain() == 0 && mxd_get_mempool_size() == 2, "nothing is past the maximum age yet");

    mxd_test_mempool_age(MXD_MEMPOOL_SWEEP_INTERVAL_SEC - 10);
    /* A is now past the maximum age, but the previous sweep is too recent. */
    TEST_ASSERT(mxd_mempool_maintain() == 0 && mxd_get_mempool_size() == 2, "sweeps are rate-limited");

    mxd_test_mempool_age(20);
    TEST_ASSERT(mxd_mempool_maintain() == 1, "the due sweep removes exactly the expired entry");
    mxd_transaction_t found;
    memset(&found, 0, sizeof(found));
    TEST_ASSERT(mxd_get_from_mempool(ha, &found) != 0, "A is gone");
    TEST_ASSERT(mxd_get_from_mempool(hb, &found) == 0, "B is still pending");
    mxd_free_transaction(&found);
    TEST_ASSERT(add(0x11, 0, 0, NULL) == 0, "the expired transaction can be submitted again");

    /* The consensus tick carries the sweep (no validators: the tick does nothing else). */
    TEST_ASSERT(mxd_init_mempool() == 0, "reset mempool");
    TEST_ASSERT(add(0x13, 0, 0, NULL) == 0, "transaction pending");
    mxd_test_mempool_age(MXD_MEMPOOL_MAX_AGE_SEC + MXD_MEMPOOL_SWEEP_INTERVAL_SEC);
    mxd_rapid_table_t empty;
    memset(&empty, 0, sizeof(empty));
    uint8_t addr[32] = {0}, key[64] = {0};
    TEST_ASSERT(mxd_consensus_tick(&empty, addr, key, key, MXD_SIGALG_ED25519) == 0, "tick");
    TEST_ASSERT(mxd_get_mempool_size() == 0, "the tick expired the old entry");
    TEST_END("B");
}

/* Under AddressSanitizer freed blocks stay in quarantine and still count in
 * VmRSS, so measure the bytes the allocator holds live instead. */
#if defined(__SANITIZE_ADDRESS__)
#define MEMPOOL_TEST_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define MEMPOOL_TEST_ASAN 1
#endif
#endif

#ifdef MEMPOOL_TEST_ASAN
#include <sanitizer/allocator_interface.h>
#endif

static long memory_kb(void) {
#ifdef MEMPOOL_TEST_ASAN
    return (long)(__sanitizer_get_current_allocated_bytes() / 1024);
#else
    long kb = -1;
    char line[128];
    FILE *status = fopen("/proc/self/status", "r");
    if (!status) return -1;
    while (fgets(line, sizeof(line), status)) {
        if (sscanf(line, "VmRSS: %ld", &kb) == 1) break;
    }
    fclose(status);
    return kb;
#endif
}

/* Eight inputs with ML-DSA-87 sized keys and signatures: about 58 kB per copy. */
static void build_heavy_tx(mxd_transaction_t *tx) {
    TEST_ASSERT(mxd_create_transaction(tx) == 0, "create tx");
    for (uint8_t i = 0; i < 8; i++) {
        uint8_t prev[64];
        outpoint(prev, (uint8_t)(0x80 + i));
        TEST_ASSERT(mxd_add_tx_input(tx, prev, 0, MXD_SIGALG_DILITHIUM5, pub, 2592) == 0, "add input");
        tx->inputs[i].signature = calloc(1, 4627);
        TEST_ASSERT(tx->inputs[i].signature != NULL, "alloc signature");
        tx->inputs[i].signature_length = 4627;
    }
    TEST_ASSERT(mxd_add_tx_output(tx, recipient, 1000) == 0, "add output");
    tx->timestamp = 1790000000ULL;
}

static void test_memory_is_released(void) {
    TEST_START("C: entries leaving the mempool release all their memory");
    TEST_ASSERT(mxd_init_mempool() == 0, "reset mempool");
    mxd_transaction_t tx;
    uint8_t hash[64];
    build_heavy_tx(&tx);
    TEST_ASSERT(mxd_calculate_tx_hash(&tx, hash) == 0, "tx hash");

    const int rounds = 300;                                   /* 3 paths x 300 x 58 kB = 52 MB if leaked */
    for (int warm = 0; warm < 2; warm++) {
        long before = memory_kb();
        for (int i = 0; i < rounds; i++) {
            TEST_ASSERT(mxd_add_to_mempool(&tx, MXD_PRIORITY_MEDIUM) == 0, "add");
            TEST_ASSERT(mxd_remove_from_mempool(hash) == 0, "remove");

            TEST_ASSERT(mxd_add_to_mempool(&tx, MXD_PRIORITY_MEDIUM) == 0, "add");
            mxd_test_mempool_age(10);
            TEST_ASSERT(mxd_clean_mempool(5) == 0 && mxd_get_mempool_size() == 0, "expire");

            TEST_ASSERT(mxd_add_to_mempool(&tx, MXD_PRIORITY_MEDIUM) == 0, "add");
            TEST_ASSERT(mxd_init_mempool() == 0 && mxd_get_mempool_size() == 0, "reset");
        }
        long after = memory_kb();
        if (warm == 0) continue;                              /* first pass only warms the allocator */
        printf("  memory %ld kB -> %ld kB over %d rounds\n", before, after, rounds);
        if (before >= 0 && after >= 0) {
            TEST_ASSERT(after - before < 8 * 1024, "memory did not grow with the number of removed entries");
        }
    }
    mxd_free_transaction(&tx);
    TEST_END("C");
}

int main(void) {
    printf("=== Mempool policy tests ===\n");
    memset(pub, 0x42, sizeof(pub));
    memset(recipient, 0x24, sizeof(recipient));

    test_conflicts();
    test_expiry();
    test_memory_is_released();

    mxd_init_mempool();
    printf("\nAll mempool policy tests passed.\n");
    return 0;
}
