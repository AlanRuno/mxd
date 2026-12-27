/*
 * test_sync_pending_blocks.c — a block received from a peer never reaches the
 * buffer of a block request that has ended.
 *
 * The block sync asks its peers for a block and waits for the answer. The
 * buffer of that request belongs to the thread that asks. The threads that
 * receive blocks (mxd_handle_blocks_response) may place the block in it only
 * while the request is installed, and a block that no request asked for is
 * handled as an unsolicited block.
 *
 *   A. A block of the requested height arrives while the request waits: it is
 *      placed in the buffer, once. A second copy is not.
 *   B. A block of another height arrives while the request waits: the buffer
 *      is not touched, and the request still takes the block it asked for.
 *   C. A request that has ended takes nothing: a block of the height it asked
 *      for no longer reaches its buffer, before or after the buffer is freed.
 *      A request is for one block, only one request waits at a time, and a
 *      request is retired only with the buffer it was installed with.
 *   D. The same block from several threads at once: the request takes exactly
 *      one, and the others release what they read.
 *   E. Requests begin, end and are freed at once while other threads send
 *      large blocks of another height and blocks of the requested height.
 *      Nothing is written to a buffer that was freed (the address sanitizer
 *      sees such a write).
 *   F. The same, with every retired buffer kept for a while before it is
 *      freed: none of them changes after its request ended.
 *
 * Every block sent here carries a hash that is not its own. Those that take
 * the unsolicited path are refused at its first check and never reach the
 * chain, so no database is opened. That a valid block which no request asked
 * for is stored while a request waits is checked where valid blocks are built
 * (test_consensus_v12.c, C9).
 */

#include "../include/mxd_blockchain.h"
#include "../include/mxd_blockchain_db.h"
#include "../include/mxd_protocol_version.h"
#include "test_utils.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Internal to the block sync (src/mxd_blockchain_sync.c); no header declares them. */
extern int mxd_sync_request_begin(mxd_block_t *blocks, uint32_t count,
                                  uint32_t start_height, uint32_t end_height);
extern uint32_t mxd_sync_request_received(void);
extern uint32_t mxd_sync_request_end(const mxd_block_t *blocks);
extern void mxd_handle_blocks_response(const uint8_t *data, size_t data_len, uint32_t block_index);

#define ASKED_HEIGHT 7      /* the height the requests ask for */
#define OTHER_HEIGHT 900    /* a height no request asks for */

#define SMALL_TXS 3         /* transactions in a block of the requested height */
#define LARGE_TXS 4000      /* transactions in a block of the other height: slow to read */

#define SAME_BLOCK_THREADS 8
#define SAME_BLOCK_ROUNDS  40

#define CHURN_MS     2000   /* how long one pass of E or F runs */
#define CHURN_PASSES 5      /* passes E and F may take to see both outcomes of a request */
#define KEPT_BUFFERS 64     /* retired buffers F keeps before it frees them */

typedef struct {
    uint8_t *data;
    size_t len;
} wire_t;

static wire_t asked;        /* a block of ASKED_HEIGHT, as it travels */
static wire_t other;        /* a small block of OTHER_HEIGHT */
static wire_t other_large;  /* a large block of OTHER_HEIGHT */

/* The bytes that carry a block of `height` with `txs` transactions. */
static wire_t make_wire(uint32_t height, uint32_t txs, size_t tx_len) {
    uint8_t prev[64];
    memset(prev, 0x11, sizeof(prev));
    mxd_block_t b;
    TEST_ASSERT(mxd_init_block(&b, prev) == 0, "init block");
    b.version = mxd_get_required_protocol_version(height, mxd_get_network_type());
    b.height = height;

    uint8_t *payload = malloc(tx_len);
    TEST_ASSERT(payload != NULL, "alloc payload");
    memset(payload, 0x77, tx_len);
    for (uint32_t i = 0; i < txs; i++) {
        TEST_ASSERT(mxd_add_transaction(&b, payload, tx_len) == 0, "add transaction");
    }
    free(payload);

    b.validator_scores = calloc(3, sizeof(mxd_validator_score_entry_t));
    TEST_ASSERT(b.validator_scores != NULL, "alloc scores");
    b.validator_scores_count = b.validator_scores_capacity = 3;

    /* Not the hash of this block: the unsolicited path refuses it at once. */
    memset(b.block_hash, 0xEE, sizeof(b.block_hash));

    wire_t w = {NULL, 0};
    TEST_ASSERT(mxd_serialize_block_for_network(&b, &w.data, &w.len) == 0 && w.data != NULL, "serialize block");
    mxd_free_block(&b);
    return w;
}

static int untouched(const mxd_block_t *b) {
    const uint8_t *p = (const uint8_t *)b;
    for (size_t i = 0; i < sizeof(*b); i++) {
        if (p[i] != 0) return 0;
    }
    return 1;
}

static mxd_block_t *new_buffer(void) {
    mxd_block_t *blocks = calloc(1, sizeof(mxd_block_t));
    TEST_ASSERT(blocks != NULL, "alloc request buffer");
    return blocks;
}

/* A peer's block arrives. */
static void deliver(const wire_t *w) {
    mxd_handle_blocks_response(w->data, w->len, 0);
}

static void test_requested_block_is_placed_once(void) {
    TEST_START("A: a block of the requested height is placed in the buffer, once");
    mxd_block_t *blocks = new_buffer();
    TEST_ASSERT(mxd_sync_request_received() == 0, "nothing waits yet");
    TEST_ASSERT(mxd_sync_request_begin(blocks, 1, ASKED_HEIGHT, ASKED_HEIGHT) == 0, "request installed");
    TEST_ASSERT(mxd_sync_request_received() == 0 && untouched(&blocks[0]), "nothing received yet");

    deliver(&asked);
    TEST_ASSERT(mxd_sync_request_received() == 1, "the block was taken");
    TEST_ASSERT(blocks[0].height == ASKED_HEIGHT && blocks[0].transaction_count == SMALL_TXS &&
                blocks[0].validator_scores_count == 3, "and it is the block that was sent");

    const mxd_block_transaction_t *first = blocks[0].transactions;
    deliver(&asked);
    TEST_ASSERT(mxd_sync_request_received() == 1, "a second copy is not counted");
    TEST_ASSERT(blocks[0].transactions == first, "and does not replace the first");

    TEST_ASSERT(mxd_sync_request_end(blocks) == 1, "the request ends with its block");
    mxd_free_block(&blocks[0]);
    free(blocks);
    TEST_END("A");
}

static void test_other_height_leaves_request_alone(void) {
    TEST_START("B: a block of another height does not touch the request");
    mxd_block_t *blocks = new_buffer();
    TEST_ASSERT(mxd_sync_request_begin(blocks, 1, ASKED_HEIGHT, ASKED_HEIGHT) == 0, "request installed");

    deliver(&other);
    deliver(&other_large);
    TEST_ASSERT(mxd_sync_request_received() == 0 && untouched(&blocks[0]), "the buffer is as it was");

    deliver(&asked);
    TEST_ASSERT(mxd_sync_request_received() == 1 && blocks[0].height == ASKED_HEIGHT,
                "and the request still takes the block it asked for");

    TEST_ASSERT(mxd_sync_request_end(blocks) == 1, "the request ends with its block");
    mxd_free_block(&blocks[0]);
    free(blocks);
    TEST_END("B");
}

static void test_ended_request_takes_nothing(void) {
    TEST_START("C: a request that has ended takes nothing");
    mxd_block_t *blocks = new_buffer();
    mxd_block_t *second = new_buffer();
    mxd_block_t *three = calloc(3, sizeof(mxd_block_t));
    TEST_ASSERT(three != NULL, "alloc three entries");

    /* A request is for one block. A received block always goes to the first
     * entry, so a request for a range would pile its blocks on that entry. */
    TEST_ASSERT(mxd_sync_request_begin(NULL, 1, ASKED_HEIGHT, ASKED_HEIGHT) == -1, "no buffer, no request");
    TEST_ASSERT(mxd_sync_request_begin(blocks, 0, ASKED_HEIGHT, ASKED_HEIGHT) == -1, "no entries, no request");
    TEST_ASSERT(mxd_sync_request_begin(blocks, 1, ASKED_HEIGHT + 1, ASKED_HEIGHT) == -1, "no range backwards");
    TEST_ASSERT(mxd_sync_request_begin(three, 3, ASKED_HEIGHT, ASKED_HEIGHT + 2) == -1,
                "a range of three heights is not a request");
    TEST_ASSERT(mxd_sync_request_begin(three, 3, ASKED_HEIGHT, ASKED_HEIGHT) == -1,
                "nor three entries for one height");
    TEST_ASSERT(mxd_sync_request_begin(blocks, 1, ASKED_HEIGHT, ASKED_HEIGHT + 2) == -1,
                "nor one entry for three heights");
    TEST_ASSERT(mxd_sync_request_begin(blocks, 0, 0, UINT32_MAX) == -1,
                "nor the whole range, whose count wraps to zero");
    TEST_ASSERT(mxd_sync_request_received() == 0, "none of them was installed");
    deliver(&asked);
    TEST_ASSERT(untouched(&blocks[0]) && untouched(&three[0]) && untouched(&three[1]) && untouched(&three[2]),
                "and a block of that height reaches none of those buffers");

    TEST_ASSERT(mxd_sync_request_begin(blocks, 1, ASKED_HEIGHT, ASKED_HEIGHT) == 0, "request installed");
    TEST_ASSERT(mxd_sync_request_begin(second, 1, ASKED_HEIGHT, ASKED_HEIGHT) == -2,
                "a second request does not displace the one that waits");
    TEST_ASSERT(mxd_sync_request_end(second) == 0, "and a buffer that is not the request's does not retire it");
    TEST_ASSERT(mxd_sync_request_end(NULL) == 0, "nor does no buffer at all");

    deliver(&other_large);
    TEST_ASSERT(mxd_sync_request_end(blocks) == 0, "the request ends without its block");
    TEST_ASSERT(mxd_sync_request_end(blocks) == 0, "and it ends only once");
    TEST_ASSERT(mxd_sync_request_received() == 0, "nothing waits");

    deliver(&asked);
    deliver(&other);
    TEST_ASSERT(untouched(&blocks[0]), "the block it had asked for no longer reaches its buffer");
    TEST_ASSERT(untouched(&second[0]), "nor the buffer that never was a request");

    free(blocks);
    free(second);
    free(three);
    deliver(&asked);
    deliver(&other_large);
    deliver(&asked);
    TEST_ASSERT(mxd_sync_request_received() == 0, "nor after the buffer is freed");

    /* The next request starts clean. */
    blocks = new_buffer();
    TEST_ASSERT(mxd_sync_request_begin(blocks, 1, ASKED_HEIGHT, ASKED_HEIGHT) == 0, "a new request is installed");
    deliver(&asked);
    TEST_ASSERT(mxd_sync_request_end(blocks) == 1 && blocks[0].height == ASKED_HEIGHT, "and takes its block");
    mxd_free_block(&blocks[0]);
    free(blocks);
    TEST_END("C");
}

typedef struct {
    pthread_barrier_t *barrier;
    const wire_t *wire;
} once_arg_t;

static void *deliver_once(void *p) {
    const once_arg_t *a = p;
    pthread_barrier_wait(a->barrier);
    deliver(a->wire);
    return NULL;
}

static void test_same_block_from_many_threads(void) {
    TEST_START("D: the same block from several threads at once is taken exactly once");
    for (int round = 0; round < SAME_BLOCK_ROUNDS; round++) {
        mxd_block_t *blocks = new_buffer();
        TEST_ASSERT(mxd_sync_request_begin(blocks, 1, ASKED_HEIGHT, ASKED_HEIGHT) == 0, "request installed");

        pthread_barrier_t barrier;
        TEST_ASSERT(pthread_barrier_init(&barrier, NULL, SAME_BLOCK_THREADS) == 0, "barrier");
        once_arg_t arg = {&barrier, &asked};
        pthread_t threads[SAME_BLOCK_THREADS];
        for (int i = 0; i < SAME_BLOCK_THREADS; i++) {
            TEST_ASSERT(pthread_create(&threads[i], NULL, deliver_once, &arg) == 0, "thread");
        }
        for (int i = 0; i < SAME_BLOCK_THREADS; i++) {
            TEST_ASSERT(pthread_join(threads[i], NULL) == 0, "join");
        }
        pthread_barrier_destroy(&barrier);

        TEST_ASSERT(mxd_sync_request_end(blocks) == 1, "exactly one copy was taken");
        TEST_ASSERT(blocks[0].height == ASKED_HEIGHT && blocks[0].transaction_count == SMALL_TXS,
                    "and it is whole");
        /* The copies that were not taken were released by the threads that read
         * them: the leak check of the sanitizer run sees any that was not. */
        mxd_free_block(&blocks[0]);
        free(blocks);
    }
    TEST_END("D");
}

static atomic_int stop_senders;

static void *deliver_until_stopped(void *p) {
    const wire_t *w = p;
    while (!atomic_load(&stop_senders)) {
        deliver(w);
    }
    return NULL;
}

/* One pass: for CHURN_MS, requests begin and end one after another while two
 * threads send large blocks of another height and two send blocks of the
 * requested height. A retired buffer is freed at once (`keep` 0) or after
 * `keep` more requests, and until then it has to stay as its request left it.
 * Adds the requests of the pass, and those that received their block, to the
 * two counters. */
static void churn_requests(size_t keep, uint32_t *rounds, uint32_t *with_block) {
    mxd_block_t *kept[KEPT_BUFFERS] = {0};
    size_t slot = 0;
    uint32_t n = 0;
    TEST_ASSERT(keep <= KEPT_BUFFERS, "room for the kept buffers");

    atomic_store(&stop_senders, 0);
    pthread_t senders[4];
    const wire_t *wires[4] = {&other_large, &other_large, &asked, &asked};
    for (int i = 0; i < 4; i++) {
        TEST_ASSERT(pthread_create(&senders[i], NULL, deliver_until_stopped, (void *)wires[i]) == 0, "sender thread");
    }

    const uint64_t until = get_current_time_ms() + CHURN_MS;
    while (get_current_time_ms() < until) {
        mxd_block_t *blocks = new_buffer();
        TEST_ASSERT(mxd_sync_request_begin(blocks, 1, ASKED_HEIGHT, ASKED_HEIGHT) == 0, "request installed");

        /* Wait between nothing and 300 microseconds, as a request that times out would. */
        struct timespec nap = {0, (long)(n % 7) * 50000L};
        if (nap.tv_nsec > 0) nanosleep(&nap, NULL);

        uint32_t got = mxd_sync_request_end(blocks);
        TEST_ASSERT(got <= 1, "a request for one block receives one at most");
        if (got == 1) {
            TEST_ASSERT(blocks[0].height == ASKED_HEIGHT && blocks[0].transaction_count == SMALL_TXS,
                        "and it is the block it asked for");
            mxd_free_block(&blocks[0]);
            memset(&blocks[0], 0, sizeof(blocks[0]));
            (*with_block)++;
        } else {
            TEST_ASSERT(untouched(&blocks[0]), "a request that received nothing has an untouched buffer");
        }

        if (keep == 0) {
            free(blocks);
        } else {
            if (kept[slot]) {
                TEST_ASSERT(untouched(&kept[slot][0]), "a retired buffer stays as its request left it");
                free(kept[slot]);
            }
            kept[slot] = blocks;
            slot = (slot + 1) % keep;
        }
        n++;
    }

    atomic_store(&stop_senders, 1);
    for (int i = 0; i < 4; i++) {
        TEST_ASSERT(pthread_join(senders[i], NULL) == 0, "join sender");
    }
    for (size_t i = 0; i < KEPT_BUFFERS; i++) {
        if (kept[i]) {
            TEST_ASSERT(untouched(&kept[i][0]), "a retired buffer stays as its request left it");
            free(kept[i]);
        }
    }
    TEST_ASSERT(mxd_sync_request_received() == 0, "nothing is left waiting");
    *rounds += n;
}

/* Passes of churn_requests until both outcomes of a request were seen: one
 * that received its block and one that ended without it. Which of them a
 * request meets depends on how the threads are scheduled, so a pass that saw
 * only one outcome is followed by another, CHURN_PASSES at most. What must
 * never happen is checked inside every pass, whatever the outcome. */
static void churn_until_both_outcomes(size_t keep) {
    uint32_t rounds = 0, with_block = 0;
    int passes = 0;
    do {
        churn_requests(keep, &rounds, &with_block);
        passes++;
    } while ((with_block == 0 || with_block == rounds) && passes < CHURN_PASSES);

    printf("  %u requests in %d pass(es), %u of them received their block\n", rounds, passes, with_block);
    TEST_ASSERT(rounds > 0 && with_block > 0, "requests ran, and some received their block");
    TEST_ASSERT(with_block < rounds, "and some ended without it");
}

static void test_churn_freed_at_once(void) {
    TEST_START("E: requests that end are freed at once while blocks keep arriving");
    churn_until_both_outcomes(0);
    TEST_END("E");
}

static void test_churn_retired_buffers_stay_untouched(void) {
    TEST_START("F: a retired buffer does not change after its request ended");
    churn_until_both_outcomes(KEPT_BUFFERS);
    TEST_END("F");
}

int main(void) {
    printf("=== Block request buffer tests ===\n");
    mxd_network_type_t saved = mxd_get_network_type();
    mxd_set_network_type(MXD_NETWORK_DEVNET);

    asked = make_wire(ASKED_HEIGHT, SMALL_TXS, 200);
    other = make_wire(OTHER_HEIGHT, SMALL_TXS, 200);
    other_large = make_wire(OTHER_HEIGHT, LARGE_TXS, 64);
    printf("  block of the requested height: %zu bytes; of another height: %zu and %zu bytes\n",
           asked.len, other.len, other_large.len);

    test_requested_block_is_placed_once();
    test_other_height_leaves_request_alone();
    test_ended_request_takes_nothing();
    test_same_block_from_many_threads();
    test_churn_freed_at_once();
    test_churn_retired_buffers_stay_untouched();

    free(asked.data);
    free(other.data);
    free(other_large.data);
    mxd_set_network_type(saved);
    printf("=== All block request buffer tests passed ===\n");
    return 0;
}
