/*
 * test_block_deserialize.c — a block that cannot be read gives its memory back
 *
 * mxd_deserialize_block_from_network runs on data from a peer before anything
 * about the block has been checked. Two properties are tested:
 *
 *   - a block cut short inside its validator scores is refused and leaves
 *     nothing allocated, eviction entries included;
 *   - the transaction count it announces is bounded by the data that is left.
 */

#include "../include/mxd_blockchain.h"
#include "../include/mxd_blockchain_db.h"
#include "test_utils.h"
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(__SANITIZE_ADDRESS__)
#define DESERIALIZE_TEST_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define DESERIALIZE_TEST_ASAN 1
#endif
#endif

#ifdef DESERIALIZE_TEST_ASAN
#include <sanitizer/allocator_interface.h>
#endif

#define EVICTIONS 100        /* the most a block may carry: about 730 KB once read */
#define SCORES 4
#define SCORE_WIRE_SIZE 60   /* one validator score entry of a v6+ block */
#define ROUNDS 200
#define MAX_GROWTH_KB (8 * 1024)

/* Memory the process holds: live heap bytes under AddressSanitizer, resident
 * set otherwise. */
static long held_kb(void) {
#ifdef DESERIALIZE_TEST_ASAN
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

/* A v11 block without transactions that carries eviction entries and scores. */
static void build_block(mxd_block_t *b) {
  uint8_t prev[64] = {0};
  memset(b, 0, sizeof(*b));
  TEST_ASSERT(mxd_init_block(b, prev) == 0, "init block");
  b->version = 11;
  b->height = 7;
  b->timestamp = 1790000000ULL;

  b->rapid_eviction_entries = calloc(EVICTIONS, sizeof(mxd_rapid_eviction_entry_t));
  TEST_ASSERT(b->rapid_eviction_entries != NULL, "alloc eviction entries");
  b->rapid_eviction_count = EVICTIONS;
  b->rapid_eviction_capacity = EVICTIONS;
  for (uint32_t i = 0; i < EVICTIONS; i++) {
    mxd_rapid_eviction_entry_t *e = &b->rapid_eviction_entries[i];
    e->target_addr[0] = (uint8_t)i;
    e->evictor_addr[0] = (uint8_t)(i + 1);
    e->timestamp = 1790000000ULL + i;
    e->evictor_algo_id = 1;
    e->evictor_public_key_length = 32;
    e->signature_length = 64;
  }

  b->validator_scores = calloc(SCORES, sizeof(mxd_validator_score_entry_t));
  TEST_ASSERT(b->validator_scores != NULL, "alloc scores");
  b->validator_scores_count = SCORES;
  b->validator_scores_capacity = SCORES;
  for (uint32_t i = 0; i < SCORES; i++) {
    b->validator_scores[i].validator_address[0] = (uint8_t)(i + 1);
    b->validator_scores[i].stake_amount = 1000;
    b->validator_scores[i].blocks_since_joined = 1;
  }
}

static void test_truncated_block_leaves_nothing_allocated(void) {
  TEST_START("a block cut short inside its scores leaves nothing allocated");

  mxd_block_t b;
  build_block(&b);
  uint8_t *wire = NULL;
  size_t wire_len = 0;
  TEST_ASSERT(mxd_serialize_block_for_network(&b, &wire, &wire_len) == 0, "serialize");
  mxd_free_block(&b);

  mxd_block_t back;
  memset(&back, 0, sizeof(back));
  TEST_ASSERT(mxd_deserialize_block_from_network(wire, wire_len, &back) == 0, "the whole block reads back");
  TEST_ASSERT(back.rapid_eviction_count == EVICTIONS, "eviction entries read back");
  TEST_ASSERT(back.validator_scores_count == SCORES, "scores read back");
  mxd_free_block(&back);

  /* The block ends with its scores, the next proposer (32 bytes) and the
   * transaction count (4 bytes). Dropping those and one score entry leaves
   * the scores one entry short, after every eviction entry has been read. */
  TEST_ASSERT(wire_len > 32 + 4 + SCORE_WIRE_SIZE, "block long enough to cut");
  size_t cut = wire_len - (32 + 4 + SCORE_WIRE_SIZE);

  for (int i = 0; i < 5; i++) {
    memset(&back, 0, sizeof(back));
    TEST_ASSERT(mxd_deserialize_block_from_network(wire, cut, &back) != 0, "cut block refused");
  }
  long before = held_kb();
  for (int i = 0; i < ROUNDS; i++) {
    memset(&back, 0, sizeof(back));
    TEST_ASSERT(mxd_deserialize_block_from_network(wire, cut, &back) != 0, "cut block refused");
  }
  long after = held_kb();
  printf("  held before: %ld kB, after %d refused blocks: %ld kB\n", before, ROUNDS, after);
  TEST_ASSERT(before >= 0 && after >= 0, "memory reading available");
  TEST_ASSERT(after - before < MAX_GROWTH_KB, "refused blocks do not accumulate memory");

  free(wire);
  TEST_END("a block cut short inside its scores leaves nothing allocated");
}

static void test_transaction_count_is_bounded_by_the_data(void) {
  TEST_START("the announced transaction count is bounded by the data left");

  mxd_block_t b;
  build_block(&b);
  uint8_t *wire = NULL;
  size_t wire_len = 0;
  TEST_ASSERT(mxd_serialize_block_for_network(&b, &wire, &wire_len) == 0, "serialize");
  mxd_free_block(&b);

  /* The last four bytes are the transaction count of a block without
   * transactions. Announce four thousand million of them. */
  TEST_ASSERT(wire_len >= 4, "block has a transaction count");
  memset(wire + wire_len - 4, 0xFF, 4);

  mxd_block_t back;
  memset(&back, 0, sizeof(back));
  TEST_ASSERT(mxd_deserialize_block_from_network(wire, wire_len, &back) == 0, "the block still reads");
  TEST_ASSERT(back.transaction_count == 0, "no transaction is invented");
  TEST_ASSERT(back.transaction_capacity == 0, "nothing is allocated for transactions that cannot be there");
  mxd_free_block(&back);

  free(wire);
  TEST_END("the announced transaction count is bounded by the data left");
}

int main(void) {
  test_truncated_block_leaves_nothing_allocated();
  test_transaction_count_is_bounded_by_the_data();
  printf("\nAll block deserialization tests passed.\n");
  return 0;
}
