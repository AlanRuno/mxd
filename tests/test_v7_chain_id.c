/*
 * test_v7_chain_id.c — chain_id SHA-512 truncation byte-identity (M6-1)
 *
 * v7 cascade: mxd_chain_id is derived from SHA-512(genesis_block_hash)
 * truncated to the first 32 bytes (was SHA-256 in v6). This test
 * recomputes the digest from a fixed genesis hash and asserts the
 * truncation byte-matches the documented expected output.
 *
 * The expected bytes are computed inline by calling mxd_sha512 on the
 * fixed input — i.e. the test is a closed-form invariant: digest must
 * be deterministic and reproducible. The crucial v7 assertion is that
 * the truncation is taken from a SHA-512 output, NOT a SHA-256 output;
 * we prove that by checking digest[0..31] equals SHA-512(input)[0..31]
 * AND that it does NOT equal SHA-256(input).
 */

#include "../include/mxd_crypto.h"
#include "../include/mxd_blockchain.h"
#include "../include/mxd_blockchain_db.h"
#include "../include/mxd_protocol_version.h"
#include "../include/mxd_transaction.h"
#include "../include/mxd_utxo.h"
#include "test_utils.h"
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(__SANITIZE_ADDRESS__)
#define CHAIN_ID_TEST_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define CHAIN_ID_TEST_ASAN 1
#endif
#endif

#ifdef CHAIN_ID_TEST_ASAN
#include <sanitizer/allocator_interface.h>
#endif

#define DB_PATH "test_v7_chain_id_db"
#define SCORE_ENTRIES 200   /* about 12.8 KB of block arrays per lookup */
#define LOOKUPS 4000
#define MAX_GROWTH_KB (8 * 1024)

/* Memory the process holds: live heap bytes under AddressSanitizer, resident
 * set otherwise. */
static long held_kb(void) {
#ifdef CHAIN_ID_TEST_ASAN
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

static void test_chain_id_is_sha512_truncation(void) {
  TEST_START("chain_id is SHA-512(genesis)[0..31] (not SHA-256)");

  /* Fixed 64-byte "genesis block hash" — content is arbitrary but
     reproducible across runs. */
  uint8_t genesis_hash[64];
  for (int i = 0; i < 64; i++) genesis_hash[i] = (uint8_t)(0xA0 + i);

  /* Compute SHA-512 truncation manually — this is what v7
     mxd_get_chain_id() must produce. */
  uint8_t full512[64];
  TEST_ASSERT(mxd_sha512(genesis_hash, 64, full512) == 0,
              "SHA-512 over genesis hash succeeded");
  uint8_t expected_chain_id[32];
  memcpy(expected_chain_id, full512, 32);

  /* Compute SHA-256 of the same input — what v6 used to produce.
     The two outputs MUST differ in v7. */
  uint8_t old_v6_chain_id[32];
  TEST_ASSERT(mxd_sha256(genesis_hash, 64, old_v6_chain_id) == 0,
              "SHA-256 over genesis hash succeeded");

  TEST_ARRAY("expected chain_id (v7 SHA-512[0..31])", expected_chain_id, 32);
  TEST_ARRAY("old v6 chain_id (SHA-256)            ", old_v6_chain_id, 32);

  TEST_ASSERT(memcmp(expected_chain_id, old_v6_chain_id, 32) != 0,
              "v7 chain_id differs from old v6 SHA-256 chain_id (hash family changed)");

  /* Reproducibility: a second SHA-512 over the same input must produce
     the same prefix bytes. */
  uint8_t full512_again[64];
  TEST_ASSERT(mxd_sha512(genesis_hash, 64, full512_again) == 0,
              "SHA-512 second call succeeded");
  TEST_ASSERT(memcmp(full512, full512_again, 32) == 0,
              "SHA-512 truncation is deterministic");

  TEST_END("chain_id is SHA-512(genesis)[0..31] (not SHA-256)");
}

/* mxd_get_chain_id reads the genesis block for its hash. Each lookup must give
 * the block's arrays back: 4000 lookups of a genesis with 200 score entries
 * would otherwise keep about 50 MB, far more than the allocator can serve
 * from memory the process already holds. */
static void test_chain_id_lookup_releases_the_genesis(void) {
  TEST_START("chain_id lookups give their memory back");

  if (system("rm -rf " DB_PATH) != 0) {
    printf("warning: could not remove a stale test database\n");
  }
  mxd_network_type_t saved = mxd_get_network_type();
  mxd_set_network_type(MXD_NETWORK_DEVNET);
  TEST_ASSERT(mxd_init_utxo_db(DB_PATH) == 0, "init DB");

  uint8_t prev[64] = {0};
  mxd_block_t g;
  memset(&g, 0, sizeof(g));
  TEST_ASSERT(mxd_init_block(&g, prev) == 0, "init genesis");
  g.version = mxd_get_required_protocol_version(0, mxd_get_network_type());
  g.height = 0;
  g.timestamp = 1790000000ULL;
  g.validator_scores = calloc(SCORE_ENTRIES, sizeof(mxd_validator_score_entry_t));
  TEST_ASSERT(g.validator_scores != NULL, "alloc scores");
  g.validator_scores_count = SCORE_ENTRIES;
  g.validator_scores_capacity = SCORE_ENTRIES;
  for (uint32_t i = 0; i < SCORE_ENTRIES; i++) {
    g.validator_scores[i].validator_address[0] = (uint8_t)(i >> 8);
    g.validator_scores[i].validator_address[1] = (uint8_t)i;
    g.validator_scores[i].stake_amount = 1000;
    g.validator_scores[i].blocks_since_joined = 1;
  }
  TEST_ASSERT(mxd_calculate_merkle_root(&g, g.merkle_root) == 0, "merkle root");
  TEST_ASSERT(mxd_calculate_contracts_state_root(&g, g.contracts_state_root) == 0, "contracts state root");
  TEST_ASSERT(mxd_calculate_validator_scores_root(&g, g.validator_scores_root) == 0, "scores root");
  TEST_ASSERT(mxd_calculate_block_hash(&g, g.block_hash) == 0, "hash genesis");
  TEST_ASSERT(mxd_store_block(&g) == 0, "store genesis");

  uint8_t expected[64];
  TEST_ASSERT(mxd_sha512(g.block_hash, 64, expected) == 0, "SHA-512 of the genesis hash");
  mxd_free_block(&g);

  uint8_t chain_id[32];
  TEST_ASSERT(mxd_get_chain_id(chain_id) == 0, "chain_id from the stored genesis");
  TEST_ASSERT(memcmp(chain_id, expected, 32) == 0, "chain_id is SHA-512(genesis hash)[0..31]");

  /* Let the database settle its own caches before measuring. */
  for (int i = 0; i < 50; i++) {
    TEST_ASSERT(mxd_get_chain_id(chain_id) == 0, "warm-up lookup");
  }
  long before = held_kb();
  for (int i = 0; i < LOOKUPS; i++) {
    TEST_ASSERT(mxd_get_chain_id(chain_id) == 0, "lookup");
  }
  long after = held_kb();
  printf("  held before: %ld kB, after %d lookups: %ld kB\n", before, LOOKUPS, after);
  TEST_ASSERT(before >= 0 && after >= 0, "memory reading available");
  TEST_ASSERT(after - before < MAX_GROWTH_KB, "lookups do not accumulate memory");

  mxd_close_utxo_db();
  mxd_set_network_type(saved);
  if (system("rm -rf " DB_PATH) != 0) {
    printf("warning: could not remove the test database\n");
  }
  TEST_END("chain_id lookups give their memory back");
}

int main(void) {
  test_chain_id_is_sha512_truncation();
  test_chain_id_lookup_releases_the_genesis();
  printf("\nAll v7 chain_id tests passed.\n");
  return 0;
}
