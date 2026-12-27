/*
 * test_consensus_v12.c — protocol v12.
 *
 *   A. Activation: the version required at a height, per network, and the
 *      heights the v12 rules govern.
 *   B. Block identity: the v12 hash binds the height and the JOIN/EVICT
 *      entries; a receiver recomputes the Merkle, contract-state and
 *      validator-score roots, so a body swapped under a signed hash is
 *      refused.
 *   C. Authentication: a v12 block is accepted only if its version is the one
 *      its height requires, its proposer is the primary or a fallback of the
 *      order its PARENT commits, the proposer signed position 0, every signer
 *      belongs to that order and every signature verifies. Checked on the
 *      verification function and on the unsolicited and store paths.
 *   D. Transactions: every transaction of a block is validated in order
 *      against a view of the state left by the parent (canonical identifier,
 *      conservation with overflow control, no creation out of nothing, no
 *      BRIDGE_BURN, existing unspent inputs). One invalid transaction refuses
 *      the block and nothing of it reaches the database.
 *   E. Bridge: destination chain, source chain per network, contract
 *      authorized on chain, oracle set read from chain state only, caps,
 *      admin nonces, block timestamps that do not go backwards; the state
 *      those rules read is rebuilt from the pre-v12 chain before the first
 *      v12 block; the proposer prunes what would invalidate its block.
 *   F. Reorganization: a branch replaces the local one only if it wins the
 *      fork choice and every block of it validates; local blocks are undone
 *      with what they really changed, bridge marks and admin state included;
 *      one invalid block in the branch and nothing changes.
 *   G. History: checkpoints admit one block per checkpointed height and are
 *      the floor of any reorganization; the pre-v12 reorganization does not
 *      run under a v12 tip; a node upgraded after the activation drops the
 *      pre-v12 blocks it built at v12 heights; the mainnet boundary at 60.
 *   H. Validator admission: where the network carries an admission list, a
 *      JOIN is valid only for a listed address and an EVICT only when a
 *      validator of the committed order signs it against itself or against
 *      an address that is not listed; rows have heights; the proposer drops
 *      the entries the list refuses and requests for them are not pooled.
 *   I. Review findings: a copy of a block with other transactions and the
 *      same hash is refused and never replaces the stored block; a block
 *      this node cannot judge is not remembered as invalid; a mint a stored
 *      block carried leaves the pending queue; what a block that was not
 *      stored carried goes back; the digest of the unspent outputs.
 *
 * Checks are explicit rather than assert(): a Release build defines NDEBUG.
 */

#include "../include/mxd_protocol_version.h"
#include "../include/mxd_blockchain.h"
#include "../include/mxd_blockchain_db.h"
#include "../include/mxd_block_accept.h"
#include "../include/mxd_state_view.h"
#include "../include/mxd_crypto.h"
#include "../include/mxd_address.h"
#include "../include/mxd_domain_tags.h"
#include "../include/mxd_endian.h"
#include "../include/mxd_rsc.h"
#include "../include/mxd_transaction.h"
#include "../include/mxd_utxo.h"
#include "../include/mxd_mempool.h"
#include "../include/mxd_fork_choice.h"
#include "../include/mxd_validator_management.h"
#include "../include/mxd_ntp.h"
#include "../include/mxd_rocksdb_globals.h"
#include "../include/mxd_logging.h"

#include <arpa/inet.h>
#include <rocksdb/c.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, msg); \
        fflush(stdout); \
        exit(1); \
    } \
} while (0)

#define SECTION(name) do { printf("\n=== %s ===\n", name); fflush(stdout); } while (0)

/* ------------------------------------------------------------------------- */
static void test_activation_table(void) {
    SECTION("A: v12 activation heights and required versions");

    CHECK(MXD_CURRENT_PROTOCOL_VERSION == MXD_PROTOCOL_VERSION_12, "the binary understands version 12");

    /* Mainnet: v12 activates with v11 at 60, so no v11-only block exists. */
    mxd_activation_heights_t m = mxd_get_activation_heights(MXD_NETWORK_MAINNET);
    CHECK(m.v12_activation_height == 60, "mainnet v12 at 60");
    CHECK(m.v12_activation_height >= m.v11_activation_height, "v12 never activates before v11");
    CHECK(mxd_get_required_protocol_version(59, MXD_NETWORK_MAINNET) == 10, "mainnet h=59 is still v10");
    CHECK(mxd_get_required_protocol_version(60, MXD_NETWORK_MAINNET) == 12, "mainnet h=60 is v12");
    CHECK(mxd_get_required_protocol_version(1000000, MXD_NETWORK_MAINNET) == 12, "v12 stays in force");
    CHECK(mxd_is_valid_block_version(12, 60, MXD_NETWORK_MAINNET) == 1, "v12 block at 60 has the required version");
    CHECK(mxd_is_valid_block_version(11, 60, MXD_NETWORK_MAINNET) == 0, "a v11 label at 60 is not the required version");
    CHECK(mxd_is_valid_block_version(10, 60, MXD_NETWORK_MAINNET) == 0, "a v10 label at 60 is not the required version");
    CHECK(mxd_is_valid_block_version(12, 59, MXD_NETWORK_MAINNET) == 0, "v12 is not valid before its height");

    /* Testnet. */
    mxd_activation_heights_t t = mxd_get_activation_heights(MXD_NETWORK_TESTNET);
    CHECK(t.v12_activation_height > t.v11_activation_height, "testnet v12 after v11");
    CHECK(mxd_get_required_protocol_version(t.v12_activation_height - 1, MXD_NETWORK_TESTNET) == 11, "testnet: v11 just below");
    CHECK(mxd_get_required_protocol_version(t.v12_activation_height, MXD_NETWORK_TESTNET) == 12, "testnet: v12 at its height");

    /* Which heights the v12 rules govern on the current network. */
    mxd_network_type_t saved = mxd_get_network_type();
    mxd_set_network_type(MXD_NETWORK_MAINNET);
    CHECK(mxd_v12_applies(0) == 0, "genesis is never governed by v12");
    CHECK(mxd_v12_applies(53) == 0 && mxd_v12_applies(59) == 0, "historical mainnet heights are exempt");
    CHECK(mxd_v12_applies(60) == 1 && mxd_v12_applies(61) == 1, "mainnet heights from 60 are governed");

    /* Devnet: from genesis by default, movable for activation rehearsals. */
    mxd_set_network_type(MXD_NETWORK_DEVNET);
    mxd_set_devnet_v12_activation_height(0);
    CHECK(mxd_get_required_protocol_version(0, MXD_NETWORK_DEVNET) == 12, "devnet genesis is labelled v12");
    CHECK(mxd_v12_applies(0) == 0 && mxd_v12_applies(1) == 1, "devnet: every block after genesis is governed");
    mxd_set_devnet_v12_activation_height(20);
    CHECK(mxd_get_required_protocol_version(19, MXD_NETWORK_DEVNET) == 11, "devnet rehearsal: v11 below the chosen height");
    CHECK(mxd_get_required_protocol_version(20, MXD_NETWORK_DEVNET) == 12, "devnet rehearsal: v12 at the chosen height");
    CHECK(mxd_v12_applies(19) == 0 && mxd_v12_applies(20) == 1, "devnet rehearsal: governed from the chosen height");
    CHECK(mxd_get_activation_heights(MXD_NETWORK_MAINNET).v12_activation_height == 60, "the devnet override does not touch mainnet");
    mxd_set_devnet_v12_activation_height(0);
    mxd_set_network_type(saved);
}

/* ------------------------------------------------------------------------- */
/* The checkpoint tables: what each network pins, by value. */
static void test_checkpoint_table(void) {
    SECTION("G0: the checkpoints of each network");
    static const char *const tip53 =
        "65d06e8d2d9933efba0bf07d04fb3aeed86efdcac421a46c63cc291efabcff91"
        "52d29a1d8f814418536a6eaa55f7c1af722c74451e031f1708249f2b69cd7706";
    uint8_t hash[64];
    for (int i = 0; i < 64; i++) {
        unsigned int byte = 0;
        CHECK(sscanf(tip53 + 2 * i, "%2x", &byte) == 1, "parse hash");
        hash[i] = (uint8_t)byte;
    }
    mxd_checkpoint_t cp;
    memset(&cp, 0, sizeof(cp));
    uint32_t last = 0;
    CHECK(mxd_checkpoint_count(MXD_NETWORK_MAINNET) == 1 &&
          mxd_checkpoint_get(MXD_NETWORK_MAINNET, 0, &cp) == 0 &&
          cp.height == 53 && memcmp(cp.hash, hash, 64) == 0,
          "mainnet carries one checkpoint: block 53, with the hash the five validators hold");
    CHECK(mxd_last_checkpoint_height(MXD_NETWORK_MAINNET, &last) == 1 && last == 53,
          "it is the reorganization floor of mainnet");
    CHECK(mxd_checkpoint_allows(MXD_NETWORK_MAINNET, 53, hash) == 1, "the checkpointed block may sit at height 53");
    hash[63] ^= 1;
    CHECK(mxd_checkpoint_allows(MXD_NETWORK_MAINNET, 53, hash) == 0, "a block that differs in one bit may not");
    CHECK(mxd_checkpoint_allows(MXD_NETWORK_MAINNET, 52, hash) == 1 &&
          mxd_checkpoint_allows(MXD_NETWORK_MAINNET, 54, hash) == 1, "the table pins that height and no other");
    last = 7;
    CHECK(mxd_checkpoint_count(MXD_NETWORK_TESTNET) == 0 &&
          mxd_last_checkpoint_height(MXD_NETWORK_TESTNET, &last) == 0, "testnet carries no checkpoint");
    CHECK(mxd_pre_v12_content_is_checked(MXD_NETWORK_MAINNET) == 1 &&
          mxd_pre_v12_content_is_checked(MXD_NETWORK_DEVNET) == 1,
          "mainnet and devnets store a pre-v12 block only if its hash and roots are those of its content");
    CHECK(mxd_pre_v12_content_is_checked(MXD_NETWORK_TESTNET) == 0, "testnet, whose history has not been read, does not yet");
}

#define DB_PATH "test_consensus_v12_db"

static void remove_stale_db(void) {
    if (system("rm -rf " DB_PATH " " DB_PATH "_*") != 0) {
        printf("warning: could not remove stale test databases\n");
    }
}

/* The log of the library, captured in a file. Part of what a node must do is
 * to say something to its operator; where that is the requirement, the line
 * is what the test reads. Outside a capture the library logs nothing here. */
#define LOG_CAPTURE DB_PATH "_log.txt"

static void log_capture_begin(void) {
    remove(LOG_CAPTURE);
    mxd_log_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.level = MXD_LOG_INFO;
    cfg.output_file = LOG_CAPTURE;
    CHECK(mxd_init_logging(&cfg) == 0, "capture the log");
}

/* Ends the capture and returns what was logged; the caller frees it. */
static char *log_capture_end(void) {
    mxd_cleanup_logging();
    FILE *f = fopen(LOG_CAPTURE, "rb");
    CHECK(f != NULL, "open the captured log");
    CHECK(fseek(f, 0, SEEK_END) == 0, "captured log: seek");
    long n = ftell(f);
    CHECK(n >= 0 && fseek(f, 0, SEEK_SET) == 0, "captured log: size");
    char *text = malloc((size_t)n + 1);
    CHECK(text != NULL, "captured log: alloc");
    CHECK(fread(text, 1, (size_t)n, f) == (size_t)n, "captured log: read");
    text[n] = 0;
    fclose(f);
    remove(LOG_CAPTURE);
    return text;
}

/* A block with `ntx` opaque transaction entries, roots and hash computed the
 * way a proposer does. The entries are not parsed by anything in section B. */
static void make_block(mxd_block_t *b, const uint8_t prev[64], uint32_t height, uint32_t version,
                       uint32_t ntx, uint8_t seed) {
    memset(b, 0, sizeof(*b));
    CHECK(mxd_init_block(b, prev) == 0, "init block");
    b->version = version;
    b->height = height;
    b->timestamp = 1700000000ULL + height;
    b->nonce = seed;
    memset(b->proposer_id, 0xA0, 32);
    for (uint32_t i = 0; i < ntx; i++) {
        uint8_t tx[40];
        memset(tx, (uint8_t)(seed + i + 1), sizeof(tx));
        CHECK(mxd_add_transaction(b, tx, sizeof(tx)) == 0, "add opaque transaction entry");
    }
    CHECK(mxd_freeze_transaction_set(b) == 0, "freeze (computes the roots)");
    CHECK(mxd_calculate_block_hash(b, b->block_hash) == 0, "hash");
}

static void add_join_entry(mxd_block_t *b, uint8_t fill) {
    b->rapid_membership_entries = realloc(b->rapid_membership_entries,
                                          (b->rapid_membership_count + 1) * sizeof(mxd_rapid_membership_entry_t));
    CHECK(b->rapid_membership_entries != NULL, "alloc join entry");
    mxd_rapid_membership_entry_t *e = &b->rapid_membership_entries[b->rapid_membership_count];
    memset(e, 0, sizeof(*e));
    memset(e->node_address, fill, 32);
    e->timestamp = 1700000000000ULL;
    e->algo_id = MXD_SIGALG_ED25519;
    e->public_key_length = 32;
    memset(e->public_key, fill, 32);
    e->signature_length = 64;
    memset(e->signature, fill, 64);
    b->rapid_membership_count++;
    b->rapid_membership_capacity = b->rapid_membership_count;
}

static void add_evict_entry(mxd_block_t *b, uint8_t fill) {
    b->rapid_eviction_entries = realloc(b->rapid_eviction_entries,
                                        (b->rapid_eviction_count + 1) * sizeof(mxd_rapid_eviction_entry_t));
    CHECK(b->rapid_eviction_entries != NULL, "alloc evict entry");
    mxd_rapid_eviction_entry_t *e = &b->rapid_eviction_entries[b->rapid_eviction_count];
    memset(e, 0, sizeof(*e));
    memset(e->target_addr, fill, 32);
    memset(e->evictor_addr, (uint8_t)(fill + 1), 32);
    e->timestamp = 1700000000000ULL;
    e->evictor_algo_id = MXD_SIGALG_ED25519;
    e->evictor_public_key_length = 32;
    memset(e->evictor_public_key, fill, 32);
    e->signature_length = 64;
    memset(e->signature, fill, 64);
    b->rapid_eviction_count++;
    b->rapid_eviction_capacity = b->rapid_eviction_count;
}

static int hash_matches(const mxd_block_t *b) {
    uint8_t h[64];
    return mxd_calculate_block_hash(b, h) == 0 && memcmp(h, b->block_hash, 64) == 0;
}

/* The identity checks of v12 verification (hash and roots), without the
 * authentication against a parent that section C covers. Returns 0 when the
 * block is what its hash says it is. */
static int identity_ok(const mxd_block_t *b) {
    return (hash_matches(b) && mxd_verify_block_roots(b) == 0) ? 0 : -1;
}

static void test_hash_binds_height_and_entries(void) {
    SECTION("B1: the v12 hash binds the height and the JOIN/EVICT entries");
    uint8_t prev[64]; memset(prev, 0x11, 64);

    mxd_block_t a, b;
    make_block(&a, prev, 70, MXD_PROTOCOL_VERSION_12, 2, 5);
    make_block(&b, prev, 71, MXD_PROTOCOL_VERSION_12, 2, 5);
    b.timestamp = a.timestamp;
    CHECK(mxd_calculate_block_hash(&b, b.block_hash) == 0, "rehash");
    CHECK(memcmp(a.block_hash, b.block_hash, 64) != 0, "v12: same content at another height is another block");

    /* A JOIN stapled onto a hashed block changes its identity. */
    mxd_block_t c;
    make_block(&c, prev, 70, MXD_PROTOCOL_VERSION_12, 2, 5);
    CHECK(memcmp(a.block_hash, c.block_hash, 64) == 0, "v12: same content and height -> same hash (deterministic)");
    add_join_entry(&c, 0xC1);
    CHECK(!hash_matches(&c), "v12: a JOIN entry added after hashing no longer matches the hash");
    CHECK(identity_ok(&c) != 0, "v12: a block with a stapled JOIN entry fails verification");

    mxd_block_t d;
    make_block(&d, prev, 70, MXD_PROTOCOL_VERSION_12, 2, 5);
    add_evict_entry(&d, 0xD1);
    CHECK(!hash_matches(&d), "v12: an EVICT entry added after hashing no longer matches the hash");
    CHECK(identity_ok(&d) != 0, "v12: a block with a stapled EVICT entry fails verification");

    /* Entries present when the proposer hashes are part of the hash, in order. */
    mxd_block_t e1, e2;
    make_block(&e1, prev, 70, MXD_PROTOCOL_VERSION_12, 1, 9);
    add_join_entry(&e1, 0x01); add_join_entry(&e1, 0x02);
    CHECK(mxd_calculate_block_hash(&e1, e1.block_hash) == 0, "hash with entries");
    make_block(&e2, prev, 70, MXD_PROTOCOL_VERSION_12, 1, 9);
    add_join_entry(&e2, 0x02); add_join_entry(&e2, 0x01);
    CHECK(mxd_calculate_block_hash(&e2, e2.block_hash) == 0, "hash with entries, other order");
    CHECK(memcmp(e1.block_hash, e2.block_hash, 64) != 0, "v12: the order of the entries is part of the identity");
    CHECK(identity_ok(&e1) == 0, "v12: a block hashed with its entries verifies");

    /* Historical blocks keep their hash: neither field was covered before v12. */
    mxd_block_t f, g;
    make_block(&f, prev, 70, MXD_PROTOCOL_VERSION_11, 2, 5);
    make_block(&g, prev, 71, MXD_PROTOCOL_VERSION_11, 2, 5);
    g.timestamp = f.timestamp;
    CHECK(mxd_calculate_block_hash(&g, g.block_hash) == 0, "rehash v11");
    CHECK(memcmp(f.block_hash, g.block_hash, 64) == 0, "v11: the height is not part of the hash (historical behaviour kept)");
    add_join_entry(&f, 0xF1);
    CHECK(hash_matches(&f), "v11: entries are not part of the hash (historical behaviour kept)");

    mxd_free_block(&a); mxd_free_block(&b); mxd_free_block(&c); mxd_free_block(&d);
    mxd_free_block(&e1); mxd_free_block(&e2); mxd_free_block(&f); mxd_free_block(&g);
}

static void test_roots_are_recomputed(void) {
    SECTION("B2: a receiver recomputes the roots; a swapped body is refused on every store path");
    uint8_t prev[64]; memset(prev, 0x22, 64);

    mxd_block_t ok;
    make_block(&ok, prev, 5, MXD_PROTOCOL_VERSION_12, 3, 20);
    CHECK(identity_ok(&ok) == 0, "an untouched block verifies");

    /* Swap one transaction under the signed hash: the header, and so the hash
     * and any signature over it, are unchanged. */
    mxd_block_t swapped;
    make_block(&swapped, prev, 5, MXD_PROTOCOL_VERSION_12, 3, 20);
    swapped.transactions[1].data[0] ^= 0xFF;
    CHECK(hash_matches(&swapped), "the hash alone does not notice a swapped transaction");
    CHECK(mxd_verify_block_roots(&swapped) != 0, "the Merkle root no longer matches");
    CHECK(identity_ok(&swapped) != 0, "v12 verification refuses the swapped body");

    /* Drop a transaction. */
    mxd_block_t dropped;
    make_block(&dropped, prev, 5, MXD_PROTOCOL_VERSION_12, 3, 20);
    free(dropped.transactions[2].data);
    dropped.transactions[2].data = NULL;
    dropped.transaction_count = 2;
    CHECK(hash_matches(&dropped) && identity_ok(&dropped) != 0, "a dropped transaction is refused");
    dropped.transaction_count = 2;

    /* Change the committed validator scores without touching their root. */
    mxd_block_t scores;
    memset(&scores, 0, sizeof(scores));
    CHECK(mxd_init_block(&scores, prev) == 0, "init");
    scores.version = MXD_PROTOCOL_VERSION_12;
    scores.height = 5;
    scores.validator_scores = calloc(2, sizeof(mxd_validator_score_entry_t));
    scores.validator_scores_count = scores.validator_scores_capacity = 2;
    memset(scores.validator_scores[0].validator_address, 0x51, 32);
    memset(scores.validator_scores[1].validator_address, 0x52, 32);
    scores.validator_scores[0].stake_amount = 100;
    scores.validator_scores[1].stake_amount = 200;
    CHECK(mxd_freeze_transaction_set(&scores) == 0 && mxd_calculate_block_hash(&scores, scores.block_hash) == 0, "freeze + hash");
    CHECK(identity_ok(&scores) == 0, "scores as hashed verify");
    scores.validator_scores[1].stake_amount = 999999;
    CHECK(hash_matches(&scores) && identity_ok(&scores) != 0, "scores changed under their root are refused");
    scores.validator_scores_count = 1;
    CHECK(identity_ok(&scores) != 0, "a validator removed from the committed scores is refused");

    /* The store path is gated too (devnet: v12 from genesis). */
    mxd_network_type_t saved = mxd_get_network_type();
    mxd_set_network_type(MXD_NETWORK_DEVNET);
    mxd_set_devnet_v12_activation_height(0);
    CHECK(mxd_init_blockchain_db(DB_PATH "_b") == 0, "init DB");
    CHECK(mxd_store_block(&swapped) != 0, "mxd_store_block refuses a v12 block whose body was swapped");
    uint32_t count = 0;
    CHECK(mxd_get_blockchain_height(&count) != 0 || count == 0, "nothing was stored");
    mxd_block_t probe;
    memset(&probe, 0, sizeof(probe));
    CHECK(mxd_retrieve_block_by_hash(swapped.block_hash, &probe) != 0, "not even under its hash");
    mxd_close_blockchain_db();
    mxd_set_network_type(saved);

    mxd_free_block(&ok); mxd_free_block(&swapped); mxd_free_block(&dropped); mxd_free_block(&scores);
}

/* ------------------------------------------------------------------------- */
/* The v12 transaction root, written a second time from its definition:
 * leaf = SHA-512(0x00 || tx), node = SHA-512(0x01 || left || right) with an
 * odd node paired with itself, root = SHA-512("MXD-TXROOT-V1\0" || count ||
 * top), top being 64 zero bytes for an empty list. */
static void reference_txroot(const uint8_t *const *data, const size_t *len, uint32_t n, uint8_t out[64]) {
    static uint8_t level[8][64];
    static uint8_t buf[1 + 1024];
    CHECK(n <= 8, "reference root: at most 8 leaves");
    for (uint32_t i = 0; i < n; i++) {
        CHECK(len[i] <= 1024, "reference root: leaf fits");
        buf[0] = 0x00;
        memcpy(buf + 1, data[i], len[i]);
        CHECK(mxd_sha512(buf, len[i] + 1, level[i]) == 0, "leaf hash");
    }
    for (uint32_t size = n; size > 1; size = (size + 1) / 2) {
        for (uint32_t i = 0; i < (size + 1) / 2; i++) {
            uint8_t pair[129], parent[64];
            pair[0] = 0x01;
            memcpy(pair + 1, level[2 * i], 64);
            memcpy(pair + 65, level[(2 * i + 1 < size) ? 2 * i + 1 : 2 * i], 64);
            CHECK(mxd_sha512(pair, sizeof(pair), parent) == 0, "node hash");
            memcpy(level[i], parent, 64);
        }
    }
    uint8_t fin[14 + 4 + 64];
    memcpy(fin, "MXD-TXROOT-V1", 14);
    fin[14] = (uint8_t)(n >> 24); fin[15] = (uint8_t)(n >> 16); fin[16] = (uint8_t)(n >> 8); fin[17] = (uint8_t)n;
    if (n > 0) memcpy(fin + 18, level[0], 64); else memset(fin + 18, 0, 64);
    CHECK(mxd_sha512(fin, sizeof(fin), out) == 0, "root hash");
}

/* Root the library computes for a block of `version` carrying these entries. */
static void library_txroot(uint32_t version, const uint8_t *const *data, const size_t *len, uint32_t n, uint8_t out[64]) {
    uint8_t zero[64] = {0};
    mxd_block_t b;
    memset(&b, 0, sizeof(b));
    CHECK(mxd_init_block(&b, zero) == 0, "init block");
    b.version = version;
    for (uint32_t i = 0; i < n; i++) CHECK(mxd_add_transaction(&b, data[i], len[i]) == 0, "add entry");
    CHECK(mxd_calculate_merkle_root(&b, out) == 0, "transaction root");
    mxd_free_block(&b);
}

static void test_transaction_root(void) {
    SECTION("B2: the v12 transaction root commits the number of transactions and tells a transaction from a node");
    static uint8_t a[150], b[170], c[190], fold[128];
    memset(a, 0xA1, sizeof(a)); memset(b, 0xB2, sizeof(b)); memset(c, 0xC3, sizeof(c));
    CHECK(mxd_sha512(a, sizeof(a), fold) == 0 && mxd_sha512(b, sizeof(b), fold + 64) == 0, "hash a and b");

    const uint8_t *abc[] = { a, b, c };            const size_t abc_len[] = { sizeof(a), sizeof(b), sizeof(c) };
    const uint8_t *abcc[] = { a, b, c, c };        const size_t abcc_len[] = { sizeof(a), sizeof(b), sizeof(c), sizeof(c) };
    const uint8_t *ab[] = { a, b };                const size_t ab_len[] = { sizeof(a), sizeof(b) };
    const uint8_t *folded[] = { fold };            const size_t folded_len[] = { sizeof(fold) };
    uint8_t r1[64], r2[64], ref[64];

    /* Up to v11: the two pairs of lists share a root. That is the weakness. */
    library_txroot(11, abc, abc_len, 3, r1);
    library_txroot(11, abcc, abcc_len, 4, r2);
    CHECK(memcmp(r1, r2, 64) == 0, "up to v11, a list and the same list with its last entry repeated share a root");
    library_txroot(11, ab, ab_len, 2, r1);
    library_txroot(11, folded, folded_len, 1, r2);
    CHECK(memcmp(r1, r2, 64) == 0, "up to v11, two entries and one entry made of their two hashes share a root");

    /* v12: they do not. */
    library_txroot(12, abc, abc_len, 3, r1);
    library_txroot(12, abcc, abcc_len, 4, r2);
    CHECK(memcmp(r1, r2, 64) != 0, "v12: repeating the last entry changes the root");
    reference_txroot(abc, abc_len, 3, ref);
    CHECK(memcmp(r1, ref, 64) == 0, "v12: the root of three entries is the one its definition gives");
    reference_txroot(abcc, abcc_len, 4, ref);
    CHECK(memcmp(r2, ref, 64) == 0, "v12: and so is the root of four");

    library_txroot(12, ab, ab_len, 2, r1);
    library_txroot(12, folded, folded_len, 1, r2);
    CHECK(memcmp(r1, r2, 64) != 0, "v12: folding two entries into one changes the root");
    reference_txroot(ab, ab_len, 2, ref);
    CHECK(memcmp(r1, ref, 64) == 0, "v12: the root of two entries is the one its definition gives");
    reference_txroot(folded, folded_len, 1, ref);
    CHECK(memcmp(r2, ref, 64) == 0, "v12: and so is the root of one");

    library_txroot(12, NULL, NULL, 0, r1);
    reference_txroot(NULL, NULL, 0, ref);
    uint8_t zeros[64] = {0};
    CHECK(memcmp(r1, ref, 64) == 0 && memcmp(r1, zeros, 64) != 0, "v12: an empty list has a root of its own, not zeros");
}

/* ------------------------------------------------------------------------- */
/* Section C fixtures: NV validators with committed scores, plus one identity
 * (V[NV]) whose key is registered but which no block commits as a validator. */
extern void mxd_handle_blocks_response(const uint8_t *data, size_t data_len, uint32_t block_index);
/* The block request of the sync (src/mxd_blockchain_sync.c); no header declares them. */
extern int mxd_sync_request_begin(mxd_block_t *blocks, uint32_t count,
                                  uint32_t start_height, uint32_t end_height);
extern uint32_t mxd_sync_request_end(const mxd_block_t *blocks);

#define NV 5
typedef struct {
    uint8_t pub[MXD_PUBKEY_MAX_LEN];
    uint8_t priv[MXD_PRIVKEY_MAX_LEN];
    uint8_t addr[32];
} validator_t;

static validator_t V[NV + 1];
#define T0 1700000000000ULL   /* ms */

static void make_validators(void) {
    mxd_test_clear_validator_pubkeys();
    for (int i = 0; i <= NV; i++) {
        CHECK(mxd_sig_keygen(MXD_SIGALG_ED25519, V[i].pub, V[i].priv) == 0, "keygen");
        CHECK(mxd_derive_address(MXD_SIGALG_ED25519, V[i].pub, 32, V[i].addr) == 0, "derive address");
        CHECK(mxd_test_register_validator_pubkey(V[i].addr, V[i].pub, 32) == 0, "register key");
    }
}

static const validator_t *by_addr(const uint8_t addr[32]) {
    for (int i = 0; i <= NV; i++) {
        if (memcmp(V[i].addr, addr, 32) == 0) return &V[i];
    }
    CHECK(0, "address belongs to a test validator");
    return NULL;
}

static void set_scores(mxd_block_t *b, int first, int n);

static void new_block(mxd_block_t *b, const uint8_t prev[64], uint32_t height, uint32_t version,
                      const uint8_t proposer[32]) {
    memset(b, 0, sizeof(*b));
    CHECK(mxd_init_block(b, prev) == 0, "init block");
    b->version = version;
    b->height = height;
    b->timestamp = 1700000000ULL + height;
    if (proposer) memcpy(b->proposer_id, proposer, 32);
    b->validation_capacity = 8;
    b->validation_chain = calloc(b->validation_capacity, sizeof(mxd_validator_signature_t));
    CHECK(b->validation_chain != NULL, "alloc validation chain");
    /* Every block commits an order for its children; a test that needs
     * another one, or none, replaces it. */
    set_scores(b, 0, NV);
}

/* Committed scores for `n` validators starting at V[first]; distinct stakes
 * give a deterministic order. */
static void set_scores(mxd_block_t *b, int first, int n) {
    free(b->validator_scores);
    b->validator_scores = calloc((size_t)n, sizeof(mxd_validator_score_entry_t));
    CHECK(b->validator_scores != NULL, "alloc scores");
    b->validator_scores_count = b->validator_scores_capacity = (uint32_t)n;
    for (int i = 0; i < n; i++) {
        memcpy(b->validator_scores[i].validator_address, V[first + i].addr, 32);
        b->validator_scores[i].stake_amount = 1000 + 100 * (uint64_t)i;
        b->validator_scores[i].blocks_since_joined = 1;
    }
}

/* Roots and hash, as the proposer computes them when it closes the block. */
static void seal(mxd_block_t *b) {
    b->transaction_set_frozen = 0;
    CHECK(mxd_freeze_transaction_set(b) == 0, "freeze");
    CHECK(mxd_calculate_block_hash(b, b->block_hash) == 0, "hash");
}

/* Append a real signature of `v` for the next chain position, unchecked. */
static void sign_next(mxd_block_t *b, const validator_t *v, uint64_t ts) {
    uint8_t chain_hash[64];
    mxd_compute_chain_hash(b, b->validation_count, chain_hash);
    uint8_t msg[MXD_DOMAIN_TAG_CONS_LEN + 64 + 64 + 8];
    size_t o = 0;
    memcpy(msg + o, MXD_DOMAIN_TAG_CONS, MXD_DOMAIN_TAG_CONS_LEN); o += MXD_DOMAIN_TAG_CONS_LEN;
    memcpy(msg + o, b->block_hash, 64); o += 64;
    memcpy(msg + o, chain_hash, 64); o += 64;
    uint64_t ts_be = mxd_htonll(ts);
    memcpy(msg + o, &ts_be, 8);
    uint8_t sig[MXD_SIGNATURE_MAX];
    size_t sig_len = sizeof(sig);
    CHECK(mxd_sig_sign(MXD_SIGALG_ED25519, sig, &sig_len, msg, sizeof(msg), v->priv) == 0, "sign");
    CHECK(mxd_add_validator_signature(b, v->addr, ts, MXD_SIGALG_ED25519, sig, (uint16_t)sig_len) == 0, "append signature");
}

static uint32_t chain_count(void) {
    uint32_t c = 0;
    if (mxd_get_blockchain_height(&c) != 0) return 0;
    return c;
}

/* Genesis committing V[0..NV-1], carrying the given transaction entries.
 * Returns its hash. */
static void store_genesis_with(uint8_t out_hash[64], const uint8_t *const *data, const size_t *len, uint32_t n) {
    uint8_t zero[64] = {0};
    mxd_block_t g;
    new_block(&g, zero, 0, mxd_get_required_protocol_version(0, mxd_get_network_type()), V[0].addr);
    g.timestamp = 1700000000ULL;
    for (uint32_t i = 0; i < n; i++) {
        CHECK(mxd_add_transaction(&g, data[i], len[i]) == 0, "add genesis entry");
    }
    set_scores(&g, 0, NV);
    seal(&g);
    CHECK(mxd_store_block(&g) == 0, "store genesis");
    memcpy(out_hash, g.block_hash, 64);
    mxd_free_block(&g);
}

static void store_genesis(uint8_t out_hash[64]) {
    store_genesis_with(out_hash, NULL, NULL, 0);
}

/* Committed order of `height` as this node's chain gives it (by height). */
static void order_of(uint32_t height, const validator_t *out[NV], uint32_t *n) {
    uint8_t buf[MXD_MAX_PROPOSER_ORDER * 32];
    uint32_t count = 0;
    CHECK(mxd_compute_proposer_order(height, buf, MXD_MAX_PROPOSER_ORDER, &count) == 0 && count == NV, "committed order");
    for (uint32_t i = 0; i < count; i++) out[i] = by_addr(buf + (size_t)i * 32);
    *n = count;
}

static void test_authentication(void) {
    SECTION("C: a v12 block is authenticated against the order its parent commits");
    CHECK(mxd_init_blockchain_db(DB_PATH "_c") == 0, "init DB");
    make_validators();
    uint8_t gen[64];
    store_genesis(gen);

    const validator_t *ord[NV]; uint32_t n = 0;
    order_of(1, ord, &n);
    const validator_t *primary = ord[1 % n];
    const validator_t *fallback = ord[(1 % n + 1) % n];
    const validator_t *other = ord[(1 % n + 2) % n];

    /* C1. An honest block: required version, primary proposer, its signature at
     * position 0; then the rest of the validators in canonical order. */
    mxd_block_t ok;
    new_block(&ok, gen, 1, MXD_PROTOCOL_VERSION_12, primary->addr);
    seal(&ok);
    sign_next(&ok, primary, T0);
    CHECK(mxd_v12_verify_block(&ok) == 0, "honest block with the proposer signature verifies");
    for (uint32_t k = 1; k < n; k++) {
        const validator_t *next = NULL;
        for (uint32_t i = 0; i < n && !next; i++) {
            if (mxd_signing_rank(&ok, ord[i]->addr) == 0) next = ord[i];
        }
        CHECK(next != NULL, "a rank-0 signer exists");
        sign_next(&ok, next, T0 + k);
        CHECK(mxd_v12_verify_block(&ok) == 0, "honest block verifies with every further canonical signature");
    }
    CHECK(ok.validation_count == n, "all validators signed");

    mxd_block_t fb;
    new_block(&fb, gen, 1, MXD_PROTOCOL_VERSION_12, fallback->addr);
    seal(&fb);
    sign_next(&fb, fallback, T0);
    CHECK(mxd_v12_verify_block(&fb) == 0, "a fallback proposer of the committed order is admissible");

    /* C2. Version bound to the height: a v11 or v10 label dodges nothing. */
    for (uint32_t ver = 10; ver <= 11; ver++) {
        mxd_block_t old;
        new_block(&old, gen, 1, ver, primary->addr);
        seal(&old);
        sign_next(&old, primary, T0);
        CHECK(mxd_v12_verify_block(&old) != 0, "a block labelled with an older version at a v12 height is refused");
        mxd_free_block(&old);
    }

    /* C3. No signature at all. */
    mxd_block_t unsig;
    new_block(&unsig, gen, 1, MXD_PROTOCOL_VERSION_12, primary->addr);
    seal(&unsig);
    CHECK(mxd_v12_verify_block(&unsig) != 0, "an unsigned block is refused");

    /* C4. Proposer with a registered key that the parent does not commit. */
    mxd_block_t stranger;
    new_block(&stranger, gen, 1, MXD_PROTOCOL_VERSION_12, V[NV].addr);
    seal(&stranger);
    sign_next(&stranger, &V[NV], T0);
    CHECK(mxd_v12_verify_block(&stranger) != 0, "a proposer outside the committed order is refused, valid signature or not");

    /* C5. Position 0 must be the proposer's own valid signature. */
    mxd_block_t p0;
    new_block(&p0, gen, 1, MXD_PROTOCOL_VERSION_12, primary->addr);
    seal(&p0);
    sign_next(&p0, other, T0);
    CHECK(mxd_v12_verify_block(&p0) != 0, "position 0 signed by another validator is refused");
    mxd_free_block(&p0);

    mxd_block_t bad0;
    new_block(&bad0, gen, 1, MXD_PROTOCOL_VERSION_12, primary->addr);
    seal(&bad0);
    sign_next(&bad0, primary, T0);
    bad0.validation_chain[0].signature[5] ^= 0x01;
    CHECK(mxd_v12_verify_block(&bad0) != 0, "a proposer signature that does not verify is refused");
    mxd_free_block(&bad0);

    mxd_block_t bad1;
    new_block(&bad1, gen, 1, MXD_PROTOCOL_VERSION_12, primary->addr);
    seal(&bad1);
    sign_next(&bad1, primary, T0);
    const validator_t *rank0 = NULL, *rank1 = NULL;
    for (uint32_t i = 0; i < n; i++) {
        int r = mxd_signing_rank(&bad1, ord[i]->addr);
        if (r == 0) rank0 = ord[i];
        if (r == 1) rank1 = ord[i];
    }
    CHECK(rank0 && rank1, "ranks resolved");
    sign_next(&bad1, rank0, T0 + 1);
    CHECK(mxd_v12_verify_block(&bad1) == 0, "control: proposer + rank-0 signer verifies");
    bad1.validation_chain[1].signature[7] ^= 0x01;
    CHECK(mxd_v12_verify_block(&bad1) != 0, "one invalid signature anywhere in the chain refuses the block");
    mxd_free_block(&bad1);

    /* C6. A signer that the parent does not commit. */
    mxd_block_t outsider;
    new_block(&outsider, gen, 1, MXD_PROTOCOL_VERSION_12, primary->addr);
    seal(&outsider);
    sign_next(&outsider, primary, T0);
    sign_next(&outsider, &V[NV], T0 + 60000);
    CHECK(mxd_v12_verify_block(&outsider) != 0, "a valid signature from outside the committed order is refused");
    mxd_free_block(&outsider);

    /* C7. A validator signing twice; the skip rule of v11 still holds. */
    mxd_block_t twice;
    new_block(&twice, gen, 1, MXD_PROTOCOL_VERSION_12, primary->addr);
    seal(&twice);
    sign_next(&twice, primary, T0);
    sign_next(&twice, primary, T0 + 1);
    CHECK(mxd_v12_verify_block(&twice) != 0, "a validator cannot sign twice");
    mxd_free_block(&twice);

    mxd_block_t early;
    new_block(&early, gen, 1, MXD_PROTOCOL_VERSION_12, primary->addr);
    seal(&early);
    sign_next(&early, primary, T0);
    sign_next(&early, rank1, T0 + 1);
    CHECK(mxd_v12_verify_block(&early) != 0, "a rank-1 signer 1 ms after the proposer is refused");
    mxd_free_block(&early);

    mxd_block_t late;
    new_block(&late, gen, 1, MXD_PROTOCOL_VERSION_12, primary->addr);
    seal(&late);
    sign_next(&late, primary, T0);
    sign_next(&late, rank1, T0 + MXD_SIGN_SKIP_MS);
    CHECK(mxd_v12_verify_block(&late) == 0, "a rank-1 signer one skip window later is admitted");
    /* Clock skew between honest validators: a later signer may carry an
     * earlier timestamp; nothing requires them to increase. */
    mxd_free_block(&late);
    mxd_block_t skew;
    new_block(&skew, gen, 1, MXD_PROTOCOL_VERSION_12, primary->addr);
    seal(&skew);
    sign_next(&skew, primary, T0);
    sign_next(&skew, rank0, T0 - 1500);
    CHECK(mxd_v12_verify_block(&skew) == 0, "a rank-0 signer whose clock is behind the proposer's is admitted");
    mxd_free_block(&skew);

    /* C8. Unknown parent: not evaluated, never accepted blind. */
    uint8_t nowhere[64]; memset(nowhere, 0x77, 64);
    mxd_block_t orphan;
    new_block(&orphan, nowhere, 1, MXD_PROTOCOL_VERSION_12, primary->addr);
    seal(&orphan);
    sign_next(&orphan, primary, T0);
    CHECK(mxd_v12_verify_block(&orphan) != 0, "a block whose parent is unknown is not accepted");
    mxd_free_block(&orphan);

    /* C9. Every way in: the store path and the unsolicited path. The unsigned
     * block carries a transaction without inputs paying its author. */
    mxd_transaction_t mint;
    CHECK(mxd_create_transaction(&mint) == 0, "create tx");
    uint8_t thief[32]; memset(thief, 0x99, 32);
    CHECK(mxd_add_tx_output(&mint, thief, 5000000000ULL) == 0, "add output");
    mint.timestamp = 1700000001ULL;
    mint.is_coinbase = 1;
    CHECK(mxd_calculate_tx_hash(&mint, mint.tx_hash) == 0, "tx hash");
    size_t mint_len = 0;
    uint8_t *mint_bytes = mxd_serialize_transaction(&mint, &mint_len);
    CHECK(mint_bytes != NULL, "serialize tx");

    mxd_block_t inject;
    new_block(&inject, gen, 1, MXD_PROTOCOL_VERSION_12, primary->addr);
    CHECK(mxd_add_transaction(&inject, mint_bytes, mint_len) == 0, "add tx to block");
    seal(&inject);
    CHECK(mxd_store_block(&inject) != 0, "store path: an unsigned block is refused");
    uint8_t *wire = NULL; size_t wire_len = 0;
    CHECK(mxd_serialize_block_for_network(&inject, &wire, &wire_len) == 0, "serialize block");
    mxd_handle_blocks_response(wire, wire_len, 0);
    free(wire);
    CHECK(chain_count() == 1, "unsolicited path: the unsigned block did not become the tip");
    mxd_utxo_t minted;
    CHECK(mxd_get_utxo(mint.tx_hash, 0, &minted) != 0, "unsolicited path: nothing was minted");

    /* Signed by a key outside the order: same outcome. */
    memcpy(inject.proposer_id, V[NV].addr, 32);
    seal(&inject);
    sign_next(&inject, &V[NV], T0);
    wire = NULL; wire_len = 0;
    CHECK(mxd_serialize_block_for_network(&inject, &wire, &wire_len) == 0, "serialize block");
    mxd_handle_blocks_response(wire, wire_len, 0);
    free(wire);
    CHECK(chain_count() == 1 && mxd_get_utxo(mint.tx_hash, 0, &minted) != 0,
          "unsolicited path: a block signed by a non-validator is refused");
    free(mint_bytes);
    mxd_free_transaction(&mint);
    mxd_free_block(&inject);

    /* The honest block goes in through the unsolicited path. It does so while
     * the sync waits for the block of another height: a block that no request
     * asked for is still handled, and the request is left as it was. */
    mxd_block_t tip;
    new_block(&tip, gen, 1, MXD_PROTOCOL_VERSION_12, primary->addr);
    seal(&tip);
    sign_next(&tip, primary, T0);
    wire = NULL; wire_len = 0;
    CHECK(mxd_serialize_block_for_network(&tip, &wire, &wire_len) == 0, "serialize block");
    mxd_block_t *asked = calloc(1, sizeof(mxd_block_t));
    mxd_block_t nothing;
    memset(&nothing, 0, sizeof(nothing));
    CHECK(asked != NULL && mxd_sync_request_begin(asked, 1, 40, 40) == 0, "a request waits for the block of height 40");
    mxd_handle_blocks_response(wire, wire_len, 0);
    free(wire);
    CHECK(chain_count() == 2, "unsolicited path: the honest block became the tip");
    CHECK(memcmp(asked, &nothing, sizeof(nothing)) == 0, "the request that waited was not given a block it did not ask for");
    CHECK(mxd_sync_request_end(asked) == 0, "and it ends with nothing received");
    free(asked);
    CHECK(mxd_block_is_canonical(&tip) == 1, "it is the block of the chain at height 1");
    CHECK(mxd_block_is_canonical(&fb) == 0, "a block that never entered the chain is not");

    mxd_free_block(&ok); mxd_free_block(&fb); mxd_free_block(&unsig); mxd_free_block(&stranger);
    mxd_free_block(&tip);
    mxd_close_blockchain_db();
}

static void test_order_comes_from_the_parent(void) {
    SECTION("C10: the committed order is the parent's, not the one indexed one height below");
    CHECK(mxd_init_blockchain_db(DB_PATH "_p") == 0, "init DB");
    make_validators();
    uint8_t gen[64];
    store_genesis(gen);

    /* Two blocks at height 1. P' commits V[1..NV] (V[NV] in, V[0] out) and is
     * known only by hash; P commits V[0..NV-1] and holds the height key. */
    mxd_block_t alt, canon;
    new_block(&alt, gen, 1, MXD_PROTOCOL_VERSION_12, V[1].addr);
    alt.nonce = 1;
    set_scores(&alt, 1, NV);
    seal(&alt);
    CHECK(mxd_test_store_block_unconditional(&alt) == 0, "store P'");
    new_block(&canon, gen, 1, MXD_PROTOCOL_VERSION_12, V[1].addr);
    canon.nonce = 2;
    set_scores(&canon, 0, NV);
    seal(&canon);
    CHECK(mxd_test_store_block_unconditional(&canon) == 0, "store P over the height key");
    CHECK(mxd_block_is_canonical(&canon) == 1 && mxd_block_is_canonical(&alt) == 0, "P is indexed, P' is an alternate");

    /* A child of P' proposed by V[NV]: admissible under P' only. */
    mxd_block_t child;
    new_block(&child, alt.block_hash, 2, MXD_PROTOCOL_VERSION_12, V[NV].addr);
    seal(&child);
    sign_next(&child, &V[NV], T0);
    CHECK(mxd_v12_verify_block(&child) == 0, "a child is checked against the order of its own parent");

    /* A child of P' proposed by V[0]: in the indexed block's order, not in its parent's. */
    mxd_block_t wrong;
    new_block(&wrong, alt.block_hash, 2, MXD_PROTOCOL_VERSION_12, V[0].addr);
    seal(&wrong);
    sign_next(&wrong, &V[0], T0);
    CHECK(mxd_v12_verify_block(&wrong) != 0, "membership of the indexed block's order does not count");

    /* A parent that commits no order at all. */
    mxd_block_t bare;
    new_block(&bare, gen, 1, MXD_PROTOCOL_VERSION_12, V[1].addr);
    bare.nonce = 3;
    free(bare.validator_scores);
    bare.validator_scores = NULL;
    bare.validator_scores_count = bare.validator_scores_capacity = 0;
    seal(&bare);
    CHECK(mxd_test_store_block_unconditional(&bare) == 0, "store a parent without scores");
    CHECK(mxd_test_store_block_unconditional(&canon) == 0, "restore P at the height key");
    mxd_block_t lost;
    new_block(&lost, bare.block_hash, 2, MXD_PROTOCOL_VERSION_12, V[1].addr);
    seal(&lost);
    sign_next(&lost, &V[1], T0);
    CHECK(mxd_v12_verify_block(&lost) != 0, "a block whose committed order cannot be derived is refused");

    /* A block that commits no order for its children is itself refused:
     * nothing valid could follow it. */
    {
        const validator_t *ord[NV];
        uint32_t on = 0;
        order_of(1, ord, &on);
        const validator_t *p1 = ord[1 % on];
        mxd_block_t childless;
        new_block(&childless, gen, 1, MXD_PROTOCOL_VERSION_12, p1->addr);
        childless.nonce = 4;
        seal(&childless);
        sign_next(&childless, p1, T0);
        CHECK(mxd_v12_verify_block(&childless) == 0, "(a block of the primary that commits an order verifies)");
        mxd_free_block(&childless);
        new_block(&childless, gen, 1, MXD_PROTOCOL_VERSION_12, p1->addr);
        childless.nonce = 4;
        free(childless.validator_scores);
        childless.validator_scores = NULL;
        childless.validator_scores_count = childless.validator_scores_capacity = 0;
        seal(&childless);
        sign_next(&childless, p1, T0);
        CHECK(mxd_v12_verify_block(&childless) != 0, "the same block committing no validator scores is refused");
        mxd_free_block(&childless);
    }

    /* A parent at the wrong height. */
    mxd_block_t skipper;
    new_block(&skipper, gen, 2, MXD_PROTOCOL_VERSION_12, V[1].addr);
    seal(&skipper);
    sign_next(&skipper, &V[1], T0);
    CHECK(mxd_v12_verify_block(&skipper) != 0, "a block must sit exactly one height above its parent");

    mxd_free_block(&alt); mxd_free_block(&canon); mxd_free_block(&child); mxd_free_block(&wrong);
    mxd_free_block(&bare); mxd_free_block(&lost); mxd_free_block(&skipper);
    mxd_close_blockchain_db();
}

/* ------------------------------------------------------------------------- */
/* Section D fixtures: wallets, funded outputs, transfers, bridge mints, and
 * signed v12 blocks built on the current tip. */
typedef struct {
    uint8_t pub[32];
    uint8_t priv[64];
    uint8_t addr[32];
} wallet_t;

static wallet_t alice, bob;
static uint8_t fund_seed = 1;

static void make_wallet(wallet_t *w) {
    CHECK(mxd_sig_keygen(MXD_SIGALG_ED25519, w->pub, w->priv) == 0, "keygen");
    CHECK(mxd_derive_address(MXD_SIGALG_ED25519, w->pub, 32, w->addr) == 0, "derive address");
}

/* An unspent output owned by `w`, as if an earlier block had created it. */
static void fund(const wallet_t *w, uint64_t amount, uint8_t out_hash[64]) {
    mxd_utxo_t utxo;
    memset(&utxo, 0, sizeof(utxo));
    memset(utxo.tx_hash, fund_seed++, 64);
    utxo.output_index = 0;
    memcpy(utxo.owner_key, w->addr, 32);
    utxo.amount = amount;
    utxo.required_signatures = 1;
    CHECK(mxd_add_utxo(&utxo) == 0, "fund");
    memcpy(out_hash, utxo.tx_hash, 64);
}

/* `from` spends (prev,0) paying `amount` to `to`, with an optional second
 * output back to itself and an optional tip. Signed, canonical identifier. */
static void build_transfer(mxd_transaction_t *tx, const wallet_t *from, const uint8_t prev[64],
                           const uint8_t to[32], uint64_t amount, uint64_t change, uint64_t tip) {
    CHECK(mxd_create_transaction(tx) == 0, "create tx");
    CHECK(mxd_add_tx_input(tx, prev, 0, MXD_SIGALG_ED25519, from->pub, 32) == 0, "add input");
    tx->inputs[0].amount = 0;
    CHECK(mxd_add_tx_output(tx, to, amount) == 0, "add output");
    if (change > 0) CHECK(mxd_add_tx_output(tx, from->addr, change) == 0, "add change");
    tx->voluntary_tip = tip;
    tx->timestamp = 1700000100ULL;
    CHECK(mxd_sign_tx_input(tx, 0, MXD_SIGALG_ED25519, from->priv) == 0, "sign input");
    CHECK(mxd_calculate_tx_hash(tx, tx->tx_hash) == 0, "tx hash");
}

static void resign(mxd_transaction_t *tx, const wallet_t *from) {
    for (uint32_t i = 0; i < tx->input_count; i++) {
        CHECK(mxd_sign_tx_input(tx, i, MXD_SIGALG_ED25519, from->priv) == 0, "sign input");
    }
    CHECK(mxd_calculate_tx_hash(tx, tx->tx_hash) == 0, "tx hash");
}

typedef struct {
    uint8_t *data[8];
    size_t   len[8];
    uint32_t n;
} txset_t;

static void txset_add(txset_t *s, uint8_t *data, size_t len) {
    CHECK(s->n < 8 && data != NULL && len > 0, "transaction entry");
    s->data[s->n] = data;
    s->len[s->n] = len;
    s->n++;
}

static void txset_add_tx(txset_t *s, const mxd_transaction_t *tx) {
    size_t len = 0;
    uint8_t *data = mxd_serialize_transaction(tx, &len);
    txset_add(s, data, len);
}

static void txset_free(txset_t *s) {
    for (uint32_t i = 0; i < s->n; i++) free(s->data[i]);
    memset(s, 0, sizeof(*s));
}

static void load_tip(mxd_block_t *out) {
    uint32_t c = chain_count();
    CHECK(c > 0, "the chain has a tip");
    memset(out, 0, sizeof(*out));
    CHECK(mxd_retrieve_block_by_height(c - 1, out) == 0, "load tip");
}

/* The validator the order committed by `parent` puts at `offset` from the
 * primary of the next height. */
static const validator_t *proposer_after(const mxd_block_t *parent, uint32_t offset) {
    uint8_t buf[MXD_MAX_PROPOSER_ORDER * 32];
    uint32_t n = 0;
    CHECK(mxd_compute_proposer_order_from_parent(parent, buf, MXD_MAX_PROPOSER_ORDER, &n) == 0 && n > 0, "order of the parent");
    return by_addr(buf + (size_t)(((parent->height + 1) % n + offset) % n) * 32);
}

/* Seconds between a block built by block_on and its parent. */
static uint64_t g_next_block_gap = 1;

/* A v12 block on top of `parent` carrying `txs`, committing the same
 * validators, sealed and signed by the proposer at `offset` from the primary. */
static void block_on(mxd_block_t *b, const mxd_block_t *parent, const txset_t *txs, uint32_t offset) {
    const validator_t *proposer = proposer_after(parent, offset);
    new_block(b, parent->block_hash, parent->height + 1, MXD_PROTOCOL_VERSION_12, proposer->addr);
    b->timestamp = parent->timestamp + g_next_block_gap;
    for (uint32_t i = 0; txs && i < txs->n; i++) {
        CHECK(mxd_add_transaction(b, txs->data[i], txs->len[i]) == 0, "add transaction entry");
    }
    set_scores(b, 0, NV);
    seal(b);
    sign_next(b, proposer, T0 + b->height);
}

/* SHA-512 over every key and value of the database: "nothing was written"
 * means this does not change. */
static void db_digest(uint8_t out[64]) {
    size_t cap = 1 << 16, len = 0;
    uint8_t *buf = malloc(cap);
    CHECK(buf != NULL, "alloc digest buffer");
    rocksdb_iterator_t *it = rocksdb_create_iterator(mxd_get_rocksdb_db(), mxd_get_rocksdb_readoptions());
    for (rocksdb_iter_seek_to_first(it); rocksdb_iter_valid(it); rocksdb_iter_next(it)) {
        size_t kl = 0, vl = 0;
        const char *k = rocksdb_iter_key(it, &kl);
        const char *v = rocksdb_iter_value(it, &vl);
        size_t need = len + 8 + kl + 8 + vl;
        if (need > cap) {
            while (cap < need) cap *= 2;
            buf = realloc(buf, cap);
            CHECK(buf != NULL, "grow digest buffer");
        }
        uint64_t kl64 = kl, vl64 = vl;
        memcpy(buf + len, &kl64, 8); len += 8;
        memcpy(buf + len, k, kl); len += kl;
        memcpy(buf + len, &vl64, 8); len += 8;
        memcpy(buf + len, v, vl); len += vl;
    }
    rocksdb_iter_destroy(it);
    CHECK(mxd_sha512(buf, len, out) == 0, "digest");
    free(buf);
}

/* Offer `txs` as the next block. The outcome must be `expected`; when the
 * block is refused the database must be byte-for-byte what it was. */
static void offer(const txset_t *txs, int expected, const char *what) {
    mxd_block_t tip, b;
    load_tip(&tip);
    block_on(&b, &tip, txs, 0);
    uint8_t before[64], after[64];
    db_digest(before);
    uint32_t count_before = chain_count();
    int acc = mxd_accept_block(&b, NULL);
    if (acc != expected) {
        printf("FAIL: %s (outcome %d, expected %d)\n", what, acc, expected);
        exit(1);
    }
    if (expected == MXD_ACCEPT_INVALID) {
        db_digest(after);
        CHECK(memcmp(before, after, 64) == 0, "a refused block leaves the database byte-for-byte unchanged");
        CHECK(chain_count() == count_before, "a refused block does not move the tip");
    } else if (expected == MXD_ACCEPT_STORED) {
        CHECK(chain_count() == count_before + 1, "an accepted block is the new tip");
    }
    printf("  ok: %s\n", what);
    mxd_free_block(&b);
    mxd_free_block(&tip);
}

static int unspent(const uint8_t tx_hash[64], uint32_t index) {
    mxd_utxo_t u;
    memset(&u, 0, sizeof(u));
    if (mxd_find_utxo(tx_hash, index, &u) != 0) return 0;
    int r = !u.is_spent;
    mxd_free_utxo(&u);
    return r;
}

static uint64_t tip_supply(void) {
    mxd_block_t tip;
    load_tip(&tip);
    uint64_t s = tip.total_supply;
    mxd_free_block(&tip);
    return s;
}

/* --- bridge fixtures --- */
#define NO 5
static struct { uint8_t pub[32]; uint8_t priv[64]; } O[NO];
static uint8_t g_contract[64];

static void make_oracles(void) {
    for (int i = 0; i < NO; i++) {
        CHECK(mxd_sig_keygen(MXD_SIGALG_ED25519, O[i].pub, O[i].priv) == 0, "oracle keygen");
    }
    memset(g_contract, 0xBC, 64);
}

/* Stored form of an oracle set made of oracles [first, first+n) with threshold k. */
static void oracle_set_value(int first, int n, uint32_t k, uint8_t **val, size_t *len) {
    mxd_admin_payload_t a;
    memset(&a, 0, sizeof(a));
    a.oracle_set_count = (uint32_t)n;
    a.oracle_set_threshold = k;
    a.oracle_set = calloc((size_t)n, sizeof(mxd_oracle_pubkey_entry_t));
    for (int i = 0; i < n; i++) {
        a.oracle_set[i].algo_id = MXD_SIGALG_ED25519;
        a.oracle_set[i].pubkey_length = 32;
        a.oracle_set[i].pubkey = O[first + i].pub;
    }
    CHECK(mxd_admin_oracle_set_value(&a, val, len) == 0, "oracle set value");
    free(a.oracle_set);
}

static void state_put(const uint8_t *key, size_t key_len, const uint8_t *val, size_t val_len) {
    char *err = NULL;
    rocksdb_put(mxd_get_rocksdb_db(), mxd_get_rocksdb_writeoptions(), (const char *)key, key_len,
                (const char *)val, val_len, &err);
    CHECK(err == NULL, "state put");
}

static int state_has(const uint8_t *key, size_t key_len) {
    char *err = NULL;
    size_t len = 0;
    char *v = rocksdb_get(mxd_get_rocksdb_db(), mxd_get_rocksdb_readoptions(), (const char *)key, key_len, &len, &err);
    CHECK(err == NULL, "state get");
    int has = (v != NULL);
    free(v);
    return has;
}

static int mint_marked(const uint8_t source_tx[32]) {
    uint8_t key[42];
    memcpy(key, "bridge_tx:", 10);
    memcpy(key + 10, source_tx, 32);
    return state_has(key, sizeof(key));
}

typedef struct {
    uint8_t  source_tx[32];
    uint8_t  recipient[32];
    uint64_t amount;
    uint32_t source_chain;
    uint8_t  contract[64];
    uint8_t  mxd_chain_id[32];
    int      first_signer;
    int      signers;
} mint_spec_t;

static void mint_spec_default(mint_spec_t *m, uint8_t seed, const uint8_t recipient[32], uint64_t amount) {
    memset(m, 0, sizeof(*m));
    memset(m->source_tx, seed, 32);
    memcpy(m->recipient, recipient, 32);
    m->amount = amount;
    m->source_chain = 97;
    memcpy(m->contract, g_contract, 64);
    CHECK(mxd_get_chain_id(m->mxd_chain_id) == 0, "chain id");
    m->first_signer = 0;
    m->signers = 3;
}

/* A bridge mint as the node builds it on submission: payload, attestations
 * over the 220-byte MXD-BRG-V1 message, one output, canonical identifier. */
static void build_mint(mxd_transaction_v3_t *tx, const mint_spec_t *m) {
    mxd_bridge_payload_t p;
    memset(&p, 0, sizeof(p));
    memcpy(p.bridge_contract, m->contract, 64);
    uint32_t chain_be = htonl(m->source_chain);
    memcpy(p.source_chain_id, &chain_be, 4);
    memcpy(p.source_tx_hash, m->source_tx, 32);
    p.source_block_number = 1234567;
    memcpy(p.recipient_addr, m->recipient, 32);
    p.amount = m->amount;
    memcpy(p.mxd_chain_id, m->mxd_chain_id, 32);

    uint8_t msg[MXD_DOMAIN_TAG_BRG_LEN + 1 + 208];
    size_t o = 0;
    memcpy(msg + o, MXD_DOMAIN_TAG_BRG, MXD_DOMAIN_TAG_BRG_LEN); o += MXD_DOMAIN_TAG_BRG_LEN;
    msg[o++] = MXD_SIGALG_ED25519;
    memcpy(msg + o, p.bridge_contract, 64); o += 64;
    memcpy(msg + o, p.source_chain_id, 32); o += 32;
    memcpy(msg + o, p.source_tx_hash, 32); o += 32;
    uint64_t bn = mxd_htonll(p.source_block_number);
    memcpy(msg + o, &bn, 8); o += 8;
    memcpy(msg + o, p.recipient_addr, 32); o += 32;
    uint64_t am = mxd_htonll(p.amount);
    memcpy(msg + o, &am, 8); o += 8;
    memcpy(msg + o, p.mxd_chain_id, 32); o += 32;
    CHECK(o == sizeof(msg), "bridge message is 220 bytes");

    p.oracle_count = (uint32_t)m->signers;
    for (int i = 0; i < m->signers; i++) {
        int who = m->first_signer + i;
        p.oracles[i].algo_id = MXD_SIGALG_ED25519;
        p.oracles[i].pubkey_length = 32;
        p.oracles[i].pubkey = malloc(32);
        memcpy(p.oracles[i].pubkey, O[who].pub, 32);
        uint8_t sig[MXD_SIGNATURE_MAX];
        size_t sig_len = sizeof(sig);
        CHECK(mxd_sig_sign(MXD_SIGALG_ED25519, sig, &sig_len, msg, sizeof(msg), O[who].priv) == 0, "oracle signature");
        p.oracles[i].sig_length = (uint16_t)sig_len;
        p.oracles[i].signature = malloc(sig_len);
        memcpy(p.oracles[i].signature, sig, sig_len);
    }
    CHECK(mxd_create_bridge_mint_tx(tx, &p) == 0, "create mint");
    tx->timestamp = 1700000200ULL;
    CHECK(mxd_calculate_tx_hash_v3(tx, tx->tx_hash) == 0, "mint identifier");
    for (int i = 0; i < m->signers; i++) {
        free(p.oracles[i].pubkey);
        free(p.oracles[i].signature);
    }
}

static void txset_add_v3(txset_t *s, const mxd_transaction_v3_t *tx) {
    size_t len = 0;
    uint8_t *data = mxd_serialize_transaction_v3_for_block(tx, &len);
    txset_add(s, data, len);
}

/* An admin transaction signed by oracles [signer_first, signer_first + signers).
 * UPDATE_ORACLE_SET records oracles [set_first, set_first + set_n) with threshold set_k. */
static void build_admin(mxd_transaction_v3_t *tx, mxd_tx_type_t op, uint64_t nonce, const uint8_t contract[64],
                        int set_first, int set_n, uint32_t set_k, int signer_first, int signers) {
    memset(tx, 0, sizeof(*tx));
    tx->version = 3;
    tx->type = op;
    tx->timestamp = 1700000300ULL;
    mxd_admin_payload_t *a = calloc(1, sizeof(mxd_admin_payload_t));
    CHECK(a != NULL, "alloc admin payload");
    tx->payload.admin = a;
    a->nonce = nonce;
    a->op_type = op;
    if (contract) memcpy(a->bridge_contract, contract, 64);
    if (op == MXD_TX_TYPE_ADMIN_UPDATE_ORACLE_SET) {
        a->oracle_set_count = (uint32_t)set_n;
        a->oracle_set_threshold = set_k;
        a->oracle_set = calloc((size_t)set_n, sizeof(mxd_oracle_pubkey_entry_t));
        for (int i = 0; i < set_n; i++) {
            a->oracle_set[i].algo_id = MXD_SIGALG_ED25519;
            a->oracle_set[i].pubkey_length = 32;
            a->oracle_set[i].pubkey = malloc(32);
            memcpy(a->oracle_set[i].pubkey, O[set_first + i].pub, 32);
        }
    }
    uint8_t *msg = NULL; size_t msg_len = 0;
    CHECK(mxd_serialize_admin_payload_for_signing(a, tx->version, &msg, &msg_len) == 0, "admin signing bytes");
    uint8_t digest[64];
    CHECK(mxd_sha512(msg, msg_len, digest) == 0, "admin digest");
    free(msg);
    a->sig_count = (uint32_t)signers;
    for (int i = 0; i < signers; i++) {
        int who = signer_first + i;
        a->sigs[i].algo_id = MXD_SIGALG_ED25519;
        a->sigs[i].pubkey_length = 32;
        a->sigs[i].pubkey = malloc(32);
        memcpy(a->sigs[i].pubkey, O[who].pub, 32);
        uint8_t sig[MXD_SIGNATURE_MAX];
        size_t sig_len = sizeof(sig);
        CHECK(mxd_sig_sign(MXD_SIGALG_ED25519, sig, &sig_len, digest, 64, O[who].priv) == 0, "admin signature");
        a->sigs[i].sig_length = (uint16_t)sig_len;
        a->sigs[i].signature = malloc(sig_len);
        memcpy(a->sigs[i].signature, sig, sig_len);
    }
    CHECK(mxd_calculate_tx_hash_v3(tx, tx->tx_hash) == 0, "admin identifier");
}

static void txset_add_admin(txset_t *s, mxd_tx_type_t op, uint64_t nonce, const uint8_t contract[64],
                            int set_first, int set_n, uint32_t set_k, int signer_first, int signers) {
    mxd_transaction_v3_t tx;
    build_admin(&tx, op, nonce, contract, set_first, set_n, set_k, signer_first, signers);
    txset_add_v3(s, &tx);
    mxd_free_transaction_v3(&tx);
}

#define GENESIS_SUPPLY 1000000ULL

/* The transactions a test genesis carries so that the state the v12 rules
 * read is on the chain: an input-less transfer for the supply, the oracle set
 * (oracles 0..4, threshold 3) and, unless told otherwise, the authorization
 * of the test bridge contract. */
static void genesis_state(txset_t *s, int with_oracle_set, int with_contract) {
    mxd_transaction_t cb;
    CHECK(mxd_create_transaction(&cb) == 0, "create genesis transfer");
    uint8_t treasury[32]; memset(treasury, 0x7E, 32);
    CHECK(mxd_add_tx_output(&cb, treasury, GENESIS_SUPPLY) == 0, "add output");
    cb.timestamp = 1700000000ULL;
    cb.is_coinbase = 1;
    CHECK(mxd_calculate_tx_hash(&cb, cb.tx_hash) == 0, "tx hash");
    txset_add_tx(s, &cb);
    mxd_free_transaction(&cb);
    if (with_oracle_set) {
        txset_add_admin(s, MXD_TX_TYPE_ADMIN_UPDATE_ORACLE_SET, 1, NULL, 0, NO, 3, 0, 3);
    }
    if (with_contract) {
        txset_add_admin(s, MXD_TX_TYPE_ADMIN_AUTHORIZE_BRIDGE, 2, g_contract, 0, 0, 0, 0, 3);
    }
}

static void store_genesis_state(uint8_t out_hash[64], int with_oracle_set, int with_contract) {
    txset_t s; memset(&s, 0, sizeof(s));
    genesis_state(&s, with_oracle_set, with_contract);
    store_genesis_with(out_hash, (const uint8_t *const *)s.data, s.len, s.n);
    txset_free(&s);
}

/* ------------------------------------------------------------------------- */
/* Section F fixtures. */

/* Like block_on, with `nsig` signatures: the proposer's and then the next
 * validators of the canonical order, each as soon as it may sign. */
static void block_signed(mxd_block_t *b, const mxd_block_t *parent, const txset_t *txs, uint32_t offset, uint32_t nsig) {
    block_on(b, parent, txs, offset);
    for (uint32_t k = 1; k < nsig; k++) {
        const validator_t *next = NULL;
        for (int i = 0; i < NV && !next; i++) {
            if (mxd_signing_rank_from_parent(b, V[i].addr, parent) == 0) next = &V[i];
        }
        CHECK(next != NULL, "a rank-0 signer exists");
        sign_next(b, next, T0 + b->height + k);
    }
}

static void add_signatures(mxd_block_t *b, const mxd_block_t *parent, uint32_t more) {
    for (uint32_t k = 0; k < more; k++) {
        const validator_t *next = NULL;
        for (int i = 0; i < NV && !next; i++) {
            if (mxd_signing_rank_from_parent(b, V[i].addr, parent) == 0) next = &V[i];
        }
        CHECK(next != NULL, "a rank-0 signer exists");
        sign_next(b, next, T0 + b->height + 100 + b->validation_count);
    }
}

/* SHA-512 over the chain state only (outputs and their index, bridge marks,
 * authorized contracts, oracle set, admin nonces, daily counters): two
 * databases, or one database at two moments, with the same digest hold the
 * same state whatever blocks they keep under their hashes. */
static void state_digest(uint8_t out[64]) {
    static const char *prefixes[] = { "utxo:", "pubkey:", "bridge_tx:", "bridge_auth:", "admin:", "admin_nonce:", "bridge_day:" };
    size_t cap = 1 << 16, len = 0;
    uint8_t *buf = malloc(cap);
    CHECK(buf != NULL, "alloc digest buffer");
    rocksdb_iterator_t *it = rocksdb_create_iterator(mxd_get_rocksdb_db(), mxd_get_rocksdb_readoptions());
    for (rocksdb_iter_seek_to_first(it); rocksdb_iter_valid(it); rocksdb_iter_next(it)) {
        size_t kl = 0, vl = 0;
        const char *k = rocksdb_iter_key(it, &kl);
        int wanted = 0;
        for (size_t p = 0; p < sizeof(prefixes) / sizeof(prefixes[0]) && !wanted; p++) {
            size_t pl = strlen(prefixes[p]);
            if (kl >= pl && memcmp(k, prefixes[p], pl) == 0) wanted = 1;
        }
        if (!wanted) continue;
        const char *v = rocksdb_iter_value(it, &vl);
        size_t need = len + 8 + kl + 8 + vl;
        if (need > cap) {
            while (cap < need) cap *= 2;
            buf = realloc(buf, cap);
            CHECK(buf != NULL, "grow digest buffer");
        }
        uint64_t kl64 = kl, vl64 = vl;
        memcpy(buf + len, &kl64, 8); len += 8;
        memcpy(buf + len, k, kl); len += kl;
        memcpy(buf + len, &vl64, 8); len += 8;
        memcpy(buf + len, v, vl); len += vl;
    }
    rocksdb_iter_destroy(it);
    CHECK(mxd_sha512(buf, len, out) == 0, "digest");
    free(buf);
}

static int same_state(const uint8_t expected[64]) {
    uint8_t now[64];
    state_digest(now);
    return memcmp(now, expected, 64) == 0;
}

/* ------------------------------------------------------------------------- */
static void test_transactions(void) {
    SECTION("D: transactions are validated against the state left by the parent; a block is applied whole or not at all");
    CHECK(mxd_init_blockchain_db(DB_PATH "_d") == 0, "init DB");
    CHECK(mxd_init_transaction_validation() == 0, "init validation");
    CHECK(mxd_init_mempool() == 0, "init mempool");
    make_validators();
    make_wallet(&alice);
    make_wallet(&bob);
    make_oracles();
    uint8_t gen[64];
    store_genesis_state(gen, 1, 1);

    uint8_t u1[64], u2[64], u3[64], u4[64], u5[64], victim[64];
    fund(&alice, 1000, u1); fund(&alice, 1000, u2); fund(&alice, 1000, u3);
    fund(&alice, 1000, u4); fund(&alice, 1000, u5);
    fund(&bob, 777, victim);

    txset_t s; memset(&s, 0, sizeof(s));
    mxd_transaction_t t, t2;

    /* D1. An honest transfer. */
    build_transfer(&t, &alice, u1, bob.addr, 600, 400, 0);
    uint8_t t_id[64]; memcpy(t_id, t.tx_hash, 64);
    txset_add_tx(&s, &t);
    offer(&s, MXD_ACCEPT_STORED, "an honest transfer is accepted");
    CHECK(!unspent(u1, 0), "its input is spent");
    CHECK(unspent(t_id, 0) && unspent(t_id, 1), "its outputs exist under the hash of its content");
    CHECK(mxd_get_balance(bob.addr) == 777 + 600, "the recipient was paid");
    txset_free(&s); mxd_free_transaction(&t);

    /* D2. Nothing is created out of nothing after genesis. */
    CHECK(mxd_create_transaction(&t) == 0, "create tx");
    CHECK(mxd_add_tx_output(&t, alice.addr, 5000000000ULL) == 0, "add output");
    t.timestamp = 1700000100ULL;
    t.is_coinbase = 1;
    CHECK(mxd_calculate_tx_hash(&t, t.tx_hash) == 0, "tx hash");
    txset_add_tx(&s, &t);
    offer(&s, MXD_ACCEPT_INVALID, "a transaction without inputs in a block signed by its rightful proposer is refused");
    CHECK(mxd_get_balance(alice.addr) == 4 * 1000 + 400, "nothing was minted");
    txset_free(&s); mxd_free_transaction(&t);

    /* D3. The identifier is recomputed: a valid transaction that writes the
     * identifier of somebody else's output into its tx_hash field would have
     * its outputs stored on top of that output. */
    build_transfer(&t, &alice, u2, alice.addr, 1000, 0, 0);
    memcpy(t.tx_hash, victim, 64);
    txset_add_tx(&s, &t);
    offer(&s, MXD_ACCEPT_INVALID, "a transaction whose tx_hash field is not the hash of its content is refused");
    CHECK(unspent(victim, 0) && mxd_get_balance(bob.addr) == 777 + 600, "the output it pointed at is intact");
    txset_free(&s); mxd_free_transaction(&t);

    /* D4. Conservation with overflow control: 2^63 + 2^63 wraps to 0. */
    CHECK(mxd_create_transaction(&t) == 0, "create tx");
    CHECK(mxd_add_tx_input(&t, u2, 0, MXD_SIGALG_ED25519, alice.pub, 32) == 0, "add input");
    t.inputs[0].amount = 0;
    CHECK(mxd_add_tx_output(&t, alice.addr, 1ULL << 63) == 0 && mxd_add_tx_output(&t, alice.addr, 1ULL << 63) == 0, "add outputs");
    t.timestamp = 1700000100ULL;
    resign(&t, &alice);
    txset_add_tx(&s, &t);
    offer(&s, MXD_ACCEPT_INVALID, "outputs whose sum wraps around are refused");
    txset_free(&s); mxd_free_transaction(&t);

    build_transfer(&t, &alice, u2, bob.addr, 1001, 0, 0);
    txset_add_tx(&s, &t);
    offer(&s, MXD_ACCEPT_INVALID, "outputs above the inputs are refused");
    txset_free(&s); mxd_free_transaction(&t);

    build_transfer(&t, &alice, u2, bob.addr, 999, 0, 2);
    txset_add_tx(&s, &t);
    offer(&s, MXD_ACCEPT_INVALID, "outputs plus tip above the inputs are refused");
    txset_free(&s); mxd_free_transaction(&t);

    /* D5. An input that does not exist or is already spent invalidates the
     * block, whether it is the first input or not. */
    uint8_t ghost[64]; memset(ghost, 0xEE, 64);
    build_transfer(&t, &alice, ghost, bob.addr, 10, 0, 0);
    txset_add_tx(&s, &t);
    offer(&s, MXD_ACCEPT_INVALID, "a transaction whose input does not exist invalidates the block");
    txset_free(&s); mxd_free_transaction(&t);

    build_transfer(&t, &alice, u1, bob.addr, 10, 0, 0);          /* u1 was spent in D1 */
    txset_add_tx(&s, &t);
    offer(&s, MXD_ACCEPT_INVALID, "a transaction whose input is already spent invalidates the block");
    txset_free(&s); mxd_free_transaction(&t);

    CHECK(mxd_create_transaction(&t) == 0, "create tx");
    CHECK(mxd_add_tx_input(&t, u2, 0, MXD_SIGALG_ED25519, alice.pub, 32) == 0, "first input, fine");
    CHECK(mxd_add_tx_input(&t, u1, 0, MXD_SIGALG_ED25519, alice.pub, 32) == 0, "second input, spent");
    t.inputs[0].amount = 0; t.inputs[1].amount = 0;
    CHECK(mxd_add_tx_output(&t, bob.addr, 10) == 0, "add output");
    t.timestamp = 1700000100ULL;
    resign(&t, &alice);
    txset_add_tx(&s, &t);
    offer(&s, MXD_ACCEPT_INVALID, "a spent input in a later position invalidates the block as well");
    CHECK(unspent(u2, 0), "and the first input was not consumed");
    txset_free(&s); mxd_free_transaction(&t);

    /* D6. Two spends of one output inside a block. */
    build_transfer(&t, &alice, u2, bob.addr, 500, 0, 0);
    build_transfer(&t2, &alice, u2, alice.addr, 400, 0, 0);
    txset_add_tx(&s, &t); txset_add_tx(&s, &t2);
    offer(&s, MXD_ACCEPT_INVALID, "two transactions spending the same output invalidate the block");
    txset_free(&s); mxd_free_transaction(&t); mxd_free_transaction(&t2);

    /* D7. Atomicity: a valid transaction followed by an invalid one. */
    build_transfer(&t, &alice, u2, bob.addr, 500, 500, 0);
    build_transfer(&t2, &alice, ghost, bob.addr, 10, 0, 0);
    txset_add_tx(&s, &t); txset_add_tx(&s, &t2);
    offer(&s, MXD_ACCEPT_INVALID, "a block with a valid transaction followed by an invalid one is refused whole");
    CHECK(unspent(u2, 0) && !unspent(t.tx_hash, 0), "the valid transaction left no effect");
    txset_free(&s); mxd_free_transaction(&t); mxd_free_transaction(&t2);

    /* D8. Entries that are not exactly one transaction. */
    build_transfer(&t, &alice, u2, bob.addr, 500, 500, 0);
    size_t wl = 0;
    uint8_t *w = mxd_serialize_transaction(&t, &wl);
    uint8_t *padded = malloc(wl + 1);
    memcpy(padded, w, wl); padded[wl] = 0;
    txset_add(&s, padded, wl + 1);
    offer(&s, MXD_ACCEPT_INVALID, "a transaction entry with a trailing byte is refused");
    txset_free(&s);
    uint8_t *cut = malloc(wl - 10);
    memcpy(cut, w, wl - 10);
    txset_add(&s, cut, wl - 10);
    offer(&s, MXD_ACCEPT_INVALID, "a truncated transaction entry is refused (it used to be skipped)");
    txset_free(&s);
    uint8_t *odd = malloc(wl);
    memcpy(odd, w, wl); odd[3] = 7;
    txset_add(&s, odd, wl);
    offer(&s, MXD_ACCEPT_INVALID, "an entry of an unknown transaction version is refused");
    txset_free(&s);
    free(w); mxd_free_transaction(&t);

    /* D9. A transaction signed for another chain. */
    build_transfer(&t, &alice, u2, bob.addr, 500, 500, 0);
    t.chain_id ^= 0x5A5A5A5A;
    resign(&t, &alice);
    txset_add_tx(&s, &t);
    offer(&s, MXD_ACCEPT_INVALID, "a transaction with the chain_id of another network is refused");
    txset_free(&s); mxd_free_transaction(&t);

    /* D10. A signature that does not authorize the spend. */
    build_transfer(&t, &alice, u2, bob.addr, 500, 500, 0);
    t.inputs[0].signature[3] ^= 0x01;
    txset_add_tx(&s, &t);
    offer(&s, MXD_ACCEPT_INVALID, "a transaction with an invalid input signature is refused");
    txset_free(&s); mxd_free_transaction(&t);

    build_transfer(&t, &bob, u2, bob.addr, 500, 500, 0);          /* bob signs alice's output */
    txset_add_tx(&s, &t);
    offer(&s, MXD_ACCEPT_INVALID, "spending an output of another owner is refused");
    txset_free(&s); mxd_free_transaction(&t);

    /* D11. An output is never created on top of an existing unspent output. */
    build_transfer(&t, &alice, u2, bob.addr, 500, 500, 0);
    mxd_utxo_t squat;
    memset(&squat, 0, sizeof(squat));
    memcpy(squat.tx_hash, t.tx_hash, 64);
    squat.output_index = 1;
    memcpy(squat.owner_key, bob.addr, 32);
    squat.amount = 42;
    squat.required_signatures = 1;
    CHECK(mxd_add_utxo(&squat) == 0, "an unspent output already sits under the key");
    txset_add_tx(&s, &t);
    offer(&s, MXD_ACCEPT_INVALID, "a transaction whose output would overwrite an unspent output is refused");
    CHECK(mxd_remove_utxo(t.tx_hash, 1) == 0, "remove it again");
    txset_free(&s); mxd_free_transaction(&t);

    /* D12. Supply: the tip and any unassigned remainder leave it. */
    uint64_t supply_before = tip_supply();
    build_transfer(&t, &alice, u2, bob.addr, 900, 0, 60);        /* 1000 in, 900 out, 60 tip, 40 unassigned */
    txset_add_tx(&s, &t);
    offer(&s, MXD_ACCEPT_STORED, "a transfer with a tip and a remainder is accepted");
    CHECK(tip_supply() == supply_before - 100, "the supply fell by everything the inputs carried beyond the outputs");
    txset_free(&s); mxd_free_transaction(&t);

    /* D13. Transactions are validated in block order: a later one may spend
     * what an earlier one of the same block created, never the reverse. */
    build_transfer(&t, &alice, u3, bob.addr, 300, 700, 0);
    CHECK(mxd_create_transaction(&t2) == 0, "create tx");
    CHECK(mxd_add_tx_input(&t2, t.tx_hash, 1, MXD_SIGALG_ED25519, alice.pub, 32) == 0, "spend the change of the first");
    t2.inputs[0].amount = 0;
    CHECK(mxd_add_tx_output(&t2, bob.addr, 700) == 0, "add output");
    t2.timestamp = 1700000100ULL;
    resign(&t2, &alice);
    txset_add_tx(&s, &t2); txset_add_tx(&s, &t);
    offer(&s, MXD_ACCEPT_INVALID, "spending an output before the transaction that creates it is refused");
    txset_free(&s);
    txset_add_tx(&s, &t); txset_add_tx(&s, &t2);
    offer(&s, MXD_ACCEPT_STORED, "spending it after, in the same block, is accepted");
    CHECK(!unspent(t.tx_hash, 1) && unspent(t2.tx_hash, 0), "the chained spend was applied");
    txset_free(&s); mxd_free_transaction(&t); mxd_free_transaction(&t2);

    /* D14. BRIDGE_BURN spent outputs without a signature over the spend. */
    mxd_transaction_v3_t burn;
    uint8_t sender20[20], dest20[20];
    memset(sender20, 1, 20); memset(dest20, 2, 20);
    CHECK(mxd_create_bridge_burn_tx(&burn, sender20, 500, g_contract, 97, dest20) == 0, "create burn");
    burn.input_count = 1;
    burn.inputs = calloc(1, sizeof(mxd_tx_input_t));
    memcpy(burn.inputs[0].prev_tx_hash, victim, 64);
    burn.inputs[0].algo_id = MXD_SIGALG_ED25519;
    burn.inputs[0].public_key_length = 32;
    burn.inputs[0].public_key = malloc(32);
    memcpy(burn.inputs[0].public_key, bob.pub, 32);        /* a revealed public key is all it took */
    burn.timestamp = 1700000200ULL;
    CHECK(mxd_calculate_tx_hash_v3(&burn, burn.tx_hash) == 0, "burn identifier");
    txset_add_v3(&s, &burn);
    offer(&s, MXD_ACCEPT_INVALID, "a BRIDGE_BURN is refused");
    CHECK(unspent(victim, 0), "the output it named is intact");
    txset_free(&s); mxd_free_transaction_v3(&burn);

    /* D15. A bridge mint: the only creation of coins. Its mark exists only if
     * its block is part of the chain. */
    mxd_transaction_v3_t mint;
    mint_spec_t m;
    mint_spec_default(&m, 0x31, bob.addr, 2500);
    build_mint(&mint, &m);
    build_transfer(&t, &alice, ghost, bob.addr, 10, 0, 0);
    txset_add_v3(&s, &mint); txset_add_tx(&s, &t);
    offer(&s, MXD_ACCEPT_INVALID, "a block with a valid mint followed by an invalid transaction is refused whole");
    CHECK(!mint_marked(m.source_tx), "and leaves no mark for the mint");
    txset_free(&s); mxd_free_transaction(&t);

    supply_before = tip_supply();
    uint64_t bob_before = mxd_get_balance(bob.addr);
    txset_add_v3(&s, &mint);
    offer(&s, MXD_ACCEPT_STORED, "an attested mint is accepted");
    CHECK(mint_marked(m.source_tx), "its source transaction is marked");
    CHECK(unspent(mint.tx_hash, 0) && mxd_get_balance(bob.addr) == bob_before + 2500, "the recipient holds the minted output");
    CHECK(tip_supply() == supply_before + 2500, "the supply grew by the minted amount");
    offer(&s, MXD_ACCEPT_INVALID, "the same mint in a later block is refused");
    txset_free(&s);

    mxd_transaction_v3_t twice_a, twice_b;
    mint_spec_default(&m, 0x32, bob.addr, 10);
    build_mint(&twice_a, &m);
    m.first_signer = 1;                                     /* same deposit, another subset of oracles */
    build_mint(&twice_b, &m);
    CHECK(memcmp(twice_a.tx_hash, twice_b.tx_hash, 64) != 0, "two attestations of one deposit are two transactions");
    txset_add_v3(&s, &twice_a); txset_add_v3(&s, &twice_b);
    offer(&s, MXD_ACCEPT_INVALID, "one deposit minted twice inside a block is refused");
    txset_free(&s);

    mxd_transaction_v3_t weak;
    mint_spec_default(&m, 0x33, bob.addr, 10);
    m.signers = 2;
    build_mint(&weak, &m);
    txset_add_v3(&s, &weak);
    offer(&s, MXD_ACCEPT_INVALID, "a mint below the oracle threshold is refused");
    txset_free(&s);

    mxd_transaction_v3_t retagged;
    mint_spec_default(&m, 0x34, bob.addr, 10);
    build_mint(&retagged, &m);
    memset(retagged.tx_hash, 0x44, 64);
    txset_add_v3(&s, &retagged);
    offer(&s, MXD_ACCEPT_INVALID, "a mint whose tx_hash field is not the hash of its content is refused");
    txset_free(&s);
    mxd_free_transaction_v3(&mint); mxd_free_transaction_v3(&twice_a); mxd_free_transaction_v3(&twice_b);
    mxd_free_transaction_v3(&weak); mxd_free_transaction_v3(&retagged);

    /* D16. Every way in runs the same validation. */
    {
        mxd_block_t tip, bad, good;
        load_tip(&tip);
        build_transfer(&t, &alice, ghost, bob.addr, 10, 0, 0);
        txset_add_tx(&s, &t);
        block_on(&bad, &tip, &s, 0);
        txset_free(&s); mxd_free_transaction(&t);
        uint8_t before[64], after[64];
        db_digest(before);
        CHECK(mxd_store_block(&bad) != 0, "store path: a block with an invalid transaction is refused");
        uint8_t *wire = NULL; size_t wire_len = 0;
        CHECK(mxd_serialize_block_for_network(&bad, &wire, &wire_len) == 0, "serialize");
        mxd_handle_blocks_response(wire, wire_len, 0);
        free(wire);
        db_digest(after);
        CHECK(memcmp(before, after, 64) == 0 && chain_count() == tip.height + 1,
              "unsolicited path: refused, and the database is unchanged");

        build_transfer(&t, &alice, u4, bob.addr, 1000, 0, 0);
        txset_add_tx(&s, &t);
        block_on(&good, &tip, &s, 0);
        wire = NULL; wire_len = 0;
        CHECK(mxd_serialize_block_for_network(&good, &wire, &wire_len) == 0, "serialize");
        mxd_handle_blocks_response(wire, wire_len, 0);
        free(wire);
        CHECK(chain_count() == tip.height + 2 && !unspent(u4, 0) && unspent(t.tx_hash, 0),
              "unsolicited path: a valid block is applied");
        txset_free(&s); mxd_free_transaction(&t);
        mxd_free_block(&tip); mxd_free_block(&bad); mxd_free_block(&good);
    }

    /* D17. Duplicates, blocks ahead, and other blocks at an occupied height. */
    {
        mxd_block_t parent, tip, again, rival, ahead, child_of_rival;
        uint32_t c = chain_count();
        memset(&parent, 0, sizeof(parent));
        CHECK(mxd_retrieve_block_by_height(c - 2, &parent) == 0, "parent of the tip");
        load_tip(&tip);

        memset(&again, 0, sizeof(again));
        CHECK(mxd_retrieve_block_by_height(c - 1, &again) == 0, "the tip again");
        CHECK(mxd_accept_block(&again, NULL) == MXD_ACCEPT_DUPLICATE, "the block of the chain is a duplicate");

        /* More signatures on the block of the chain refresh its record. */
        const validator_t *next = NULL;
        for (int i = 0; i < NV && !next; i++) {
            if (mxd_signing_rank(&again, V[i].addr) == 0) next = &V[i];
        }
        CHECK(next != NULL, "a rank-0 signer exists");
        uint64_t supply = again.total_supply;
        sign_next(&again, next, T0 + again.height + 1);
        again.total_supply = 0;                       /* whatever the sender wrote does not matter */
        CHECK(mxd_accept_block(&again, NULL) == MXD_ACCEPT_DUPLICATE, "the same block with one more signature");
        mxd_block_t stored;
        memset(&stored, 0, sizeof(stored));
        CHECK(mxd_retrieve_block_by_height(c - 1, &stored) == 0 && stored.validation_count == 2, "its record now has two signatures");
        CHECK(stored.total_supply == supply, "and keeps the supply this node computed");
        mxd_free_block(&stored);

        /* A fallback's block at the height of the tip: authentic, kept by hash. */
        build_transfer(&t, &alice, u5, bob.addr, 1000, 0, 0);
        txset_add_tx(&s, &t);
        block_on(&rival, &parent, &s, 1);
        CHECK(mxd_accept_block(&rival, NULL) == MXD_ACCEPT_ALTERNATE, "another authentic block at an occupied height is kept as an alternate");
        CHECK(chain_count() == c && mxd_block_is_canonical(&rival) == 0 && unspent(u5, 0), "the chain and the state did not move");
        memset(&stored, 0, sizeof(stored));
        CHECK(mxd_retrieve_block_by_hash(rival.block_hash, &stored) == 0, "it is kept under its hash");
        mxd_free_block(&stored);
        txset_free(&s); mxd_free_transaction(&t);

        /* A block that builds on the alternate belongs to a branch whose
         * first block has fewer signatures than ours: it is kept, the chain
         * and the state stay as they are. */
        uint8_t state_before[64], state_after[64];
        block_on(&child_of_rival, &rival, NULL, 0);
        state_digest(state_before);
        CHECK(mxd_accept_block(&child_of_rival, NULL) == MXD_ACCEPT_ALTERNATE, "a block on a branch that loses the fork choice is kept as an alternate");
        state_digest(state_after);
        CHECK(memcmp(state_before, state_after, 64) == 0 && chain_count() == c && unspent(u5, 0), "and the chain state does not move");

        /* A block two heights ahead. */
        block_on(&ahead, &tip, NULL, 0);
        ahead.height += 1;
        seal(&ahead);
        CHECK(mxd_accept_block(&ahead, NULL) == MXD_ACCEPT_DEFERRED, "a block ahead of the tip is left to sync");

        mxd_free_block(&parent); mxd_free_block(&tip); mxd_free_block(&again); mxd_free_block(&rival);
        mxd_free_block(&ahead); mxd_free_block(&child_of_rival);
    }

    mxd_close_blockchain_db();
}

/* ------------------------------------------------------------------------- */
static void offer_mint(const mint_spec_t *m, int expected, const char *what) {
    txset_t s; memset(&s, 0, sizeof(s));
    mxd_transaction_v3_t mint;
    build_mint(&mint, m);
    txset_add_v3(&s, &mint);
    offer(&s, expected, what);
    txset_free(&s);
    mxd_free_transaction_v3(&mint);
}

static void test_bridge_rules(void) {
    SECTION("E: the bridge rules are consensus rules");
    CHECK(mxd_init_blockchain_db(DB_PATH "_e") == 0, "init DB");
    CHECK(mxd_init_transaction_validation() == 0, "init validation");
    make_validators();
    make_wallet(&alice);
    make_wallet(&bob);
    make_oracles();
    uint8_t gen[64];
    store_genesis_state(gen, 1, 1);

    txset_t s; memset(&s, 0, sizeof(s));
    mint_spec_t m;
    mxd_transaction_v3_t mint;

    /* E0. Per-network parameters. */
    CHECK(mxd_bridge_source_chain_allowed(MXD_NETWORK_MAINNET, 56) == 1, "mainnet mints come from BSC mainnet");
    CHECK(mxd_bridge_source_chain_allowed(MXD_NETWORK_MAINNET, 97) == 0, "a BSC testnet attestation is not mintable on mainnet");
    CHECK(mxd_bridge_source_chain_allowed(MXD_NETWORK_TESTNET, 97) == 1 &&
          mxd_bridge_source_chain_allowed(MXD_NETWORK_TESTNET, 56) == 0, "testnet mints come from BSC testnet only");
    CHECK(mxd_bridge_source_chain_allowed(MXD_NETWORK_DEVNET, 56) == 1 &&
          mxd_bridge_source_chain_allowed(MXD_NETWORK_DEVNET, 97) == 1 &&
          mxd_bridge_source_chain_allowed(MXD_NETWORK_DEVNET, 1) == 0, "devnet accepts either BSC chain and nothing else");
    mxd_bridge_limits_t ml = mxd_get_bridge_limits(MXD_NETWORK_MAINNET, 60);
    CHECK(ml.max_per_mint == 100000ULL * 100000000ULL && ml.max_per_day == 100000ULL * 100000000ULL,
          "mainnet caps: 100,000 MXD per mint and per day");
    CHECK(ml.max_total_supply == (uint64_t)INT64_MAX, "mainnet total supply cap");
    mxd_bridge_limits_t tl = mxd_get_bridge_limits(MXD_NETWORK_TESTNET, 40000);
    CHECK(tl.max_per_mint == 0 && tl.max_per_day == 0 && tl.max_total_supply == (uint64_t)INT64_MAX, "testnet: no per-mint or per-day cap");

    /* E1. An honest mint. Nothing but the chain put the oracle set and the
     * contract authorization in this database: genesis carries the admin
     * transactions and the state was derived from them before this block. */
    mint_spec_default(&m, 0x51, bob.addr, 500);
    offer_mint(&m, MXD_ACCEPT_STORED, "a mint attested for this chain through the authorized contract is accepted");
    CHECK(tip_supply() == GENESIS_SUPPLY + 500, "the supply is the chain's plus the mint");
    offer_mint(&m, MXD_ACCEPT_INVALID, "the same deposit again is refused");

    /* E2. Source chain. */
    mint_spec_default(&m, 0x52, bob.addr, 500);
    m.source_chain = 1;
    offer_mint(&m, MXD_ACCEPT_INVALID, "a mint from a chain that is not the source chain of this network is refused");

    /* E3. The attestation names this MXD chain. */
    mint_spec_default(&m, 0x53, bob.addr, 500);
    memset(m.mxd_chain_id, 0, 32);
    offer_mint(&m, MXD_ACCEPT_INVALID, "a mint attested with a zeroed mxd_chain_id is refused, valid signatures or not");
    memset(m.mxd_chain_id, 0xA5, 32);
    offer_mint(&m, MXD_ACCEPT_INVALID, "a mint attested for another MXD chain is refused");

    /* E4. Authorized contract, as chain state. */
    mint_spec_default(&m, 0x54, bob.addr, 500);
    memset(m.contract, 0xCD, 64);
    offer_mint(&m, MXD_ACCEPT_INVALID, "a mint through a contract that was never authorized on chain is refused");

    /* What an admin transaction does to a v12 chain is said in the log of
     * every node when its block becomes part of the chain, and a node that
     * restarts past the activation height says what the chain authorizes
     * (E12). The contract of these tests is 64 bytes of 0xBC. */
    char said_contract[160], want[320];
    memset(said_contract, 0, sizeof(said_contract));
    for (int i = 0; i < 64; i++) memcpy(said_contract + 2 * i, "bc", 2);
    char *said = NULL;
    mxd_v12_state_report_t rep;

    log_capture_begin();
    txset_add_admin(&s, MXD_TX_TYPE_ADMIN_REVOKE_BRIDGE, 3, g_contract, 0, 0, 0, 0, 3);
    offer(&s, MXD_ACCEPT_STORED, "a REVOKE_BRIDGE signed by the oracle set is accepted");
    txset_free(&s);
    said = log_capture_end();
    snprintf(want, sizeof(want), "Block h=%u: Bridge contract REVOKED via admin tx (nonce=3): %s", chain_count() - 1, said_contract);
    CHECK(strstr(said, want) != NULL, "E12: the node says that the block revoked the contract, and which");
    free(said);
    log_capture_begin();
    CHECK(mxd_v12_rebuild_derived_state(0, &rep) == 0, "E12: the start-up report past the activation height");
    said = log_capture_end();
    CHECK(rep.height == chain_count() - 1 && rep.authorized_contracts == 0,
          "E12: after the revocation the report counts no authorized contract");
    CHECK(strstr(said, "No bridge contract is authorized on chain") != NULL &&
          strstr(said, "Bridge contract authorized on chain:") == NULL, "E12: and the log says there is none");
    free(said);
    mint_spec_default(&m, 0x54, bob.addr, 500);
    offer_mint(&m, MXD_ACCEPT_INVALID, "after the revocation a mint through that contract is refused by every node");

    build_mint(&mint, &m);
    txset_add_v3(&s, &mint);
    txset_add_admin(&s, MXD_TX_TYPE_ADMIN_AUTHORIZE_BRIDGE, 4, g_contract, 0, 0, 0, 0, 3);
    log_capture_begin();
    offer(&s, MXD_ACCEPT_INVALID, "a mint placed before the authorization of its contract in the same block is refused");
    said = log_capture_end();
    CHECK(strstr(said, "via admin tx") == NULL, "E12: a refused block says nothing of the admin transaction it carried");
    free(said);
    txset_free(&s);
    txset_add_admin(&s, MXD_TX_TYPE_ADMIN_AUTHORIZE_BRIDGE, 4, g_contract, 0, 0, 0, 0, 3);
    txset_add_v3(&s, &mint);
    log_capture_begin();
    offer(&s, MXD_ACCEPT_STORED, "placed after it, in the same block, it is accepted");
    said = log_capture_end();
    snprintf(want, sizeof(want), "Block h=%u: Bridge contract AUTHORIZED via admin tx (nonce=4): %s", chain_count() - 1, said_contract);
    CHECK(strstr(said, want) != NULL, "E12: the node says that the block authorized the contract, and which");
    free(said);
    txset_free(&s);
    mxd_free_transaction_v3(&mint);

    /* E5. An admin transaction authorizes once. */
    txset_add_admin(&s, MXD_TX_TYPE_ADMIN_REVOKE_BRIDGE, 3, g_contract, 0, 0, 0, 0, 3);
    log_capture_begin();
    offer(&s, MXD_ACCEPT_INVALID, "an admin transaction included a second time is refused (its nonce is spent)");
    said = log_capture_end();
    CHECK(strstr(said, "via admin tx") == NULL, "E12: the refused repetition is not reported as a revocation");
    free(said);
    txset_free(&s);
    txset_add_admin(&s, MXD_TX_TYPE_ADMIN_AUTHORIZE_BRIDGE, 2, g_contract, 0, 0, 0, 0, 3);
    offer(&s, MXD_ACCEPT_INVALID, "so is one that sits in a pre-v12 block of this chain");
    txset_free(&s);
    txset_add_admin(&s, MXD_TX_TYPE_ADMIN_REVOKE_BRIDGE, 9, g_contract, 0, 0, 0, 0, 2);
    offer(&s, MXD_ACCEPT_INVALID, "an admin transaction with two oracle signatures is refused");
    txset_free(&s);
    CHECK(mxd_get_balance(bob.addr) == 1000, "none of the refused blocks changed a balance");

    /* E6. The oracle set is the one the chain records, read through the
     * view: a rotation takes effect for the next transaction, even inside
     * the same block. */
    txset_add_admin(&s, MXD_TX_TYPE_ADMIN_UPDATE_ORACLE_SET, 5, NULL, 2, 3, 2, 0, 3);     /* now oracles 2,3,4, threshold 2 */
    log_capture_begin();
    offer(&s, MXD_ACCEPT_STORED, "an UPDATE_ORACLE_SET signed by the current set is accepted");
    said = log_capture_end();
    txset_free(&s);
    snprintf(want, sizeof(want), "Block h=%u: Oracle set UPDATED via admin tx (count=3, threshold=2, nonce=5)", chain_count() - 1);
    CHECK(strstr(said, want) != NULL, "E12: the node says that the block replaced the oracle set, with its size and threshold");
    free(said);
    /* A restart here: the report is read from the state the v12 blocks left,
     * not from the genesis of this chain, whose set had five keys. */
    {
        uint8_t before[64], after[64];
        db_digest(before);
        log_capture_begin();
        CHECK(mxd_v12_rebuild_derived_state(0, &rep) == 0, "E12: the start-up report after a rotation");
        said = log_capture_end();
        db_digest(after);
        CHECK(memcmp(before, after, 64) == 0, "E12: the report writes nothing");
        CHECK(rep.height == chain_count() - 1 && rep.authorized_contracts == 1 &&
              rep.oracle_keys == 3 && rep.oracle_threshold == 2,
              "E12: it counts the contract authorized again and the set in force: three keys, two attestations");
        snprintf(want, sizeof(want), "Chain-derived state at h=%u is kept by the v12 rules and is not recomputed (1 authorized contract(s), oracle set recorded)",
                 chain_count() - 1);
        CHECK(strstr(said, want) != NULL, "E12: the log says the state is kept by the v12 rules");
        snprintf(want, sizeof(want), "Bridge contract authorized on chain: %s", said_contract);
        CHECK(strstr(said, want) != NULL, "E12: it names the contract");
        CHECK(strstr(said, "Oracle set recorded on chain: 3 key(s), a mint needs 2 attestation(s)") != NULL,
              "E12: and the oracle set, as a start-up below the activation height does");
        CHECK(strstr(said, "No oracle set") == NULL && strstr(said, "No bridge contract") == NULL, "E12: with no warning");
        free(said);
        /* Asked to enforce, there is nothing to do past the activation
         * height, and nothing is said. */
        log_capture_begin();
        CHECK(mxd_v12_rebuild_derived_state(1, &rep) == 0, "E12: enforcing past the activation height is a no-op");
        said = log_capture_end();
        db_digest(after);
        CHECK(said[0] == '\0' && memcmp(before, after, 64) == 0, "E12: it writes nothing and logs nothing");
        free(said);
    }
    mint_spec_default(&m, 0x56, bob.addr, 10);
    offer_mint(&m, MXD_ACCEPT_INVALID, "a mint attested by the previous set is refused");
    m.first_signer = 2; m.signers = 2;
    offer_mint(&m, MXD_ACCEPT_STORED, "a mint attested by the new set at its threshold is accepted");
    txset_add_admin(&s, MXD_TX_TYPE_ADMIN_UPDATE_ORACLE_SET, 6, NULL, 0, NO, 3, 0, 3);
    offer(&s, MXD_ACCEPT_INVALID, "an admin transaction signed by oracles that are no longer in the set is refused");
    txset_free(&s);
    txset_add_admin(&s, MXD_TX_TYPE_ADMIN_UPDATE_ORACLE_SET, 6, NULL, 0, NO, 3, 2, 3);     /* back to 0..4, threshold 3 */
    mint_spec_default(&m, 0x57, bob.addr, 10);
    build_mint(&mint, &m);                                                               /* signed by 0,1,2 */
    txset_add_v3(&s, &mint);
    offer(&s, MXD_ACCEPT_STORED, "a rotation and a mint attested by the set it installs are accepted in one block");
    txset_free(&s);
    mxd_free_transaction_v3(&mint);

    /* E7. Caps. */
    mxd_set_devnet_bridge_limits(1000, 1500);
    g_next_block_gap = 3 * 86400;                           /* a fresh UTC day */
    mint_spec_default(&m, 0x60, bob.addr, 1001);
    offer_mint(&m, MXD_ACCEPT_INVALID, "a mint above the per-mint cap is refused");
    mint_spec_default(&m, 0x61, bob.addr, 1000);
    offer_mint(&m, MXD_ACCEPT_STORED, "a mint at the per-mint cap is accepted");
    g_next_block_gap = 1;                                   /* same day */
    mint_spec_default(&m, 0x62, bob.addr, 600);
    offer_mint(&m, MXD_ACCEPT_INVALID, "a mint that takes the day over the per-day cap is refused");
    mint_spec_default(&m, 0x63, bob.addr, 500);
    offer_mint(&m, MXD_ACCEPT_STORED, "a mint that takes the day exactly to the cap is accepted");
    mint_spec_default(&m, 0x64, bob.addr, 1);
    offer_mint(&m, MXD_ACCEPT_INVALID, "nothing more is minted that day");
    g_next_block_gap = 86400;                               /* the next day */
    mint_spec_default(&m, 0x64, bob.addr, 1000);
    offer_mint(&m, MXD_ACCEPT_STORED, "the next UTC day starts a new allowance");
    g_next_block_gap = 1;
    mxd_set_devnet_bridge_limits(0, 0);
    mint_spec_default(&m, 0x65, bob.addr, (uint64_t)INT64_MAX);
    offer_mint(&m, MXD_ACCEPT_INVALID, "a mint that would take the total supply over its cap is refused");

    /* E8. Time does not run backwards along the chain. */
    {
        mxd_block_t tip, b;
        load_tip(&tip);
        block_on(&b, &tip, NULL, 0);
        b.timestamp = tip.timestamp - 1;
        seal(&b);
        b.validation_count = 0;
        sign_next(&b, proposer_after(&tip, 0), T0 + b.height);
        CHECK(mxd_accept_block(&b, NULL) == MXD_ACCEPT_INVALID, "a block whose timestamp is earlier than its parent's is refused");
        b.timestamp = tip.timestamp;
        seal(&b);
        b.validation_count = 0;
        sign_next(&b, proposer_after(&tip, 0), T0 + b.height);
        CHECK(mxd_accept_block(&b, NULL) == MXD_ACCEPT_STORED, "a block with its parent's timestamp is accepted");
        mxd_free_block(&tip); mxd_free_block(&b);
    }

    /* E9. The proposer prunes what would invalidate its block. */
    {
        uint8_t u[64], ghost[64];
        fund(&alice, 1000, u);
        memset(ghost, 0xEE, 64);
        mxd_transaction_t good, bad;
        build_transfer(&good, &alice, u, bob.addr, 1000, 0, 0);
        build_transfer(&bad, &alice, ghost, bob.addr, 10, 0, 0);
        mxd_transaction_v3_t replay, fresh;
        mint_spec_default(&m, 0x51, bob.addr, 500);          /* minted in E1 */
        build_mint(&replay, &m);
        mint_spec_default(&m, 0x70, bob.addr, 25);
        build_mint(&fresh, &m);
        txset_add_v3(&s, &replay);
        txset_add_tx(&s, &good);
        txset_add_tx(&s, &bad);
        txset_add_v3(&s, &fresh);

        mxd_block_t tip, b;
        load_tip(&tip);
        const validator_t *proposer = proposer_after(&tip, 0);
        new_block(&b, tip.block_hash, tip.height + 1, MXD_PROTOCOL_VERSION_12, proposer->addr);
        b.timestamp = tip.timestamp + 1;
        for (uint32_t i = 0; i < s.n; i++) CHECK(mxd_add_transaction(&b, s.data[i], s.len[i]) == 0, "add entry");
        uint8_t before[64], after[64];
        db_digest(before);
        CHECK(mxd_v12_prune_block(&b) == 2, "the already-minted deposit and the transfer without funds are dropped");
        db_digest(after);
        CHECK(memcmp(before, after, 64) == 0, "pruning writes nothing");
        CHECK(b.transaction_count == 2, "the two valid transactions stay, in order");
        set_scores(&b, 0, NV);
        seal(&b);
        sign_next(&b, proposer, T0 + b.height);
        CHECK(mxd_accept_block(&b, NULL) == MXD_ACCEPT_STORED, "the pruned block is accepted");
        CHECK(!unspent(u, 0) && mint_marked(m.source_tx), "and both of its transactions were applied");
        txset_free(&s);
        mxd_free_transaction(&good); mxd_free_transaction(&bad);
        mxd_free_transaction_v3(&replay); mxd_free_transaction_v3(&fresh);
        mxd_free_block(&tip); mxd_free_block(&b);
    }
    /* E9b. The submission route judges a mint with the block rules, on a
     * scratch view: what the next block would refuse is refused there, and
     * nothing is written either way. */
    {
        mxd_transaction_v3_t fresh, replayed;
        mint_spec_default(&m, 0x71, bob.addr, 30);
        build_mint(&fresh, &m);
        mint_spec_default(&m, 0x51, bob.addr, 500);          /* minted in E1 */
        build_mint(&replayed, &m);
        uint8_t before[64], after[64];
        db_digest(before);
        CHECK(mxd_v12_check_pending_mint(&fresh) == 0, "a mint the next block would accept passes the submission check");
        CHECK(mxd_v12_check_pending_mint(&replayed) != 0, "a deposit already minted is refused on submission");
        mxd_set_devnet_bridge_limits(20, 0);
        CHECK(mxd_v12_check_pending_mint(&fresh) != 0, "a mint above the per-mint cap is refused on submission");
        mxd_set_devnet_bridge_limits(0, 0);
        db_digest(after);
        CHECK(memcmp(before, after, 64) == 0, "the submission check writes nothing");
        mxd_free_transaction_v3(&fresh); mxd_free_transaction_v3(&replayed);
    }
    mxd_close_blockchain_db();

    /* E10. Without an oracle set on chain there is nothing to attest against,
     * whatever the node configuration says; without an authorized contract
     * there is nothing to mint through. */
    CHECK(mxd_init_blockchain_db(DB_PATH "_f") == 0, "init DB");
    store_genesis_state(gen, 0, 1);
    CHECK(mxd_v12_rebuild_derived_state(1, NULL) == 0, "derive the state from the chain");
    mint_spec_default(&m, 0x58, bob.addr, 10);
    offer_mint(&m, MXD_ACCEPT_INVALID, "a mint is refused while the chain records no oracle set");
    mxd_close_blockchain_db();

    CHECK(mxd_init_blockchain_db(DB_PATH "_g") == 0, "init DB");
    store_genesis_state(gen, 1, 0);
    CHECK(mxd_v12_rebuild_derived_state(1, NULL) == 0, "derive the state from the chain");
    mint_spec_default(&m, 0x59, bob.addr, 10);
    offer_mint(&m, MXD_ACCEPT_INVALID, "a mint is refused while the chain authorizes no contract");
    mxd_close_blockchain_db();
}

/* ------------------------------------------------------------------------- */
static void store_legacy(mxd_block_t *b, const uint8_t prev[64], uint32_t height, const txset_t *txs) {
    new_block(b, prev, height, mxd_get_required_protocol_version(height, mxd_get_network_type()), V[0].addr);
    b->timestamp = 1700000000ULL + height;
    for (uint32_t i = 0; txs && i < txs->n; i++) {
        CHECK(mxd_add_transaction(b, txs->data[i], txs->len[i]) == 0, "add entry");
    }
    set_scores(b, 0, NV);
    seal(b);
    CHECK(mxd_test_store_block_unconditional(b) == 0, "store pre-v12 block");
}

static void test_derived_state_rebuild(void) {
    SECTION("E11: the state the v12 rules read is rebuilt from the pre-v12 chain before the first v12 block");
    mxd_set_devnet_v12_activation_height(3);
    CHECK(mxd_init_blockchain_db(DB_PATH "_r") == 0, "init DB");
    make_validators();
    make_oracles();
    make_wallet(&alice);
    make_wallet(&bob);

    /* A pre-v12 chain of three blocks carrying two mints, the oracle set, the
     * contract authorization and a transfer with a tip. */
    txset_t s; memset(&s, 0, sizeof(s));
    mint_spec_t ma, mb, mc;
    mxd_transaction_v3_t mint;
    mxd_block_t g, b1, b2;
    uint8_t zero[64] = {0};

    genesis_state(&s, 1, 1);
    store_legacy(&g, zero, 0, &s);
    txset_free(&s);

    mint_spec_default(&ma, 0x61, bob.addr, 700);
    build_mint(&mint, &ma);
    txset_add_v3(&s, &mint);
    mxd_free_transaction_v3(&mint);
    store_legacy(&b1, g.block_hash, 1, &s);
    txset_free(&s);

    mint_spec_default(&mb, 0x62, bob.addr, 300);
    build_mint(&mint, &mb);
    txset_add_v3(&s, &mint);
    mxd_free_transaction_v3(&mint);
    uint8_t some[64]; memset(some, 0x33, 64);
    mxd_transaction_t tipped;
    build_transfer(&tipped, &alice, some, bob.addr, 100, 0, 40);
    txset_add_tx(&s, &tipped);
    mxd_free_transaction(&tipped);
    store_legacy(&b2, b1.block_hash, 2, &s);
    txset_free(&s);
    CHECK(chain_count() == 3, "three pre-v12 blocks");

    /* The database as the pre-v12 paths could have left it: one mark present,
     * one missing, one for a mint that is not on the chain; a contract
     * authorized by hand and the chain's one missing; no oracle set; no nonce
     * marks; the supply of the tip recorded as zero. */
    uint8_t key[76];
    memcpy(key, "bridge_tx:", 10); memcpy(key + 10, ma.source_tx, 32);
    state_put(key, 42, (const uint8_t *)"x", 1);
    uint8_t stale_source[32]; memset(stale_source, 0x6F, 32);
    memcpy(key + 10, stale_source, 32);
    state_put(key, 42, (const uint8_t *)"x", 1);
    uint8_t local_contract[64]; memset(local_contract, 0xDD, 64);
    memcpy(key, "bridge_auth:", 12); memcpy(key + 12, local_contract, 64);
    state_put(key, 76, (const uint8_t *)"1", 1);

    /* Report only. */
    uint8_t before[64], after[64];
    db_digest(before);
    mxd_v12_state_report_t rep;
    CHECK(mxd_v12_rebuild_derived_state(0, &rep) == 0, "report");
    db_digest(after);
    CHECK(memcmp(before, after, 64) == 0, "reporting writes nothing");
    CHECK(rep.height == 2, "the report is about the pre-v12 tip");
    CHECK(rep.marks_stale == 1 && rep.marks_missing == 1, "one mark not backed by the chain, one mint without its mark");
    CHECK(rep.auth_stale == 1 && rep.auth_missing == 1, "one contract authorized on this node only, the chain's one missing");
    CHECK(rep.nonces_missing == 6 && rep.nonces_stale == 0, "six admin nonce marks missing");
    CHECK(rep.oracle_set_differs == 1, "the oracle set of the chain is not in the database");
    CHECK(rep.supply_differs == 1 && rep.supply == GENESIS_SUPPLY + 700 + 300 - 40, "the supply of the chain");
    CHECK(rep.authorized_contracts == 1 && rep.oracle_keys == NO && rep.oracle_threshold == 3,
          "the report counts what the chain authorizes: its one contract, not the one written by hand, and its oracle set");

    /* The first v12 block triggers the correction by itself: the block is
     * validated against the chain's state, not against what was in the
     * database. A mint through the hand-authorized contract is refused. */
    mint_spec_default(&mc, 0x63, bob.addr, 50);
    memcpy(mc.contract, local_contract, 64);
    {
        mxd_block_t tip, b;
        mxd_transaction_v3_t local_mint;
        build_mint(&local_mint, &mc);
        txset_add_v3(&s, &local_mint);
        load_tip(&tip);
        block_on(&b, &tip, &s, 0);
        CHECK(mxd_accept_block(&b, NULL) == MXD_ACCEPT_INVALID,
              "a mint through a contract authorized on this node only is refused at the first v12 block");
        CHECK(chain_count() == 3, "the tip did not move");
        txset_free(&s);
        mxd_free_transaction_v3(&local_mint);
        mxd_free_block(&tip); mxd_free_block(&b);
    }
    CHECK(mxd_v12_rebuild_derived_state(0, &rep) == 0, "report again");
    CHECK(rep.marks_stale == 0 && rep.marks_missing == 0 && rep.auth_stale == 0 && rep.auth_missing == 0 &&
          rep.nonces_missing == 0 && rep.oracle_set_differs == 0 && rep.supply_differs == 0,
          "the database now matches the chain");
    CHECK(mint_marked(ma.source_tx) && mint_marked(mb.source_tx) && !mint_marked(stale_source), "bridge marks follow the chain");
    CHECK(!state_has(key, 76), "the hand-made authorization is gone");
    CHECK(tip_supply() == GENESIS_SUPPLY + 700 + 300 - 40, "the supply recorded for the tip is the chain's");

    /* Replays of the pre-v12 mints are refused; a new mint is accepted. */
    offer_mint(&ma, MXD_ACCEPT_INVALID, "a mint of a pre-v12 block cannot be minted again");
    offer_mint(&mb, MXD_ACCEPT_INVALID, "nor the one whose mark was missing");
    mint_spec_default(&mc, 0x63, bob.addr, 50);
    offer_mint(&mc, MXD_ACCEPT_STORED, "a new mint through the contract the chain authorizes is accepted");
    CHECK(chain_count() == 4 && tip_supply() == GENESIS_SUPPLY + 700 + 300 - 40 + 50, "first v12 block on top of the pre-v12 chain");

    /* Past the boundary the state is kept exact by the v12 path; the rebuild
     * does nothing. */
    memcpy(key, "bridge_tx:", 10); memcpy(key + 10, stale_source, 32);
    state_put(key, 42, (const uint8_t *)"x", 1);
    CHECK(mxd_v12_rebuild_derived_state(1, &rep) == 0 && mint_marked(stale_source), "no rebuild once the tip is a v12 block");

    mxd_free_block(&g); mxd_free_block(&b1); mxd_free_block(&b2);
    mxd_close_blockchain_db();
    mxd_set_devnet_v12_activation_height(0);
}

static void test_reorganization(void) {
    SECTION("F: a branch replaces the local one only through fork choice and full validation, all or nothing");
    CHECK(mxd_init_blockchain_db(DB_PATH "_h") == 0, "init DB");
    CHECK(mxd_init_transaction_validation() == 0, "init validation");
    CHECK(mxd_init_mempool() == 0, "init mempool");
    make_validators();
    make_wallet(&alice);
    make_wallet(&bob);
    make_oracles();
    uint8_t gen[64];
    store_genesis_state(gen, 1, 1);

    uint8_t u1[64], u2[64], u3[64], u4[64], ghost[64];
    fund(&alice, 1000, u1); fund(&alice, 1000, u2); fund(&alice, 1000, u3); fund(&alice, 1000, u4);
    memset(ghost, 0xEE, 64);

    txset_t s; memset(&s, 0, sizeof(s));
    mxd_transaction_t a, b;
    mxd_block_t g, t1, r;
    load_tip(&g);

    /* F1. A sibling with more signatures replaces the tip, and the state is
     * exactly the one of the winning block: the loser is undone with what it
     * really changed. */
    build_transfer(&a, &alice, u1, bob.addr, 1000, 0, 0);
    txset_add_tx(&s, &a);
    block_signed(&t1, &g, &s, 0, 1);
    txset_free(&s);
    CHECK(mxd_accept_block(&t1, NULL) == MXD_ACCEPT_STORED, "T1 becomes the tip");
    uint8_t state_t1[64];
    state_digest(state_t1);

    build_transfer(&b, &alice, u2, bob.addr, 1000, 0, 0);
    txset_add_tx(&s, &b);
    block_signed(&r, &g, &s, 1, 2);
    txset_free(&s);
    CHECK(mxd_accept_block(&r, NULL) == MXD_ACCEPT_STORED, "a sibling with more signatures wins and becomes the tip");
    CHECK(chain_count() == 2 && mxd_block_is_canonical(&r) == 1 && mxd_block_is_canonical(&t1) == 0, "the chain follows the winner");
    CHECK(unspent(u1, 0) && !unspent(a.tx_hash, 0), "the transaction of the demoted block is undone");
    CHECK(!unspent(u2, 0) && unspent(b.tx_hash, 0), "the transaction of the promoted block is applied");
    CHECK(mxd_get_balance(bob.addr) == 1000, "the recipient holds one payment, not two");
    mxd_block_t probe;
    memset(&probe, 0, sizeof(probe));
    CHECK(mxd_retrieve_block_by_hash(t1.block_hash, &probe) == 0, "the demoted block stays under its hash");
    mxd_free_block(&probe);
    CHECK(mxd_get_mempool_size() == 1, "its transaction is pending again");
    uint8_t state_r[64];
    state_digest(state_r);

    /* And back: T1 gathers more signatures than R. The state is byte for
     * byte the one T1 had left the first time. */
    add_signatures(&t1, &g, 2);
    CHECK(mxd_accept_block(&t1, NULL) == MXD_ACCEPT_STORED, "T1 with more signatures wins back");
    CHECK(mxd_block_is_canonical(&t1) == 1 && same_state(state_t1), "undo and redo are exact");

    /* F2. A candidate that wins the fork choice but carries an invalid
     * transaction is not adopted, and the local chain is untouched. */
    mxd_block_t bad;
    mxd_transaction_t ghost_tx;
    build_transfer(&ghost_tx, &alice, ghost, bob.addr, 10, 0, 0);
    txset_add_tx(&s, &ghost_tx);
    block_signed(&bad, &g, &s, 2, 4);                       /* quorum, more than T1 */
    txset_free(&s); mxd_free_transaction(&ghost_tx);
    CHECK(mxd_accept_block(&bad, NULL) == MXD_ACCEPT_INVALID, "a quorum-signed candidate with an invalid transaction is refused");
    CHECK(mxd_block_is_canonical(&t1) == 1 && chain_count() == 2 && same_state(state_t1), "the local chain and state are unchanged");
    CHECK(mxd_accept_block(&bad, NULL) == MXD_ACCEPT_INVALID, "and it is not evaluated again");
    mxd_free_block(&bad);

    mxd_transaction_v3_t forged;
    mint_spec_t m;
    mint_spec_default(&m, 0x80, alice.addr, 999999);
    m.signers = 1;                                          /* one oracle is not the threshold */
    build_mint(&forged, &m);
    txset_add_v3(&s, &forged);
    block_signed(&bad, &g, &s, 2, 4);
    txset_free(&s); mxd_free_transaction_v3(&forged);
    CHECK(mxd_accept_block(&bad, NULL) == MXD_ACCEPT_INVALID, "a quorum-signed candidate with an unattested mint is refused");
    CHECK(!mint_marked(m.source_tx) && same_state(state_t1), "nothing was minted and nothing was marked");
    mxd_free_block(&bad);

    /* F3. Bridge marks, oracle set and admin nonces follow the chain in both
     * directions. */
    mxd_block_t t2, r2;
    mxd_transaction_v3_t m1, m2, rotate;
    mint_spec_t s1, s2;
    mint_spec_default(&s1, 0x81, bob.addr, 100);
    build_mint(&m1, &s1);
    build_admin(&rotate, MXD_TX_TYPE_ADMIN_UPDATE_ORACLE_SET, 10, NULL, 2, 3, 2, 0, 3);
    txset_add_v3(&s, &m1); txset_add_v3(&s, &rotate);
    block_signed(&t2, &t1, &s, 0, 1);
    txset_free(&s);
    CHECK(mxd_accept_block(&t2, NULL) == MXD_ACCEPT_STORED, "T2: a mint and an oracle-set rotation");
    CHECK(mint_marked(s1.source_tx) && unspent(m1.tx_hash, 0), "the mint of T2 is marked and paid");
    uint8_t state_t2[64];
    state_digest(state_t2);
    size_t queued_before = mxd_pending_bridge_count();

    mint_spec_default(&s2, 0x82, bob.addr, 200);
    build_mint(&m2, &s2);                                   /* attested by oracles 0,1,2: the set before the rotation */
    txset_add_v3(&s, &m2);
    /* R2 also authorizes a second contract. A block that becomes part of the
     * chain through a reorganization says its admin transactions like one
     * that extends it; the rotation of the demoted T2 is not said again. */
    uint8_t second_contract[64];
    memset(second_contract, 0xD7, 64);
    txset_add_admin(&s, MXD_TX_TYPE_ADMIN_AUTHORIZE_BRIDGE, 11, second_contract, 0, 0, 0, 0, 3);
    block_signed(&r2, &t1, &s, 1, 2);
    txset_free(&s);
    log_capture_begin();
    CHECK(mxd_accept_block(&r2, NULL) == MXD_ACCEPT_STORED, "R2 wins over T2");
    {
        char *said = log_capture_end();
        char want[320], hex[160];
        memset(hex, 0, sizeof(hex));
        for (int i = 0; i < 64; i++) memcpy(hex + 2 * i, "d7", 2);
        snprintf(want, sizeof(want), "Block h=%u: Bridge contract AUTHORIZED via admin tx (nonce=11): %s", r2.height, hex);
        CHECK(strstr(said, "Reorganization completed") != NULL && strstr(said, want) != NULL,
              "the block that won through the reorganization says the contract it authorized");
        CHECK(strstr(said, "Oracle set UPDATED") == NULL, "and nothing is said of the rotation that was demoted");
        free(said);
    }
    CHECK(!mint_marked(s1.source_tx) && !unspent(m1.tx_hash, 0), "the mark and the output of the demoted mint are gone");
    CHECK(mint_marked(s2.source_tx) && unspent(m2.tx_hash, 0), "the promoted mint is marked and paid");
    CHECK(mxd_pending_bridge_count() == queued_before + 2, "the demoted mint and the demoted rotation are queued to be proposed again");
    /* The rotation of T2 is undone: the oracle set is the previous one and
     * the nonce of the rotation is unspent, so both the mint and the rotation
     * can be included again on the new branch. */
    txset_add_v3(&s, &m1); txset_add_v3(&s, &rotate);
    offer(&s, MXD_ACCEPT_STORED, "the demoted mint and admin transaction are valid again on the winning branch");
    txset_free(&s);
    CHECK(mint_marked(s1.source_tx) && mint_marked(s2.source_tx), "both deposits are minted exactly once");
    mxd_free_transaction_v3(&m1); mxd_free_transaction_v3(&m2); mxd_free_transaction_v3(&rotate);
    mxd_free_block(&t2); mxd_free_block(&r2);

    /* F4. Ties and multi-block branches. Two siblings with one signature
     * each: the lower hash is the block of the chain, whichever arrives
     * first. */
    mxd_block_t p, x, y;
    load_tip(&p);
    mxd_transaction_t tx3, tx4;
    build_transfer(&tx3, &alice, u3, bob.addr, 1000, 0, 0);
    build_transfer(&tx4, &alice, u4, bob.addr, 1000, 0, 0);
    txset_add_tx(&s, &tx3);
    block_signed(&x, &p, &s, 0, 1);
    txset_free(&s);
    txset_add_tx(&s, &tx4);
    block_signed(&y, &p, &s, 1, 1);
    txset_free(&s);
    mxd_block_t *lo = (memcmp(x.block_hash, y.block_hash, 64) < 0) ? &x : &y;
    mxd_block_t *hi = (lo == &x) ? &y : &x;
    CHECK(mxd_accept_block(hi, NULL) == MXD_ACCEPT_STORED, "the higher-hash sibling arrives first and is the tip");
    CHECK(mxd_accept_block(lo, NULL) == MXD_ACCEPT_STORED, "the lower-hash sibling with the same signatures replaces it");
    CHECK(mxd_accept_block(hi, NULL) == MXD_ACCEPT_ALTERNATE, "offered again, the higher-hash sibling stays an alternate");
    CHECK(mxd_block_is_canonical(lo) == 1, "the lower hash is the block of the chain");
    uint8_t state_lo[64];
    state_digest(state_lo);
    uint32_t count_lo = chain_count();

    /* A child of the alternate makes its branch longer: with the first
     * blocks tied on signatures, the branch validators have built on wins --
     * if every block of it is valid. */
    mxd_block_t child_bad, child_ok;
    build_transfer(&ghost_tx, &alice, ghost, bob.addr, 10, 0, 0);
    txset_add_tx(&s, &ghost_tx);
    block_signed(&child_bad, hi, &s, 0, 1);
    txset_free(&s); mxd_free_transaction(&ghost_tx);
    CHECK(mxd_accept_block(&child_bad, NULL) == MXD_ACCEPT_INVALID, "a longer branch whose last block is invalid is refused whole");
    CHECK(mxd_block_is_canonical(lo) == 1 && chain_count() == count_lo && same_state(state_lo),
          "not even its valid first block was applied");

    block_signed(&child_ok, hi, NULL, 0, 1);
    child_ok.nonce = 77;
    seal(&child_ok);
    child_ok.validation_count = 0;
    sign_next(&child_ok, proposer_after(hi, 0), T0 + child_ok.height);
    CHECK(mxd_accept_block(&child_ok, NULL) == MXD_ACCEPT_STORED, "a longer valid branch is adopted: both of its blocks at once");
    CHECK(chain_count() == count_lo + 1 && mxd_block_is_canonical(hi) == 1 && mxd_block_is_canonical(&child_ok) == 1 &&
          mxd_block_is_canonical(lo) == 0, "the chain is now the other sibling and its child");
    mxd_free_transaction(&tx3); mxd_free_transaction(&tx4);
    mxd_free_block(&child_bad);

    /* F5. Depth. Twelve blocks on top; a sibling of the first of them with
     * more signatures but no quorum would replace more than the cap allows
     * and is not followed; with a quorum it is. */
    mxd_block_t base, first, cur, next;
    load_tip(&base);
    block_signed(&first, &base, NULL, 0, 1);
    CHECK(mxd_accept_block(&first, NULL) == MXD_ACCEPT_STORED, "first block of the long branch");
    cur = first;
    for (int i = 0; i < MXD_MAX_REORG_DEPTH + 1; i++) {
        block_signed(&next, &cur, NULL, 0, 1);
        CHECK(mxd_accept_block(&next, NULL) == MXD_ACCEPT_STORED, "extend the long branch");
        if (i > 0) mxd_free_block(&cur);
        cur = next;
    }
    uint32_t long_count = chain_count();
    CHECK(long_count == base.height + 1 + MXD_MAX_REORG_DEPTH + 2, "twelve blocks above the fork point");

    mxd_block_t deep;
    block_signed(&deep, &base, NULL, 1, 3);                  /* more signatures than `first`, below quorum */
    CHECK(mxd_accept_block(&deep, NULL) == MXD_ACCEPT_ALTERNATE, "a deep candidate without quorum is not followed");
    CHECK(chain_count() == long_count && mxd_block_is_canonical(&first) == 1, "the long chain stands");
    add_signatures(&deep, &base, 1);                         /* 4 of 5: quorum */
    CHECK(mxd_accept_block(&deep, NULL) == MXD_ACCEPT_STORED, "a quorum-certified candidate is followed at any depth");
    CHECK(chain_count() == base.height + 2 && mxd_block_is_canonical(&deep) == 1 && mxd_block_is_canonical(&first) == 0,
          "the chain was cut back to the certified block");

    mxd_free_block(&g); mxd_free_block(&t1); mxd_free_block(&r);
    mxd_free_block(&p); mxd_free_block(&x); mxd_free_block(&y); mxd_free_block(&child_ok);
    mxd_free_block(&base); mxd_free_block(&first); mxd_free_block(&cur); mxd_free_block(&deep);
    mxd_free_transaction(&a); mxd_free_transaction(&b);
    mxd_close_blockchain_db();
}

/* ------------------------------------------------------------------------- */
extern int mxd_apply_block_transactions(const mxd_block_t *block, int64_t *supply_delta);

/* A pre-v12 fork candidate on `parent`: proposed and signed by V[1]. */
static void legacy_candidate(mxd_block_t *b, const mxd_block_t *parent, uint64_t nonce) {
    uint32_t height = parent->height + 1;
    new_block(b, parent->block_hash, height, mxd_get_required_protocol_version(height, mxd_get_network_type()), V[1].addr);
    b->timestamp = parent->timestamp + 1;
    b->nonce = nonce;
    set_scores(b, 0, NV);
    seal(b);
    sign_next(b, &V[1], T0 + height);
}

static void test_history_and_startup(void) {
    SECTION("G: pre-v12 history is pinned by checkpoints and is not reorganized under a v12 chain");
    mxd_set_devnet_v12_activation_height(5);              /* heights 1..4 are pre-v12, 5 and above are v12 */
    CHECK(mxd_init_blockchain_db(DB_PATH "_k") == 0, "init DB");
    CHECK(mxd_init_transaction_validation() == 0, "init validation");
    CHECK(mxd_init_mempool() == 0, "init mempool");
    make_validators();
    make_oracles();
    make_wallet(&alice);
    make_wallet(&bob);

    txset_t s; memset(&s, 0, sizeof(s));
    uint8_t zero[64] = {0};
    mxd_block_t g, b1, b2, b3;
    genesis_state(&s, 1, 1);
    store_legacy(&g, zero, 0, &s);
    txset_free(&s);
    store_legacy(&b1, g.block_hash, 1, NULL);
    store_legacy(&b2, b1.block_hash, 2, NULL);
    store_legacy(&b3, b2.block_hash, 3, NULL);
    CHECK(chain_count() == 4, "pre-v12 chain of four blocks, none of them signed");

    /* G1. A checkpoint admits one block at its height and is the floor of
     * any reorganization. */
    mxd_set_devnet_checkpoint(2, b2.block_hash);
    uint32_t floor_height = 0;
    CHECK(mxd_last_checkpoint_height(MXD_NETWORK_DEVNET, &floor_height) == 1 && floor_height == 2, "last checkpoint");
    CHECK(mxd_checkpoint_allows(MXD_NETWORK_DEVNET, 2, b2.block_hash) == 1, "the checkpointed block is allowed at its height");
    CHECK(mxd_checkpoint_allows(MXD_NETWORK_DEVNET, 2, b1.block_hash) == 0, "no other block is");
    CHECK(mxd_checkpoint_allows(MXD_NETWORK_DEVNET, 3, b1.block_hash) == 1, "heights without a checkpoint are not constrained");
    uint32_t pinned = 9;
    CHECK(mxd_v12_startup_check(&pinned) == 0, "start-up: the database holds the checkpointed chain");
    CHECK(pinned == 1, "and the check says it verified one checkpoint");
    /* A checkpoint the chain has not reached verifies nothing yet: the
     * start-up passes and does not count it. */
    mxd_set_devnet_checkpoint(9, b2.block_hash);
    pinned = 9;
    CHECK(mxd_v12_startup_check(&pinned) == 0 && pinned == 0,
          "a checkpoint above the tip is not counted as verified");
    mxd_set_devnet_checkpoint(2, b2.block_hash);

    mxd_block_t c2, c1, c3;
    legacy_candidate(&c2, &b1, 2);
    CHECK(mxd_store_block(&c2) != 0, "a signed candidate at the checkpointed height is refused");
    legacy_candidate(&c1, &g, 1);
    CHECK(mxd_store_block(&c1) != 0, "a signed candidate that forks below the checkpoint is refused");
    CHECK(chain_count() == 4 && mxd_block_is_canonical(&b1) == 1 && mxd_block_is_canonical(&b2) == 1,
          "the history at and below the checkpoint stands");
    legacy_candidate(&c3, &b2, 3);
    CHECK(mxd_store_block(&c3) == 0 && mxd_block_is_canonical(&c3) == 1 && mxd_block_is_canonical(&b3) == 0,
          "above the checkpoint the pre-v12 fork choice still works");

    /* A database that holds another block at a checkpointed height follows
     * another history: the node does not start. */
    mxd_set_devnet_checkpoint(2, c2.block_hash);
    pinned = 9;
    CHECK(mxd_v12_startup_check(&pinned) == -1 && pinned == 0,
          "start-up refuses a database that is not on the checkpointed chain");
    mxd_set_devnet_checkpoint(2, b2.block_hash);

    /* G2. Once the tip is a v12 block the pre-v12 reorganization does not
     * run at all: it cannot undo a v12 block. */
    mxd_block_t b4, v5, d4;
    store_legacy(&b4, c3.block_hash, 4, NULL);
    block_on(&v5, &b4, NULL, 0);
    CHECK(mxd_accept_block(&v5, NULL) == MXD_ACCEPT_STORED, "the first v12 block on top of the pre-v12 chain");
    CHECK(chain_count() == 6, "six blocks");
    legacy_candidate(&d4, &c3, 4);
    CHECK(mxd_store_block(&d4) != 0, "a signed pre-v12 candidate under a v12 tip is refused");
    CHECK(mxd_rollback_to_height(3) != 0, "the pre-v12 rollback refuses to undo a v12 block");
    CHECK(chain_count() == 6 && mxd_block_is_canonical(&b4) == 1 && mxd_block_is_canonical(&v5) == 1, "the chain is intact");
    mxd_set_devnet_checkpoint(0, NULL);
    mxd_free_block(&g); mxd_free_block(&b1); mxd_free_block(&b2); mxd_free_block(&b3);
    mxd_free_block(&c1); mxd_free_block(&c2); mxd_free_block(&c3);
    mxd_free_block(&b4); mxd_free_block(&v5); mxd_free_block(&d4);
    mxd_close_blockchain_db();

    /* Control: without a checkpoint the same kind of candidate does replace
     * unsigned pre-v12 blocks. The checkpoint is what makes them final. */
    CHECK(mxd_init_blockchain_db(DB_PATH "_k2") == 0, "init DB");
    store_legacy(&g, zero, 0, NULL);
    store_legacy(&b1, g.block_hash, 1, NULL);
    store_legacy(&b2, b1.block_hash, 2, NULL);
    /* A block of the chain offered again at another height. A pre-v12 hash
     * does not cover the height, so its hash still matches and a signature
     * over it verifies; with one signature it would win over the unsigned
     * block of that height. It is not a fork candidate. */
    {
        mxd_block_t moved, still;
        memset(&moved, 0, sizeof(moved));
        memset(&still, 0, sizeof(still));
        uint32_t count_before = chain_count();
        CHECK(mxd_retrieve_block_by_hash(b1.block_hash, &moved) == 0, "a copy of block 1");
        moved.height = 2;
        CHECK(hash_matches(&moved), "(a pre-v12 hash does not cover the height)");
        free(moved.validation_chain);                      /* room for a signature, as new_block gives */
        moved.validation_count = 0;
        moved.validation_capacity = 8;
        moved.validation_chain = calloc(moved.validation_capacity, sizeof(mxd_validator_signature_t));
        CHECK(moved.validation_chain != NULL, "alloc validation chain");
        sign_next(&moved, by_addr(moved.proposer_id), T0 + 2);
        CHECK(mxd_store_block(&moved) != 0, "a block of the chain offered at another height is refused");
        CHECK(chain_count() == count_before && mxd_block_is_canonical(&b2) == 1 &&
              mxd_retrieve_block_by_hash(b1.block_hash, &still) == 0 && still.height == 1,
              "and the chain and the record of that block stand");
        mxd_free_block(&still);
        mxd_free_block(&moved);
    }

    legacy_candidate(&c1, &g, 1);
    CHECK(mxd_store_block(&c1) == 0 && mxd_block_is_canonical(&c1) == 1 && chain_count() == 2,
          "control: without a checkpoint a signed sibling replaces unsigned pre-v12 history");
    mxd_free_block(&g); mxd_free_block(&b1); mxd_free_block(&b2); mxd_free_block(&c1);
    mxd_close_blockchain_db();

    /* G3. A node upgraded after the activation height: it kept building
     * pre-v12 blocks at v12 heights. At start-up they are removed and their
     * effects undone, back to the last block every v12 node shares. */
    mxd_set_devnet_v12_activation_height(UINT32_MAX);     /* the old binary knows no v12 */
    CHECK(mxd_init_blockchain_db(DB_PATH "_m") == 0, "init DB");
    genesis_state(&s, 1, 1);
    store_legacy(&g, zero, 0, &s);
    txset_free(&s);
    store_legacy(&b1, g.block_hash, 1, NULL);
    store_legacy(&b2, b1.block_hash, 2, NULL);
    uint8_t u1[64], u2[64];
    fund(&alice, 1000, u1); fund(&alice, 1000, u2);
    mxd_transaction_t t3, t4;
    mxd_block_t late3, late4;
    int64_t delta = 0;
    build_transfer(&t3, &alice, u1, bob.addr, 1000, 0, 0);
    txset_add_tx(&s, &t3);
    new_block(&late3, b2.block_hash, 3, mxd_get_required_protocol_version(3, mxd_get_network_type()), V[0].addr);
    late3.timestamp = b2.timestamp + 1;
    CHECK(mxd_add_transaction(&late3, s.data[0], s.len[0]) == 0, "add entry");
    set_scores(&late3, 0, NV); seal(&late3);
    CHECK(mxd_apply_block_transactions(&late3, &delta) == 0 && mxd_test_store_block_unconditional(&late3) == 0, "old binary: block 3");
    txset_free(&s);
    build_transfer(&t4, &alice, u2, bob.addr, 1000, 0, 0);
    txset_add_tx(&s, &t4);
    new_block(&late4, late3.block_hash, 4, mxd_get_required_protocol_version(4, mxd_get_network_type()), V[0].addr);
    late4.timestamp = late3.timestamp + 1;
    CHECK(mxd_add_transaction(&late4, s.data[0], s.len[0]) == 0, "add entry");
    set_scores(&late4, 0, NV); seal(&late4);
    CHECK(mxd_apply_block_transactions(&late4, &delta) == 0 && mxd_test_store_block_unconditional(&late4) == 0, "old binary: block 4");
    txset_free(&s);
    CHECK(chain_count() == 5 && !unspent(u1, 0) && !unspent(u2, 0) && mxd_get_balance(bob.addr) == 2000, "two pre-v12 blocks past the activation height");

    mxd_set_devnet_v12_activation_height(3);              /* the v12 binary: activation was at 3 */
    CHECK(mxd_v12_startup_check(NULL) == 2, "start-up removes the two blocks built without v12");
    CHECK(chain_count() == 3 && mxd_block_is_canonical(&b2) == 1, "the chain ends at the last block shared with the network");
    CHECK(unspent(u1, 0) && unspent(u2, 0) && mxd_get_balance(bob.addr) == 0, "their effects are undone");
    CHECK(mxd_v12_startup_check(NULL) == 0, "a second start-up finds nothing to remove");
    block_on(&v5, &b2, NULL, 0);
    CHECK(mxd_accept_block(&v5, NULL) == MXD_ACCEPT_STORED, "and the node follows the v12 chain from there");
    mxd_free_transaction(&t3); mxd_free_transaction(&t4);
    mxd_free_block(&g); mxd_free_block(&b1); mxd_free_block(&b2);
    mxd_free_block(&late3); mxd_free_block(&late4); mxd_free_block(&v5);
    mxd_close_blockchain_db();
    mxd_set_devnet_v12_activation_height(0);

    /* G4. The mainnet boundary: blocks below 60 keep the rules they were
     * produced under; block 60 is a v12 block or it is nothing. */
    mxd_set_network_type(MXD_NETWORK_MAINNET);
    CHECK(mxd_init_blockchain_db(DB_PATH "_n") == 0, "init DB");
    genesis_state(&s, 1, 1);
    store_legacy(&g, zero, 0, &s);
    txset_free(&s);
    mxd_block_t prev = g, cur;
    for (uint32_t h = 1; h < 59; h++) {
        store_legacy(&cur, prev.block_hash, h, NULL);
        if (h > 1) mxd_free_block(&prev);
        prev = cur;
    }
    /* The last pre-v12 block of mainnet is a v10 block and comes in through
     * the store path, as the block of a v10 proposer would: it is stored if
     * it is what its hash names and refused if it is not. */
    {
        mxd_block_t bad;
        new_block(&bad, prev.block_hash, 59, mxd_get_required_protocol_version(59, MXD_NETWORK_MAINNET), V[0].addr);
        seal(&bad);
        bad.validator_scores[0].stake_amount += 1;
        CHECK(bad.version == 10 && mxd_store_block(&bad) != 0 && chain_count() == 59,
              "mainnet: a v10 block whose scores are not the ones its hash commits to is not stored");
        mxd_free_block(&bad);
    }
    new_block(&cur, prev.block_hash, 59, mxd_get_required_protocol_version(59, MXD_NETWORK_MAINNET), V[0].addr);
    seal(&cur);
    CHECK(cur.version == 10 && mxd_store_block(&cur) == 0,
          "mainnet: a v10 block that is what its hash names goes through the store path");
    mxd_free_block(&prev);
    prev = cur;
    CHECK(chain_count() == 60 && prev.version == 10, "mainnet: sixty pre-v12 blocks, the last ones v10, stored as history");
    /* This chain is not the chain of mainnet: its block 53 is not the
     * checkpointed one. A node that holds it does not start. */
    pinned = 9;
    CHECK(mxd_v12_startup_check(&pinned) < 0 && pinned == 0,
          "mainnet: a database whose block 53 is not the checkpointed block does not start");

    mxd_block_t old60;
    new_block(&old60, prev.block_hash, 60, MXD_PROTOCOL_VERSION_11, V[0].addr);
    old60.timestamp = prev.timestamp + 1;
    set_scores(&old60, 0, NV);
    seal(&old60);
    CHECK(mxd_store_block(&old60) != 0, "mainnet: an unsigned v11 block at height 60 is refused");
    uint8_t *wire = NULL; size_t wire_len = 0;
    CHECK(mxd_serialize_block_for_network(&old60, &wire, &wire_len) == 0, "serialize");
    mxd_handle_blocks_response(wire, wire_len, 0);
    free(wire);
    CHECK(chain_count() == 60, "mainnet: on the unsolicited path too");
    mxd_free_block(&old60);

    mint_spec_t m;
    mint_spec_default(&m, 0x91, bob.addr, 1000);
    m.source_chain = 97;
    {
        mxd_block_t b60;
        mxd_transaction_v3_t mint;
        build_mint(&mint, &m);
        txset_add_v3(&s, &mint);
        block_on(&b60, &prev, &s, 0);
        CHECK(mxd_accept_block(&b60, NULL) == MXD_ACCEPT_INVALID, "mainnet: a mint attested on BSC testnet is refused");
        txset_free(&s); mxd_free_transaction_v3(&mint); mxd_free_block(&b60);
    }
    m.source_chain = 56;
    offer_mint(&m, MXD_ACCEPT_STORED, "mainnet: block 60, signed by its proposer, with a mint attested on BSC mainnet, is accepted");
    CHECK(chain_count() == 61 && tip_supply() == GENESIS_SUPPLY + 1000, "mainnet: the first v12 block is the tip");
    m.amount = 100000ULL * 100000000ULL + 1;
    memset(m.source_tx, 0x92, 32);
    offer_mint(&m, MXD_ACCEPT_INVALID, "mainnet: a mint above 100,000 MXD is refused");

    mxd_free_block(&g); mxd_free_block(&prev);
    mxd_close_blockchain_db();
    mxd_set_network_type(MXD_NETWORK_DEVNET);
}

static void test_proposer_window(void) {
    SECTION("C11: with more validators than fallback slots, only the primary and its fallbacks may propose");
    CHECK(mxd_init_blockchain_db(DB_PATH "_w") == 0, "init DB");
    enum { BIG = 12 };
    static validator_t W[BIG];
    mxd_test_clear_validator_pubkeys();
    for (int i = 0; i < BIG; i++) {
        CHECK(mxd_sig_keygen(MXD_SIGALG_ED25519, W[i].pub, W[i].priv) == 0, "keygen");
        CHECK(mxd_derive_address(MXD_SIGALG_ED25519, W[i].pub, 32, W[i].addr) == 0, "derive address");
        CHECK(mxd_test_register_validator_pubkey(W[i].addr, W[i].pub, 32) == 0, "register key");
    }

    uint8_t zero[64] = {0};
    mxd_block_t g;
    new_block(&g, zero, 0, mxd_get_required_protocol_version(0, mxd_get_network_type()), W[0].addr);
    free(g.validator_scores);
    g.validator_scores = calloc(BIG, sizeof(mxd_validator_score_entry_t));
    CHECK(g.validator_scores != NULL, "alloc scores");
    g.validator_scores_count = g.validator_scores_capacity = BIG;
    for (int i = 0; i < BIG; i++) {
        memcpy(g.validator_scores[i].validator_address, W[i].addr, 32);
        g.validator_scores[i].stake_amount = 1000 + 100 * (uint64_t)i;
        g.validator_scores[i].blocks_since_joined = 1;
    }
    seal(&g);
    CHECK(mxd_store_block(&g) == 0, "store genesis");

    uint8_t order[MXD_MAX_PROPOSER_ORDER * 32];
    uint32_t n = 0;
    CHECK(mxd_compute_proposer_order(1, order, MXD_MAX_PROPOSER_ORDER, &n) == 0 && n == BIG, "committed order of 12");

    /* Offsets 0..9 from the primary are the primary and its nine fallbacks;
     * offsets 10 and 11 are members of the order with no right to propose. */
    for (uint32_t off = 0; off < BIG; off++) {
        const uint8_t *addr = order + (size_t)((1 % n + off) % n) * 32;
        const validator_t *w = NULL;
        for (int i = 0; i < BIG; i++) if (memcmp(W[i].addr, addr, 32) == 0) w = &W[i];
        CHECK(w != NULL, "order entry is a test validator");
        mxd_block_t b;
        new_block(&b, g.block_hash, 1, MXD_PROTOCOL_VERSION_12, w->addr);
        seal(&b);
        sign_next(&b, w, T0);
        int rc = mxd_v12_verify_block(&b);
        if (off <= 9) {
            CHECK(rc == 0, "the primary and its nine fallbacks may propose");
        } else {
            CHECK(rc != 0, "a member of the order beyond the fallback window may not propose");
        }
        mxd_free_block(&b);
    }
    mxd_free_block(&g);
    mxd_close_blockchain_db();
}

/* ------------------------------------------------------------------------- */
/* Section H: the validator admission list. */

static uint32_t list_row(mxd_validator_listing_t *rows, uint32_t n, const uint8_t addr[32],
                         uint32_t from, uint32_t until) {
    memcpy(rows[n].address, addr, 32);
    rows[n].from_height = from;
    rows[n].until_height = until;
    return n + 1;
}

static void test_admission_table(void) {
    SECTION("H1: the validator admission list of each network");
    uint32_t h = 0;

    CHECK(mxd_validator_admission_start(MXD_NETWORK_MAINNET, &h) == 1 && h == 60,
          "mainnet restricts admission from its v12 activation height");
    CHECK(!mxd_validator_admission_restricted(MXD_NETWORK_MAINNET, 59) &&
          mxd_validator_admission_restricted(MXD_NETWORK_MAINNET, 60) &&
          mxd_validator_admission_restricted(MXD_NETWORK_MAINNET, 1000000), "and at no height before it");
    CHECK(!mxd_validator_admission_start(MXD_NETWORK_TESTNET, &h) &&
          !mxd_validator_admission_restricted(MXD_NETWORK_TESTNET, 1000000), "testnet does not restrict admission");

    /* The mainnet list: the five validators, at every height, and nobody else. */
    {
        static const char *const five[] = {
        "5094eb9aea907229a120fe83b305e3f9a7fc6b58a633674a15b391660ec6d628",
        "b935948de62ffa56c76dde05e7991dbde98aa7710596776117486afbc6bd4b16",
        "c640dbebf5b7eeb2bba126d5643432294a8431fad571b52a9dfdc8abb0a2ed56",
        "dd148d3d7defb2a1220a8c2b1b9e8c7596d98576b1f292ebdcbe85c5860e5713",
        "f30fd352d961560b280ed03fa7ae67f20f74ed18704936c188d8ba2e02756c65"
        };
        CHECK(mxd_validator_listing_count(MXD_NETWORK_MAINNET) == 5, "the mainnet list has five rows");
        for (int k = 0; k < 5; k++) {
            uint8_t addr[32];
            for (int i = 0; i < 32; i++) {
                unsigned int byte = 0;
                CHECK(sscanf(five[k] + 2 * i, "%2x", &byte) == 1, "parse address");
                addr[i] = (uint8_t)byte;
            }
            CHECK(mxd_validator_listed(MXD_NETWORK_MAINNET, 60, addr) &&
                  mxd_validator_listed(MXD_NETWORK_MAINNET, 1000000, addr) &&
                  mxd_validator_listed(MXD_NETWORK_MAINNET, 0, addr), "each mainnet validator is listed at every height");
            addr[31] ^= 1;
            CHECK(!mxd_validator_listed(MXD_NETWORK_MAINNET, 60, addr), "an address that differs in one bit is not");
        }
    }

    uint8_t a[32], b[32], c[32];
    memset(a, 0xA1, 32); memset(b, 0xB2, 32); memset(c, 0xC3, 32);

    /* Devnet: unrestricted unless the environment or a call says otherwise.
     * This is the first read of the devnet list in this process. */
    uint32_t saved_activation = mxd_get_activation_heights(MXD_NETWORK_DEVNET).v12_activation_height;
    mxd_set_devnet_v12_activation_height(0);
    char env[256];
    size_t o = 0;
    for (int i = 0; i < 32; i++) o += (size_t)sprintf(env + o, "%02x", a[i]);
    o += (size_t)sprintf(env + o, ",not-hex,");
    for (int i = 0; i < 32; i++) o += (size_t)sprintf(env + o, "%02X", b[i]);
    o += (size_t)sprintf(env + o, ",");
    for (int i = 0; i < 31; i++) o += (size_t)sprintf(env + o, "%02x", c[i]);   /* one byte short */
    CHECK(setenv("MXD_DEVNET_ADMISSION_LIST", env, 1) == 0, "set the environment list");
    CHECK(mxd_validator_admission_start(MXD_NETWORK_DEVNET, &h) == 1 && h == 1,
          "devnet: a list in the environment restricts admission from the first block");
    CHECK(mxd_validator_listing_count(MXD_NETWORK_DEVNET) == 2, "entries that are not 64 hexadecimal digits are skipped");
    CHECK(mxd_validator_listed(MXD_NETWORK_DEVNET, 1, a) && mxd_validator_listed(MXD_NETWORK_DEVNET, 1, b) &&
          !mxd_validator_listed(MXD_NETWORK_DEVNET, 1, c), "and the well-formed ones are listed at every height");
    CHECK(unsetenv("MXD_DEVNET_ADMISSION_LIST") == 0, "clear the environment list");

    /* A call replaces it. Rows carry the heights between which they list. */
    mxd_validator_listing_t rows[MXD_DEVNET_ADMISSION_MAX + 1];
    memset(rows, 0, sizeof(rows));
    uint32_t n = list_row(rows, 0, a, 0, UINT32_MAX);
    n = list_row(rows, n, b, 5, 8);
    CHECK(mxd_set_devnet_validator_admission(rows, n) == 0, "set the devnet list");
    CHECK(mxd_validator_listed(MXD_NETWORK_DEVNET, 1, a) && mxd_validator_listed(MXD_NETWORK_DEVNET, UINT32_MAX - 1, a),
          "a row with no end lists its address at every height");
    CHECK(!mxd_validator_listed(MXD_NETWORK_DEVNET, 4, b) && mxd_validator_listed(MXD_NETWORK_DEVNET, 5, b) &&
          mxd_validator_listed(MXD_NETWORK_DEVNET, 7, b) && !mxd_validator_listed(MXD_NETWORK_DEVNET, 8, b),
          "a row lists its address from its first height and below its last");
    CHECK(!mxd_validator_listed(MXD_NETWORK_DEVNET, 6, c) && !mxd_validator_listed(MXD_NETWORK_DEVNET, 6, NULL),
          "an address without a row is not listed");
    CHECK(!mxd_validator_listed(MXD_NETWORK_MAINNET, 60, a) && !mxd_validator_listed(MXD_NETWORK_TESTNET, 60, a),
          "the devnet list does not touch the other networks");
    mxd_validator_listing_t got;
    CHECK(mxd_validator_listing_count(MXD_NETWORK_DEVNET) == 2 &&
          mxd_validator_listing_get(MXD_NETWORK_DEVNET, 1, &got) == 0 && memcmp(got.address, b, 32) == 0 &&
          got.from_height == 5 && got.until_height == 8 &&
          mxd_validator_listing_get(MXD_NETWORK_DEVNET, 2, &got) != 0, "the rows can be read back");

    /* The list is a v12 rule: it starts with v12. */
    mxd_set_devnet_v12_activation_height(7);
    CHECK(mxd_validator_admission_start(MXD_NETWORK_DEVNET, &h) == 1 && h == 7 &&
          !mxd_validator_admission_restricted(MXD_NETWORK_DEVNET, 6) &&
          mxd_validator_admission_restricted(MXD_NETWORK_DEVNET, 7), "the list governs from the v12 activation height");
    mxd_set_devnet_v12_activation_height(UINT32_MAX);
    CHECK(!mxd_validator_admission_start(MXD_NETWORK_DEVNET, &h), "and not at all on a chain kept below v12");
    mxd_set_devnet_v12_activation_height(0);

    /* An empty list is a closed set, not an open one. */
    CHECK(mxd_set_devnet_validator_admission(rows, 0) == 0 &&
          mxd_validator_admission_restricted(MXD_NETWORK_DEVNET, 1) &&
          !mxd_validator_listed(MXD_NETWORK_DEVNET, 1, a), "an empty list restricts admission to nobody");
    CHECK(mxd_set_devnet_validator_admission(rows, MXD_DEVNET_ADMISSION_MAX + 1) != 0, "a list longer than the table is refused");
    CHECK(mxd_set_devnet_validator_admission(NULL, 0) == 0 &&
          !mxd_validator_admission_start(MXD_NETWORK_DEVNET, &h), "and the restriction can be lifted");
    mxd_set_devnet_v12_activation_height(saved_activation);
}

/* J[] are ML-DSA-87 identities (the only kind a JOIN admits since v10) that
 * no block commits as validators. */
#define NJ 4
static validator_t J[NJ];

static void make_joiners(void) {
    uint16_t pk_len = (uint16_t)mxd_sig_pubkey_len(MXD_SIGALG_DILITHIUM5);
    for (int i = 0; i < NJ; i++) {
        CHECK(mxd_sig_keygen(MXD_SIGALG_DILITHIUM5, J[i].pub, J[i].priv) == 0, "keygen (ML-DSA-87)");
        CHECK(mxd_derive_address(MXD_SIGALG_DILITHIUM5, J[i].pub, pk_len, J[i].addr) == 0, "derive address");
    }
}

/* MXD-VAL-V1 || 0x00 || addr32 || ts_be, signed by the identity that joins. */
static size_t sign_join(const validator_t *who, uint64_t ts, uint8_t sig[MXD_SIGNATURE_MAX]) {
    uint8_t msg[MXD_DOMAIN_TAG_VAL_LEN + 1 + 32 + 8];
    size_t o = 0;
    memcpy(msg + o, MXD_DOMAIN_TAG_VAL, MXD_DOMAIN_TAG_VAL_LEN); o += MXD_DOMAIN_TAG_VAL_LEN;
    msg[o++] = 0x00;
    memcpy(msg + o, who->addr, 32); o += 32;
    uint64_t ts_be = mxd_htonll(ts);
    memcpy(msg + o, &ts_be, 8);
    size_t sig_len = MXD_SIGNATURE_MAX;
    CHECK(mxd_sig_sign(MXD_SIGALG_DILITHIUM5, sig, &sig_len, msg, sizeof(msg), who->priv) == 0, "sign JOIN");
    return sig_len;
}

/* MXD-VAL-V1 || 0x02 || target || evictor || ts_be, signed by the evictor
 * (an Ed25519 test validator). */
static size_t sign_evict(const uint8_t target[32], const validator_t *evictor, uint64_t ts,
                         uint8_t sig[MXD_SIGNATURE_MAX]) {
    uint8_t msg[MXD_DOMAIN_TAG_VAL_LEN + 1 + 32 + 32 + 8];
    size_t o = 0;
    memcpy(msg + o, MXD_DOMAIN_TAG_VAL, MXD_DOMAIN_TAG_VAL_LEN); o += MXD_DOMAIN_TAG_VAL_LEN;
    msg[o++] = 0x02;
    memcpy(msg + o, target, 32); o += 32;
    memcpy(msg + o, evictor->addr, 32); o += 32;
    uint64_t ts_be = mxd_htonll(ts);
    memcpy(msg + o, &ts_be, 8);
    size_t sig_len = MXD_SIGNATURE_MAX;
    CHECK(mxd_sig_sign(MXD_SIGALG_ED25519, sig, &sig_len, msg, sizeof(msg), evictor->priv) == 0, "sign EVICT");
    return sig_len;
}

static void add_join(mxd_block_t *b, const validator_t *who) {
    static uint8_t sig[MXD_SIGNATURE_MAX];
    uint64_t ts = T0 + b->height;
    size_t sig_len = sign_join(who, ts, sig);
    CHECK(mxd_append_membership_entry(b, who->addr, MXD_SIGALG_DILITHIUM5, who->pub,
                                      (uint16_t)mxd_sig_pubkey_len(MXD_SIGALG_DILITHIUM5),
                                      sig, (uint16_t)sig_len, ts) == 0, "append JOIN entry");
}

static void add_evict(mxd_block_t *b, const uint8_t target[32], const validator_t *evictor) {
    static uint8_t sig[MXD_SIGNATURE_MAX];
    uint64_t ts = T0 + b->height;
    size_t sig_len = sign_evict(target, evictor, ts, sig);
    CHECK(mxd_append_eviction_entry(b, target, evictor->addr, MXD_SIGALG_ED25519, evictor->pub, 32,
                                    sig, (uint16_t)sig_len, ts) == 0, "append EVICT entry");
}

/* The next block, still open: entries can be added to it. */
static void open_next(mxd_block_t *b) {
    mxd_block_t tip;
    load_tip(&tip);
    const validator_t *proposer = proposer_after(&tip, 0);
    new_block(b, tip.block_hash, tip.height + 1, MXD_PROTOCOL_VERSION_12, proposer->addr);
    b->timestamp = tip.timestamp + 1;
    set_scores(b, 0, NV);
    mxd_free_block(&tip);
}

/* Close `b`, sign it as its proposer and offer it. A refused block must leave
 * the database byte-for-byte what it was. Frees the block. */
static void offer_built(mxd_block_t *b, int expected, const char *what) {
    seal(b);
    sign_next(b, by_addr(b->proposer_id), T0 + b->height);
    uint8_t before[64], after[64];
    db_digest(before);
    uint32_t count_before = chain_count();
    int acc = mxd_accept_block(b, NULL);
    if (acc != expected) {
        printf("FAIL: %s (outcome %d, expected %d)\n", what, acc, expected);
        exit(1);
    }
    if (expected == MXD_ACCEPT_INVALID) {
        db_digest(after);
        CHECK(memcmp(before, after, 64) == 0 && chain_count() == count_before,
              "a refused block leaves the database byte-for-byte unchanged");
    } else if (expected == MXD_ACCEPT_STORED) {
        CHECK(chain_count() == count_before + 1, "an accepted block is the new tip");
    }
    printf("  ok: %s\n", what);
    mxd_free_block(b);
}

/* The devnet list: the validators V[first..first+count-1], listed always. */
static uint32_t list_validators(mxd_validator_listing_t *rows, int first, int count) {
    uint32_t n = 0;
    for (int i = 0; i < count; i++) n = list_row(rows, n, V[first + i].addr, 0, UINT32_MAX);
    return n;
}

static void test_validator_admission(void) {
    SECTION("H: during the foundational phase only listed addresses join, and a listed validator leaves only by its own signature");
    CHECK(mxd_init_blockchain_db(DB_PATH "_adm") == 0, "init DB");
    CHECK(mxd_init_transaction_validation() == 0, "init validation");
    CHECK(mxd_init_mempool() == 0, "init mempool");
    make_validators();
    make_joiners();
    make_oracles();
    uint8_t gen[64];
    store_genesis_state(gen, 1, 1);

    mxd_validator_listing_t rows[MXD_DEVNET_ADMISSION_MAX];
    memset(rows, 0, sizeof(rows));
    uint32_t n = 0, next = 0;
    mxd_block_t b;

    /* H2. Without a list nothing changes. */
    CHECK(mxd_set_devnet_validator_admission(NULL, 0) == 0, "no list");
    open_next(&b);
    add_join(&b, &J[0]);
    offer_built(&b, MXD_ACCEPT_STORED, "without an admission list, a JOIN of any ML-DSA-87 identity is accepted");

    /* H3. JOIN: the five validators and J[1] are listed, J[2] is not. */
    n = list_validators(rows, 0, NV);
    n = list_row(rows, n, J[1].addr, 0, UINT32_MAX);
    CHECK(mxd_set_devnet_validator_admission(rows, n) == 0, "list the validators and J[1]");
    open_next(&b);
    add_join(&b, &J[2]);
    offer_built(&b, MXD_ACCEPT_INVALID, "a JOIN of an address that is not listed refuses the block");
    open_next(&b);
    add_join(&b, &J[1]);
    add_join(&b, &J[2]);
    offer_built(&b, MXD_ACCEPT_INVALID, "one unlisted JOIN among listed ones refuses the block");
    open_next(&b);
    add_join(&b, &J[1]);
    offer_built(&b, MXD_ACCEPT_STORED, "a JOIN of a listed address is accepted");
    {
        static uint8_t stored_key[MXD_PUBKEY_MAX_LEN];
        uint8_t stored_algo = 0;
        size_t stored_len = 0;
        CHECK(mxd_retrieve_validator_metadata(J[1].addr, &stored_algo, stored_key, sizeof(stored_key), &stored_len) == 0 &&
              stored_algo == MXD_SIGALG_DILITHIUM5 && stored_len == mxd_sig_pubkey_len(MXD_SIGALG_DILITHIUM5) &&
              memcmp(stored_key, J[1].pub, stored_len) == 0,
              "the key of the identity that joined is recorded with its block");
    }

    /* H4. A row admits its address from its first height, not before. */
    next = chain_count();
    n = list_validators(rows, 0, NV);
    n = list_row(rows, n, J[2].addr, next + 1, UINT32_MAX);
    CHECK(mxd_set_devnet_validator_admission(rows, n) == 0, "list J[2] from the height after the next");
    open_next(&b);
    add_join(&b, &J[2]);
    offer_built(&b, MXD_ACCEPT_INVALID, "a row does not admit its address below its first height");
    open_next(&b);
    offer_built(&b, MXD_ACCEPT_STORED, "(a block without entries, to reach that height)");
    open_next(&b);
    add_join(&b, &J[2]);
    offer_built(&b, MXD_ACCEPT_STORED, "and admits it from that height on");

    /* H5. EVICT: the five validators are listed; J[0] is not. V[NV] has a
     * registered key but no block commits it. */
    n = list_validators(rows, 0, NV);
    CHECK(mxd_set_devnet_validator_admission(rows, n) == 0, "list the five validators");
    open_next(&b);
    add_evict(&b, V[1].addr, &V[0]);
    offer_built(&b, MXD_ACCEPT_INVALID, "an EVICT of a listed validator signed by another validator refuses the block");
    open_next(&b);
    add_evict(&b, J[0].addr, &V[NV]);
    offer_built(&b, MXD_ACCEPT_INVALID, "an EVICT signed by an identity outside the committed order refuses the block");
    open_next(&b);
    add_evict(&b, V[2].addr, &V[2]);
    offer_built(&b, MXD_ACCEPT_STORED, "a listed validator may sign its own exit");
    open_next(&b);
    add_evict(&b, J[0].addr, &V[0]);
    offer_built(&b, MXD_ACCEPT_STORED, "a validator of the order may evict an address that is not listed");

    /* A row retired at a height stops protecting its validator there. */
    next = chain_count();
    n = list_validators(rows, 0, NV);
    rows[3].until_height = next + 1;
    CHECK(mxd_set_devnet_validator_admission(rows, n) == 0, "retire V[3] at the height after the next");
    open_next(&b);
    add_evict(&b, V[3].addr, &V[0]);
    offer_built(&b, MXD_ACCEPT_INVALID, "a row protects its validator below its last height");
    open_next(&b);
    offer_built(&b, MXD_ACCEPT_STORED, "(a block without entries, to reach that height)");
    open_next(&b);
    add_evict(&b, V[3].addr, &V[0]);
    offer_built(&b, MXD_ACCEPT_STORED, "and no longer from that height on");

    /* H6. The proposer takes out of its block what the list refuses. */
    n = list_validators(rows, 0, NV);
    n = list_row(rows, n, J[1].addr, 0, UINT32_MAX);
    CHECK(mxd_set_devnet_validator_admission(rows, n) == 0, "list the validators and J[1]");
    open_next(&b);
    add_join(&b, &J[2]);                  /* not listed */
    add_join(&b, &J[1]);
    add_evict(&b, V[1].addr, &V[0]);      /* listed, signed by another */
    add_evict(&b, V[2].addr, &V[2]);
    add_evict(&b, J[0].addr, &V[NV]);     /* signer outside the order */
    CHECK(mxd_v12_prune_block(&b) == 3, "the proposer drops the three entries the list refuses");
    CHECK(b.rapid_membership_count == 1 &&
          memcmp(b.rapid_membership_entries[0].node_address, J[1].addr, 32) == 0, "the JOIN of the listed address stays");
    CHECK(b.rapid_eviction_count == 1 &&
          memcmp(b.rapid_eviction_entries[0].target_addr, V[2].addr, 32) == 0 &&
          memcmp(b.rapid_eviction_entries[0].evictor_addr, V[2].addr, 32) == 0, "the exit a validator signed for itself stays");
    offer_built(&b, MXD_ACCEPT_STORED, "and what is left is a block that is accepted");

    CHECK(mxd_set_devnet_validator_admission(NULL, 0) == 0, "no list");
    open_next(&b);
    add_join(&b, &J[2]);
    add_evict(&b, V[1].addr, &V[0]);
    CHECK(mxd_v12_prune_block(&b) == 0 && b.rapid_membership_count == 1 && b.rapid_eviction_count == 1,
          "without a list the proposer drops no entry");
    mxd_free_block(&b);

    /* H7. Requests that no block could carry are not pooled or relayed. */
    {
        static mxd_validator_join_request_t jr;
        memset(&jr, 0, sizeof(jr));
        memcpy(jr.node_address, J[2].addr, 32);
        jr.algo_id = MXD_SIGALG_DILITHIUM5;
        jr.public_key_length = (uint16_t)mxd_sig_pubkey_len(MXD_SIGALG_DILITHIUM5);
        memcpy(jr.public_key, J[2].pub, jr.public_key_length);
        jr.stake_amount = 0;
        jr.timestamp = mxd_now_ms();
        jr.signature_length = (uint16_t)sign_join(&J[2], jr.timestamp, jr.signature);

        CHECK(mxd_validate_join_request(&jr, 0) == 0, "without a list the request to join is valid");
        n = list_validators(rows, 0, NV);
        CHECK(mxd_set_devnet_validator_admission(rows, n) == 0, "list the five validators");
        CHECK(mxd_validate_join_request(&jr, 0) != 0, "a request to join from an address that is not listed is refused");
        n = list_row(rows, n, J[2].addr, 0, UINT32_MAX);
        CHECK(mxd_set_devnet_validator_admission(rows, n) == 0, "list J[2] too");
        CHECK(mxd_validate_join_request(&jr, 0) == 0, "and accepted once the address is listed");

        mxd_node_stake_t nodes[NV];
        mxd_node_stake_t *ptrs[NV];
        memset(nodes, 0, sizeof(nodes));
        for (int i = 0; i < NV; i++) {
            memcpy(nodes[i].node_address, V[i].addr, 32);
            ptrs[i] = &nodes[i];
        }
        mxd_rapid_table_t table;
        memset(&table, 0, sizeof(table));
        table.nodes = ptrs;
        table.count = table.capacity = NV;

        static mxd_validator_evict_request_t other, self;
        memset(&other, 0, sizeof(other));
        memcpy(other.target_addr, V[1].addr, 32);
        memcpy(other.evictor_addr, V[0].addr, 32);
        other.evictor_algo_id = MXD_SIGALG_ED25519;
        other.evictor_public_key_length = 32;
        memcpy(other.evictor_public_key, V[0].pub, 32);
        other.timestamp = mxd_now_ms();
        other.signature_length = (uint16_t)sign_evict(V[1].addr, &V[0], other.timestamp, other.signature);
        self = other;
        memcpy(self.target_addr, V[0].addr, 32);
        self.signature_length = (uint16_t)sign_evict(V[0].addr, &V[0], self.timestamp, self.signature);

        /* The balance rule of the request is not the subject here: the
         * targets hold nothing, so they are below any threshold. */
        const mxd_amount_t supply = GENESIS_SUPPLY;
        CHECK(mxd_set_devnet_validator_admission(NULL, 0) == 0, "no list");
        CHECK(mxd_validate_evict_request(&other, &table, supply) == 0, "without a list the request to evict is valid");
        n = list_validators(rows, 0, NV);
        CHECK(mxd_set_devnet_validator_admission(rows, n) == 0, "list the five validators");
        CHECK(mxd_validate_evict_request(&other, &table, supply) != 0, "a request to evict a listed validator, signed by another, is refused");
        CHECK(mxd_validate_evict_request(&self, &table, supply) == 0, "the request a listed validator signs for itself is accepted");
        n = list_validators(rows, 2, NV - 2);
        n = list_row(rows, n, V[0].addr, 0, UINT32_MAX);
        CHECK(mxd_set_devnet_validator_admission(rows, n) == 0, "list every validator but V[1]");
        CHECK(mxd_validate_evict_request(&other, &table, supply) == 0, "and so is the request against a validator that is not listed");
    }

    /* H8. At start-up the node says which validators of the order are not on
     * its list. */
    n = list_validators(rows, 0, NV - 1);
    CHECK(mxd_set_devnet_validator_admission(rows, n) == 0, "list four of the five validators");
    uint32_t compared = 99;
    CHECK(mxd_v12_admission_report(&compared) == 1 && compared == NV,
          "the start-up report counts the validator of the order that is not listed");
    n = list_validators(rows, 0, NV);
    CHECK(mxd_set_devnet_validator_admission(rows, n) == 0, "list the five validators");
    compared = 99;
    CHECK(mxd_v12_admission_report(&compared) == 0, "none when the list covers the order");
    CHECK(compared == NV, "and it says against how many validators it compared the list");
    CHECK(mxd_set_devnet_validator_admission(rows, 0) == 0, "restrict admission with an empty list");
    CHECK(mxd_v12_admission_report(NULL) == MXD_ADMISSION_EMPTY,
          "a restricted network without a list is reported as such: the node refuses to start with it");
    CHECK(mxd_set_devnet_validator_admission(NULL, 0) == 0, "no list");
    compared = 99;
    CHECK(mxd_v12_admission_report(&compared) == 0 && compared == 0,
          "and none when admission is not restricted: nothing was compared");

    /* H9. The key of an identity that joins in a block kept as an alternate is
     * recorded too: a descendant of that block may carry its signature. */
    {
        mxd_block_t a, c, tip;
        static uint8_t k[MXD_PUBKEY_MAX_LEN];
        uint8_t algo = 0;
        size_t klen = 0;
        open_next(&a);
        add_join(&a, &J[3]);
        load_tip(&tip);
        const validator_t *other = proposer_after(&tip, 1);
        /* The block with the JOIN has to lose to a sibling with a lower hash.
         * Both are drawn again on every attempt, so each attempt succeeds
         * half of the time whatever the hashes of the earlier ones were.
         * Drawing only the sibling against a fixed block failed one run in
         * sixty-four: when the hash of that block was among the lowest. */
        for (uint64_t nonce = 1; ; nonce++) {
            a.nonce = nonce;
            seal(&a);
            new_block(&c, tip.block_hash, tip.height + 1, MXD_PROTOCOL_VERSION_12, other->addr);
            c.timestamp = tip.timestamp + 1;
            c.nonce = nonce;
            seal(&c);
            if (memcmp(c.block_hash, a.block_hash, 64) < 0) break;
            mxd_free_block(&c);
            CHECK(nonce < 64, "a sibling with a lower hash");
        }
        sign_next(&a, by_addr(a.proposer_id), T0 + a.height);
        sign_next(&c, other, T0 + c.height);
        CHECK(mxd_accept_block(&c, NULL) == MXD_ACCEPT_STORED, "the sibling with the lower hash is the chain");
        CHECK(mxd_retrieve_validator_metadata(J[3].addr, &algo, k, sizeof(k), &klen) != 0, "(the identity is not known yet)");
        CHECK(mxd_accept_block(&a, NULL) == MXD_ACCEPT_ALTERNATE, "the block with the JOIN is kept as an alternate");
        CHECK(mxd_retrieve_validator_metadata(J[3].addr, &algo, k, sizeof(k), &klen) == 0 &&
              klen == mxd_sig_pubkey_len(MXD_SIGALG_DILITHIUM5) && memcmp(k, J[3].pub, klen) == 0,
              "and the key of the identity that joins in it is recorded");
        mxd_free_block(&a); mxd_free_block(&c); mxd_free_block(&tip);
    }

    /* H10. A report that could not compare says so: a tip whose order cannot
     * be read is not a list that covers the order. */
    {
        mxd_block_t tip, bare;
        load_tip(&tip);
        new_block(&bare, tip.block_hash, tip.height + 1, MXD_PROTOCOL_VERSION_12, V[0].addr);
        free(bare.validator_scores);
        bare.validator_scores = NULL;
        bare.validator_scores_count = bare.validator_scores_capacity = 0;
        seal(&bare);
        CHECK(mxd_test_store_block_unconditional(&bare) == 0, "(a tip that commits no order, as a damaged copy would)");
        n = list_validators(rows, 0, NV);
        CHECK(mxd_set_devnet_validator_admission(rows, n) == 0, "list the five validators");
        uint32_t seen = 99;
        CHECK(mxd_v12_admission_report(&seen) == -1 && seen == 0,
              "a tip whose order cannot be read is reported as not compared, not as covered");
        CHECK(mxd_set_devnet_validator_admission(rows, 0) == 0, "an empty list");
        CHECK(mxd_v12_admission_report(NULL) == MXD_ADMISSION_EMPTY, "an empty list is reported as empty whatever the tip");
        CHECK(mxd_set_devnet_validator_admission(NULL, 0) == 0, "no list");
        mxd_free_block(&tip); mxd_free_block(&bare);
    }

    mxd_close_blockchain_db();
}

/* ------------------------------------------------------------------------- */
/* Section I: a block is its hash and its transactions; what a node cannot
 * judge is not invalid; what a stored block carried leaves the queues; what
 * a block that was not stored carried goes back to them. */

static uint8_t *dup_bytes(const uint8_t *data, size_t len) {
    uint8_t *c = malloc(len);
    CHECK(c != NULL, "alloc copy");
    memcpy(c, data, len);
    return c;
}

static void stored_at(uint32_t height, mxd_block_t *out) {
    memset(out, 0, sizeof(*out));
    CHECK(mxd_retrieve_block_by_height(height, out) == 0, "read the block of the chain");
}

/* Put under `copy` the header fields, the hash and the proposer signature
 * of `real`: what a relay can do with a block it did not build. */
static void disguise(mxd_block_t *copy, const mxd_block_t *real) {
    memcpy(copy->merkle_root, real->merkle_root, 64);
    memcpy(copy->contracts_state_root, real->contracts_state_root, 64);
    memcpy(copy->block_hash, real->block_hash, 64);
    copy->validation_chain[0] = real->validation_chain[0];
    CHECK(hash_matches(copy), "(the disguised copy carries the hash of its header)");
}

static void test_review_fixes(void) {
    SECTION("I: same hash is not same block; not evaluated is not invalid; queues follow the chain");
    CHECK(mxd_init_blockchain_db(DB_PATH "_rev") == 0, "init DB");
    CHECK(mxd_init_transaction_validation() == 0, "init validation");
    CHECK(mxd_init_mempool() == 0, "init mempool");
    CHECK(mxd_set_devnet_validator_admission(NULL, 0) == 0, "no admission list");
    make_validators();
    make_wallet(&alice);
    make_wallet(&bob);
    make_oracles();
    uint8_t gen[64];
    store_genesis_state(gen, 1, 1);

    uint8_t u[8][64];
    for (int i = 0; i < 8; i++) fund(&alice, 1000, u[i]);
    txset_t s; memset(&s, 0, sizeof(s));
    txset_t r; memset(&r, 0, sizeof(r));
    mxd_transaction_t t;
    mxd_block_t tip, g, v, got;

    /* I1. Three transactions, and the same three with the last one repeated.
     * Up to v11 the two lists had the same roots, the same block hash and the
     * same signature (section B2); the v12 root tells them apart. What a
     * relay can still do is put the other list under the real header. */
    for (int i = 0; i < 3; i++) {
        build_transfer(&t, &alice, u[i], bob.addr, 600, 400, 0);
        txset_add_tx(&s, &t);
        mxd_free_transaction(&t);
    }
    for (uint32_t i = 0; i < s.n; i++) txset_add(&r, dup_bytes(s.data[i], s.len[i]), s.len[i]);
    txset_add(&r, dup_bytes(s.data[2], s.len[2]), s.len[2]);
    load_tip(&tip);
    block_on(&g, &tip, &s, 0);
    block_on(&v, &tip, &r, 0);
    CHECK(memcmp(g.merkle_root, v.merkle_root, 64) != 0 && memcmp(g.block_hash, v.block_hash, 64) != 0,
          "a v12 block and the same block with its last transaction repeated do not share root or hash");
    disguise(&v, &g);
    CHECK(mxd_accept_block(&v, NULL) == MXD_ACCEPT_INVALID, "the copy with the repeated transaction is refused");
    CHECK(mxd_accept_block(&g, NULL) == MXD_ACCEPT_STORED, "and the block itself is accepted afterwards: nothing was held against its hash");
    uint32_t h_g = g.height;
    mxd_free_block(&v);
    txset_free(&r);

    /* The copy again, now with one signature more than the stored block:
     * the path that updates the signatures of the block of the chain. */
    for (uint32_t i = 0; i < s.n; i++) txset_add(&r, dup_bytes(s.data[i], s.len[i]), s.len[i]);
    txset_add(&r, dup_bytes(s.data[2], s.len[2]), s.len[2]);
    block_on(&v, &tip, &r, 0);
    {
        mxd_block_t one;                     /* the block as it was stored, with one signature */
        block_on(&one, &tip, &s, 0);
        disguise(&v, &one);
        mxd_free_block(&one);
    }
    add_signatures(&v, &tip, 1);
    CHECK(mxd_accept_block(&v, NULL) == MXD_ACCEPT_INVALID, "the copy is refused with more signatures too");
    stored_at(h_g, &got);
    CHECK(got.transaction_count == 3 && got.validation_count == 1, "the block of the chain keeps its three transactions");
    mxd_free_block(&got);
    add_signatures(&g, &tip, 1);
    CHECK(mxd_accept_block(&g, NULL) == MXD_ACCEPT_DUPLICATE, "the block itself with one signature more is the block of the chain");
    stored_at(h_g, &got);
    CHECK(got.transaction_count == 3 && got.validation_count == 2, "and its new signature is stored with the same transactions");
    CHECK(mxd_signature_exists(g.height, g.validation_chain[1].validator_id, g.validation_chain[1].signature,
                               g.validation_chain[1].signature_length) != 0,
          "and is known to the node: relayed again on its own, it is recognized instead of tried against the chain");
    mxd_free_block(&got);
    mxd_free_block(&v); mxd_free_block(&g); mxd_free_block(&tip);
    txset_free(&r); txset_free(&s);

    /* I2. Two transactions, and one 128-byte entry that is the concatenation
     * of their hashes: the other pair of lists that shared a root up to v11. */
    for (int i = 3; i < 5; i++) {
        build_transfer(&t, &alice, u[i], bob.addr, 600, 400, 0);
        txset_add_tx(&s, &t);
        mxd_free_transaction(&t);
    }
    uint8_t *pair = malloc(128);
    CHECK(pair != NULL, "alloc pair");
    CHECK(mxd_sha512(s.data[0], s.len[0], pair) == 0 && mxd_sha512(s.data[1], s.len[1], pair + 64) == 0, "hash the two transactions");
    txset_add(&r, pair, 128);
    load_tip(&tip);
    block_on(&g, &tip, &s, 0);
    block_on(&v, &tip, &r, 0);
    CHECK(memcmp(g.merkle_root, v.merkle_root, 64) != 0 && memcmp(g.block_hash, v.block_hash, 64) != 0,
          "a v12 block and its copy with two transactions folded into one entry do not share root or hash");
    disguise(&v, &g);
    CHECK(mxd_accept_block(&v, NULL) == MXD_ACCEPT_INVALID, "the copy with the folded entry is refused");
    CHECK(mxd_accept_block(&g, NULL) == MXD_ACCEPT_STORED, "and the block itself is accepted afterwards");
    mxd_free_block(&v); mxd_free_block(&g); mxd_free_block(&tip);
    txset_free(&r); txset_free(&s);

    /* I3. A mint whose legacy fields announce a signature without a key: the
     * encoding does not carry those bytes, so nothing may hash them. */
    {
        mxd_transaction_v3_t m;
        mint_spec_t spec;
        mint_spec_default(&spec, 0x91, bob.addr, 50);
        build_mint(&m, &spec);
        size_t len = 0;
        uint8_t *wire = mxd_serialize_transaction_v3_for_block(&m, &len);
        mxd_transaction_v3_t back;
        CHECK(wire != NULL && mxd_deserialize_transaction_v3_from_block(wire, len, &back) == 0, "a well-formed mint parses");
        mxd_free_transaction_v3(&back);
        free(wire);

        m.payload.bridge->oracle_sig_length = 7;            /* no key, no signature bytes */
        CHECK(mxd_calculate_tx_hash_v3(&m, m.tx_hash) == 0, "identifier of the malformed mint");
        wire = mxd_serialize_transaction_v3_for_block(&m, &len);
        CHECK(wire != NULL, "serialize the malformed mint");
        CHECK(mxd_deserialize_transaction_v3_from_block(wire, len, &back) != 0,
              "a legacy signature length without a key does not parse");
        txset_add(&s, wire, len);
        offer(&s, MXD_ACCEPT_INVALID, "and a block that carries such a mint is refused");
        txset_free(&s);
        mxd_free_transaction_v3(&m);
    }

    /* I4. A mint a stored block carried leaves the pending queue. */
    mxd_transaction_v3_t m1, m2;
    mint_spec_t s1, s2;
    mint_spec_default(&s1, 0x92, bob.addr, 70);
    build_mint(&m1, &s1);
    size_t queued = mxd_pending_bridge_count();
    CHECK(mxd_queue_bridge_mint(&m1) == 0 && mxd_pending_bridge_count() == queued + 1, "a mint waits in the queue of this node");
    txset_add_v3(&s, &m1);
    offer(&s, MXD_ACCEPT_STORED, "a block of another validator carries that mint");
    txset_free(&s);
    CHECK(mxd_pending_bridge_count() == queued, "the mint is no longer waiting here");

    /* I5. What a block that was not stored carried goes back, if it is still
     * valid: here a transfer and a new mint; not the mint already minted. */
    {
        mint_spec_default(&s2, 0x93, bob.addr, 80);
        build_mint(&m2, &s2);
        build_transfer(&t, &alice, u[5], bob.addr, 600, 400, 0);
        txset_add_tx(&s, &t);
        txset_add_v3(&s, &m2);
        txset_add_v3(&s, &m1);                              /* minted in I4 */
        load_tip(&tip);
        block_on(&g, &tip, &s, 0);
        size_t pool = mxd_get_mempool_size();
        queued = mxd_pending_bridge_count();
        mxd_v12_requeue_block(&g);
        CHECK(mxd_get_mempool_size() == pool + 1, "the transfer of a block that was not stored is back in the mempool");
        CHECK(mxd_pending_bridge_count() == queued + 1, "its new mint is back in the queue, the one already minted is not");
        CHECK(mxd_remove_from_mempool(t.tx_hash) == 0, "(take the transfer out again)");
        CHECK(mxd_pending_bridge_remove(&m2) == 1, "(take the mint out again)");
        mxd_free_transaction(&t);
        mxd_free_block(&g); mxd_free_block(&tip);
        txset_free(&s);
    }
    mxd_free_transaction_v3(&m1);
    mxd_free_transaction_v3(&m2);

    /* I6. The digest of the unspent outputs: what the operator compares.
     * And the batch of a block is a durable write, whatever options the
     * database was opened with; a refused block writes nothing. */
    {
        uint8_t d0[64], d1[64], d2[64], d3[64];
        uint64_t n0 = 0, n1 = 0, sum0 = 0, sum1 = 0;
        CHECK(mxd_v12_utxo_report(d0, &n0, &sum0) == 0, "digest of the unspent outputs");
        unsigned long durable = mxd_state_view_durable_commits();
        build_transfer(&t, &alice, u[6], bob.addr, 2000, 0, 0);     /* spends more than the input holds */
        txset_add_tx(&s, &t);
        mxd_free_transaction(&t);
        offer(&s, MXD_ACCEPT_INVALID, "(a refused block)");
        txset_free(&s);
        CHECK(mxd_state_view_durable_commits() == durable, "a refused block makes no durable write");
        CHECK(mxd_v12_utxo_report(d1, NULL, NULL) == 0 && memcmp(d0, d1, 64) == 0, "a refused block does not move the digest");
        build_transfer(&t, &alice, u[6], bob.addr, 600, 400, 0);
        txset_add_tx(&s, &t);
        mxd_free_transaction(&t);
        offer(&s, MXD_ACCEPT_STORED, "(a block with one transfer)");
        txset_free(&s);
        CHECK(mxd_state_view_durable_commits() == durable + 1, "an accepted block is one durable write");
        CHECK(mxd_v12_utxo_report(d2, &n1, &sum1) == 0 && memcmp(d0, d2, 64) != 0, "an applied transfer moves it");
        CHECK(n1 == n0 + 1 && sum1 == sum0, "one output spent, two created, the same total");
        CHECK(mxd_prune_spent_utxos() == 0, "prune the spent records");
        CHECK(mxd_v12_utxo_report(d3, NULL, NULL) == 0 && memcmp(d2, d3, 64) == 0,
              "pruning spent records does not move it: nodes that pruned at different times still compare equal");
    }

    /* I8. The roots are recomputed on the acceptance path. A block that
     * keeps the header, the hash and the signature of another and carries
     * other transactions, or other validator scores, is refused; every other
     * rule would have let it through. */
    {
        mxd_block_t a, swapped;
        txset_t sa, sb;
        memset(&sa, 0, sizeof(sa)); memset(&sb, 0, sizeof(sb));
        build_transfer(&t, &alice, u[7], bob.addr, 600, 400, 0);
        txset_add_tx(&sa, &t);
        mxd_free_transaction(&t);
        build_transfer(&t, &alice, u[7], bob.addr, 500, 500, 0);
        txset_add_tx(&sb, &t);
        mxd_free_transaction(&t);
        load_tip(&tip);
        block_on(&a, &tip, &sa, 0);
        block_on(&swapped, &tip, &sb, 0);
        memcpy(swapped.merkle_root, a.merkle_root, 64);
        memcpy(swapped.contracts_state_root, a.contracts_state_root, 64);
        memcpy(swapped.block_hash, a.block_hash, 64);
        swapped.validation_chain[0] = a.validation_chain[0];
        CHECK(hash_matches(&swapped), "(the swapped block carries the hash of its header)");
        CHECK(mxd_accept_block(&swapped, NULL) == MXD_ACCEPT_INVALID,
              "transactions that are not the ones the Merkle root commits to are refused");
        mxd_free_block(&swapped);

        block_on(&swapped, &tip, &sa, 0);
        swapped.validator_scores[0].stake_amount += 1;
        CHECK(hash_matches(&swapped), "(the block with other scores carries the hash of its header)");
        CHECK(mxd_accept_block(&swapped, NULL) == MXD_ACCEPT_INVALID,
              "validator scores that are not the ones the block commits to are refused");
        mxd_free_block(&swapped);

        CHECK(mxd_accept_block(&a, NULL) == MXD_ACCEPT_STORED, "the block as its proposer built it is accepted");
        mxd_free_block(&a); mxd_free_block(&tip);
        txset_free(&sa); txset_free(&sb);
    }

    /* I7. A block this node cannot judge is not invalid. Two siblings X and
     * Y; the one with the lower hash is the chain, the other is kept as an
     * alternate. A child of the alternate makes its branch the longer one.
     * While this node lacks the key of the alternate's proposer the branch
     * cannot be evaluated; once it has the key, the same block is adopted. */
    {
        mxd_block_t x, y, child;
        load_tip(&tip);
        block_on(&x, &tip, NULL, 0);
        block_on(&y, &tip, NULL, 1);
        mxd_block_t *chain = memcmp(x.block_hash, y.block_hash, 64) < 0 ? &x : &y;
        mxd_block_t *alt = (chain == &x) ? &y : &x;
        CHECK(mxd_accept_block(chain, NULL) == MXD_ACCEPT_STORED, "the sibling with the lower hash is the chain");
        CHECK(mxd_accept_block(alt, NULL) == MXD_ACCEPT_ALTERNATE, "the other is kept as an alternate");

        uint32_t off = 0;
        if (memcmp(proposer_after(alt, 0)->addr, alt->proposer_id, 32) == 0) off = 1;
        block_on(&child, alt, NULL, off);
        CHECK(memcmp(child.proposer_id, alt->proposer_id, 32) != 0, "the child has another proposer");

        /* The key of the alternate's proposer is taken away from this node:
         * out of the registry in memory and out of the record on disk. */
        mxd_test_clear_validator_pubkeys();
        for (int i = 0; i <= NV; i++) {
            if (memcmp(V[i].addr, alt->proposer_id, 32) == 0) continue;
            CHECK(mxd_test_register_validator_pubkey(V[i].addr, V[i].pub, 32) == 0, "register key");
        }
        {
            char meta_key[42];
            memcpy(meta_key, "validator:", 10);
            memcpy(meta_key + 10, alt->proposer_id, 32);
            char *err = NULL;
            rocksdb_delete(mxd_get_rocksdb_db(), mxd_get_rocksdb_writeoptions(), meta_key, sizeof(meta_key), &err);
            CHECK(err == NULL, "drop the stored key");
        }
        uint32_t before = chain_count();
        CHECK(mxd_accept_block(&child, NULL) == MXD_ACCEPT_UNEVALUATED,
              "a branch with a block signed by a validator whose key this node lacks is not evaluated");
        stored_at(before - 1, &got);
        CHECK(chain_count() == before && memcmp(got.block_hash, chain->block_hash, 64) == 0, "the chain is unchanged");
        mxd_free_block(&got);

        CHECK(mxd_test_register_validator_pubkey(by_addr(alt->proposer_id)->addr, by_addr(alt->proposer_id)->pub, 32) == 0, "the key arrives");
        CHECK(mxd_accept_block(&child, NULL) == MXD_ACCEPT_STORED, "and the same block is then adopted: it had not been marked invalid");
        stored_at(child.height, &got);
        CHECK(memcmp(got.block_hash, child.block_hash, 64) == 0, "the longer branch is the chain");
        mxd_free_block(&got);
        mxd_free_block(&x); mxd_free_block(&y); mxd_free_block(&child); mxd_free_block(&tip);
    }

    /* I9. The same shape, and this time the read of a parent fails inside the
     * branch: the first read is the candidate's own parent, the second the
     * parent of the alternate while the branch is validated. Not invalid:
     * the same block is adopted when it is offered again. */
    {
        mxd_block_t x, y, child;
        load_tip(&tip);
        block_on(&x, &tip, NULL, 0);
        block_on(&y, &tip, NULL, 1);
        mxd_block_t *chain = memcmp(x.block_hash, y.block_hash, 64) < 0 ? &x : &y;
        mxd_block_t *alt = (chain == &x) ? &y : &x;
        CHECK(mxd_accept_block(chain, NULL) == MXD_ACCEPT_STORED, "the sibling with the lower hash is the chain");
        CHECK(mxd_accept_block(alt, NULL) == MXD_ACCEPT_ALTERNATE, "the other is kept as an alternate");
        block_on(&child, alt, NULL, 0);
        uint32_t before = chain_count();
        mxd_test_fail_parent_read(2);
        CHECK(mxd_accept_block(&child, NULL) == MXD_ACCEPT_UNEVALUATED,
              "a branch with a block whose parent cannot be read at that moment is not evaluated");
        mxd_test_fail_parent_read(0);
        CHECK(chain_count() == before, "the chain is unchanged");
        CHECK(mxd_accept_block(&child, NULL) == MXD_ACCEPT_STORED, "and the same block is adopted when it comes again: nothing was marked");
        mxd_free_block(&x); mxd_free_block(&y); mxd_free_block(&child); mxd_free_block(&tip);
    }

    mxd_close_blockchain_db();
}

/* ------------------------------------------------------------------------- */
static void test_boundary_parent(void) {
    SECTION("J: the first v12 block is judged against its parent as the parent's hash names it");
    mxd_set_devnet_v12_activation_height(2);
    CHECK(mxd_init_blockchain_db(DB_PATH "_bnd") == 0, "init DB");
    CHECK(mxd_init_transaction_validation() == 0, "init validation");
    CHECK(mxd_init_mempool() == 0, "init mempool");
    make_validators();
    make_oracles();

    txset_t s; memset(&s, 0, sizeof(s));
    uint8_t zero[64] = {0};
    mxd_block_t g, real, forged, first;
    genesis_state(&s, 1, 1);
    store_legacy(&g, zero, 0, &s);
    txset_free(&s);

    /* Block 1, the last pre-v12 block, as a peer serving the sync could
     * hand it over: its header and hash, and other validator scores. The
     * store path refuses it; a copy an earlier binary stored is found by the
     * history report and by the first v12 block. */
    new_block(&real, g.block_hash, 1, mxd_get_required_protocol_version(1, mxd_get_network_type()), V[0].addr);
    real.timestamp = 1700000001ULL;
    seal(&real);
    new_block(&forged, g.block_hash, 1, real.version, V[0].addr);
    forged.timestamp = real.timestamp;
    seal(&forged);
    CHECK(memcmp(forged.block_hash, real.block_hash, 64) == 0, "(same header, same hash)");
    for (uint32_t i = 0; i < forged.validator_scores_count; i++) {
        forged.validator_scores[i].stake_amount = 5000 - 100 * (uint64_t)i;     /* the order reversed */
    }
    CHECK(mxd_store_block(&forged) != 0 && chain_count() == 1,
          "a copy of block 1 whose scores are not the ones its hash commits to is not stored");
    {
        mxd_block_t other_body;
        new_block(&other_body, g.block_hash, 1, real.version, V[0].addr);
        other_body.timestamp = real.timestamp;
        seal(&other_body);
        uint8_t extra[8] = {0, 0, 0, 2, 1, 2, 3, 4};
        other_body.transaction_set_frozen = 0;
        CHECK(mxd_add_transaction(&other_body, extra, sizeof(extra)) == 0, "(an entry the header does not commit to)");
        CHECK(mxd_store_block(&other_body) != 0 && chain_count() == 1,
              "nor one with a transaction its header does not commit to");
        mxd_free_block(&other_body);

        mxd_block_t renamed;
        new_block(&renamed, g.block_hash, 1, real.version, V[0].addr);
        renamed.timestamp = real.timestamp;
        seal(&renamed);
        renamed.block_hash[0] ^= 1;
        CHECK(mxd_store_block(&renamed) != 0 && chain_count() == 1, "nor one that carries a hash that is not its own");
        mxd_free_block(&renamed);
    }
    CHECK(mxd_test_store_block_unconditional(&forged) == 0, "a copy of block 1 with other scores, stored by an earlier binary, is in the database");
    uint32_t checked = 0, mismatched = 0;
    CHECK(mxd_v12_history_report(&checked, &mismatched) == 0 && checked == 2 && mismatched == 1,
          "the history report finds the one stored block that does not match its own roots");

    block_on(&first, &real, NULL, 0);
    CHECK(mxd_accept_block(&first, NULL) == MXD_ACCEPT_UNEVALUATED,
          "the first v12 block is not evaluated against a parent whose scores are not the ones its hash commits to");
    CHECK(chain_count() == 2, "the chain does not move");

    CHECK(mxd_test_store_block_unconditional(&real) == 0, "the node fetches block 1 again");
    CHECK(mxd_v12_history_report(&checked, &mismatched) == 0 && checked == 2 && mismatched == 0,
          "and finds none once the block is the real one");
    CHECK(mxd_accept_block(&first, NULL) == MXD_ACCEPT_STORED, "and the same block is then accepted");

    mxd_free_block(&g); mxd_free_block(&real); mxd_free_block(&forged); mxd_free_block(&first);
    mxd_close_blockchain_db();
    mxd_set_devnet_v12_activation_height(0);

    /* J2. Testnet: its history has not been read, so the store path keeps the
     * behaviour it had there. */
    mxd_set_network_type(MXD_NETWORK_TESTNET);
    CHECK(mxd_init_blockchain_db(DB_PATH "_tn") == 0, "init DB");
    {
        mxd_block_t tg, t1;
        new_block(&tg, zero, 0, mxd_get_required_protocol_version(0, MXD_NETWORK_TESTNET), V[0].addr);
        seal(&tg);
        CHECK(mxd_store_block(&tg) == 0, "testnet: a genesis");
        new_block(&t1, tg.block_hash, 1, mxd_get_required_protocol_version(1, MXD_NETWORK_TESTNET), V[0].addr);
        seal(&t1);
        for (uint32_t i = 0; i < t1.validator_scores_count; i++) {
            t1.validator_scores[i].stake_amount = 5000 - 100 * (uint64_t)i;
        }
        CHECK(mxd_store_block(&t1) == 0 && chain_count() == 2,
              "testnet: a pre-v12 block is stored as before, whatever its roots say");
        mxd_free_block(&tg); mxd_free_block(&t1);
    }
    mxd_close_blockchain_db();
    mxd_set_network_type(MXD_NETWORK_DEVNET);
}

int main(void) {
    printf("=== Protocol v12 tests ===\n");
    remove_stale_db();
    test_activation_table();
    test_admission_table();
    test_checkpoint_table();
    test_hash_binds_height_and_entries();
    test_roots_are_recomputed();
    test_transaction_root();

    mxd_network_type_t saved_network = mxd_get_network_type();
    mxd_set_network_type(MXD_NETWORK_DEVNET);     /* v12 from genesis */
    mxd_set_devnet_v12_activation_height(0);
    test_authentication();
    test_order_comes_from_the_parent();
    test_proposer_window();
    test_transactions();
    test_bridge_rules();
    test_derived_state_rebuild();
    test_reorganization();
    test_history_and_startup();
    test_validator_admission();
    test_review_fixes();
    test_boundary_parent();
    mxd_test_clear_validator_pubkeys();
    mxd_set_network_type(saved_network);
    remove_stale_db();
    printf("\nAll protocol v12 tests passed.\n");
    return 0;
}
