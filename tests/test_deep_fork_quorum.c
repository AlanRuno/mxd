/*
 * test_deep_fork_quorum.c — deep-fork recovery certifies against the local validator set.
 *
 * A fork candidate deeper than MXD_MAX_REORG_DEPTH makes the node truncate its
 * chain to the common ancestor only when the candidate is quorum-certified.
 * The quorum is taken over the validator set this node has committed at the
 * common ancestor, and only signatures of its members count; what the
 * candidate declares about its own validator set is not used.
 *
 *   A. A candidate that declares a one-member set and carries one valid
 *      signature of a registered key outside the local set is refused.
 *   B. So is one with many signatures, none (or too few) from the local set.
 *   C. A candidate signed by a quorum of the local set triggers the recovery.
 */

#include "../include/mxd_blockchain.h"
#include "../include/mxd_blockchain_db.h"
#include "../include/mxd_fork_choice.h"
#include "../include/mxd_rsc.h"
#include "../include/mxd_protocol_version.h"
#include "../include/mxd_crypto.h"
#include "../include/mxd_address.h"
#include "../include/mxd_domain_tags.h"
#include "../include/mxd_endian.h"
#include "test_utils.h"

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define DB_PATH "test_deep_fork_quorum_db"
#define NV 5            /* local committed validator set: quorum is 4 */
#define NX 5            /* registered keys that are not validators */
#define CHAIN_LEN 14    /* heights 0..13 */
#define FORK_HEIGHT 2   /* candidate replaces height 2: 12 blocks would be demoted */

typedef struct {
    uint8_t pub[32];
    uint8_t priv[64];
    uint8_t addr[32];
} signer_t;

static signer_t V[NV], X[NX];
static uint8_t hash_at[CHAIN_LEN][64];

static void make_key(signer_t *k) {
    TEST_ASSERT(mxd_sig_keygen(MXD_SIGALG_ED25519, k->pub, k->priv) == 0, "keygen");
    TEST_ASSERT(mxd_derive_address(MXD_SIGALG_ED25519, k->pub, 32, k->addr) == 0, "derive address");
    TEST_ASSERT(mxd_test_register_validator_pubkey(k->addr, k->pub, 32) == 0, "register key");
}

static void set_scores(mxd_block_t *b, const signer_t *members, uint32_t count) {
    b->validator_scores = calloc(count, sizeof(mxd_validator_score_entry_t));
    TEST_ASSERT(b->validator_scores != NULL, "alloc scores");
    b->validator_scores_count = count;
    b->validator_scores_capacity = count;
    for (uint32_t i = 0; i < count; i++) {
        memcpy(b->validator_scores[i].validator_address, members[i].addr, 32);
        b->validator_scores[i].stake_amount = 1000 + 100 * (uint64_t)i;
        b->validator_scores[i].blocks_since_joined = 1;
    }
    TEST_ASSERT(mxd_calculate_validator_scores_root(b, b->validator_scores_root) == 0, "scores root");
}

static void init_block(mxd_block_t *b, const uint8_t prev[64], uint32_t height, uint64_t nonce,
                       const signer_t *declared_set, uint32_t declared_count) {
    memset(b, 0, sizeof(*b));
    TEST_ASSERT(mxd_init_block(b, prev) == 0, "init block");
    b->validation_capacity = 12;
    b->validation_chain = calloc(b->validation_capacity, sizeof(mxd_validator_signature_t));
    TEST_ASSERT(b->validation_chain != NULL, "alloc validation chain");
    b->version = MXD_PROTOCOL_VERSION_10;
    b->height = height;
    b->timestamp = 1790000000ULL + height;
    b->nonce = nonce;
    set_scores(b, declared_set, declared_count);
    TEST_ASSERT(mxd_calculate_block_hash(b, b->block_hash) == 0, "hash block");
}

static void sign_block(mxd_block_t *b, const signer_t *k) {
    uint8_t chain_hash[64];
    mxd_compute_chain_hash(b, b->validation_count, chain_hash);
    uint8_t msg[MXD_DOMAIN_TAG_CONS_LEN + 64 + 64 + 8];
    size_t o = 0;
    memcpy(msg + o, MXD_DOMAIN_TAG_CONS, MXD_DOMAIN_TAG_CONS_LEN); o += MXD_DOMAIN_TAG_CONS_LEN;
    memcpy(msg + o, b->block_hash, 64); o += 64;
    memcpy(msg + o, chain_hash, 64); o += 64;
    uint64_t ts = 1790000000000ULL + b->validation_count;
    uint64_t ts_be = mxd_htonll(ts);
    memcpy(msg + o, &ts_be, 8);
    uint8_t sig[MXD_SIGNATURE_MAX];
    size_t sig_len = sizeof(sig);
    TEST_ASSERT(mxd_sig_sign(MXD_SIGALG_ED25519, sig, &sig_len, msg, sizeof(msg), k->priv) == 0, "sign");
    TEST_ASSERT(mxd_add_validator_signature(b, k->addr, ts, MXD_SIGALG_ED25519, sig, (uint16_t)sig_len) == 0, "add signature");
}

/* The local chain: every block commits the same five validators. */
static void store_local_chain(void) {
    uint8_t prev[64] = {0};
    for (uint32_t h = 0; h < CHAIN_LEN; h++) {
        mxd_block_t b;
        init_block(&b, prev, h, h, V, NV);
        TEST_ASSERT(mxd_store_block(&b) == 0, "store local block");
        memcpy(hash_at[h], b.block_hash, 64);
        memcpy(prev, b.block_hash, 64);
        mxd_free_block(&b);
    }
}

static uint32_t chain_height(void) {
    uint32_t h = 0;
    TEST_ASSERT(mxd_get_blockchain_height(&h) == 0, "read height");
    return h;
}

/* Candidate at FORK_HEIGHT on top of the local block below it, declaring
 * `declared` as its validator set and signed by the given keys, in order. */
static int offer_candidate(uint64_t nonce, const signer_t *declared, uint32_t declared_count,
                           const signer_t **signers, uint32_t signer_count) {
    mxd_block_t c;
    init_block(&c, hash_at[FORK_HEIGHT - 1], FORK_HEIGHT, nonce, declared, declared_count);
    for (uint32_t i = 0; i < signer_count; i++) sign_block(&c, signers[i]);
    TEST_ASSERT(mxd_verify_validation_chain_crypto(&c) == 0, "every signature of the candidate is genuine");
    int rc = mxd_store_block(&c);
    mxd_free_block(&c);
    return rc;
}

static void expect_chain_intact(const char *what) {
    printf("  %s: height=%u\n", what, chain_height());
    TEST_ASSERT(chain_height() == CHAIN_LEN, "chain not truncated");
    TEST_ASSERT(mxd_block_exists_at_height(CHAIN_LEN - 1) == 1, "tip still in place");
    mxd_block_t at;
    memset(&at, 0, sizeof(at));
    TEST_ASSERT(mxd_retrieve_block_by_height(FORK_HEIGHT, &at) == 0 &&
                memcmp(at.block_hash, hash_at[FORK_HEIGHT], 64) == 0, "the local block still holds the forked height");
    mxd_free_block(&at);
}

static void test_self_declared_set_is_ignored(void) {
    TEST_START("A: a one-member set declared by the candidate certifies nothing");
    const signer_t *signers[] = { &X[0] };
    int rc = offer_candidate(1001, X, 1, signers, 1);
    TEST_ASSERT(rc != 0, "candidate refused");
    expect_chain_intact("after the self-certified candidate");
    TEST_END("A");
}

static void test_outsider_signatures_do_not_count(void) {
    TEST_START("B: signatures from outside the local validator set do not make a quorum");
    const signer_t *outsiders[] = { &X[0], &X[1], &X[2], &X[3], &X[4] };
    TEST_ASSERT(offer_candidate(1002, X, NX, outsiders, NX) != 0, "five outsider signatures refused");
    expect_chain_intact("after five outsider signatures");

    /* Declares the genuine set, but only three of its members signed. */
    const signer_t *mixed[] = { &V[0], &V[1], &V[2], &X[0], &X[1] };
    TEST_ASSERT(offer_candidate(1003, V, NV, mixed, 5) != 0, "three local signatures plus two outsiders refused");
    expect_chain_intact("after three local and two outsider signatures");

    const signer_t *three[] = { &V[0], &V[1], &V[2] };
    TEST_ASSERT(offer_candidate(1004, V, 3, three, 3) != 0, "three local signatures over a declared set of three refused");
    expect_chain_intact("after a shrunken declared set");
    TEST_END("B");
}

static void test_local_quorum_recovers(void) {
    TEST_START("C: a candidate signed by a quorum of the local set triggers the recovery");
    const signer_t *quorum[] = { &V[0], &V[1], &V[2], &V[3] };
    TEST_ASSERT(mxd_quorum_threshold(NV) == 4, "quorum of five is four");
    TEST_ASSERT(offer_candidate(1005, V, NV, quorum, 4) == 0, "certified candidate accepted");
    printf("  after the certified candidate: height=%u\n", chain_height());
    TEST_ASSERT(chain_height() == FORK_HEIGHT, "chain truncated to the common ancestor");
    TEST_ASSERT(mxd_block_exists_at_height(FORK_HEIGHT - 1) == 1, "ancestor kept");
    TEST_ASSERT(mxd_block_exists_at_height(FORK_HEIGHT) == 0, "forked height emptied for resync");
    TEST_END("C");
}

int main(void) {
    printf("=== Deep-fork certification tests ===\n");
    if (system("rm -rf " DB_PATH) != 0) {
        printf("warning: could not remove stale test database\n");
    }
    mxd_network_type_t saved = mxd_get_network_type();
    mxd_set_network_type(MXD_NETWORK_DEVNET);
    /* The local chain of this test is built from unsigned v11 blocks; keep
     * devnet below the v12 activation so storing them is judged by v11. */
    mxd_set_devnet_v12_activation_height(UINT32_MAX);

    mxd_test_clear_validator_pubkeys();
    for (int i = 0; i < NV; i++) make_key(&V[i]);
    for (int i = 0; i < NX; i++) make_key(&X[i]);

    TEST_ASSERT(mxd_init_blockchain_db(DB_PATH) == 0, "init DB");
    store_local_chain();
    TEST_ASSERT(chain_height() == CHAIN_LEN, "local chain stored");
    TEST_ASSERT(CHAIN_LEN - 1 - (FORK_HEIGHT - 1) > MXD_MAX_REORG_DEPTH, "the fork is deeper than the reorg cap");

    test_self_declared_set_is_ignored();
    test_outsider_signatures_do_not_count();
    test_local_quorum_recovers();

    mxd_close_blockchain_db();
    mxd_test_clear_validator_pubkeys();
    mxd_set_devnet_v12_activation_height(0);
    mxd_set_network_type(saved);
    if (system("rm -rf " DB_PATH) != 0) {
        printf("warning: could not remove test database\n");
    }
    printf("\nAll deep-fork certification tests passed.\n");
    return 0;
}
