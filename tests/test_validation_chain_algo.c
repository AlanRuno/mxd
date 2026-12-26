/*
 * test_validation_chain_algo.c — block signatures are verified with the
 * algorithm of the validator's registered key.
 *
 * Checked on both verification paths: the per-signature admission
 * (mxd_add_validator_signature_to_block) and the whole-chain verification
 * (mxd_verify_validation_chain_crypto).
 *
 *   A. Honest chains of Ed25519 and ML-DSA-87 validators verify as before.
 *   B. A signature that declares an algorithm other than the one of the
 *      validator's registered key is refused, in both directions.
 *   C. A registered key whose length is not the one its algorithm requires
 *      cannot be used to verify anything.
 */

#include "../include/mxd_blockchain.h"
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

typedef struct {
    uint8_t algo;
    uint8_t pub[MXD_PUBKEY_MAX_LEN];
    uint8_t priv[MXD_PRIVKEY_MAX_LEN];
    uint8_t addr[32];
} validator_t;

static validator_t ed_a, ed_b, pq_a, pq_b;
static const uint64_t T0 = 1790000000000ULL;

static void make_validator(validator_t *v, uint8_t algo) {
    memset(v, 0, sizeof(*v));
    v->algo = algo;
    TEST_ASSERT(mxd_sig_keygen(algo, v->pub, v->priv) == 0, "keygen");
    TEST_ASSERT(mxd_derive_address(algo, v->pub, mxd_sig_pubkey_len(algo), v->addr) == 0, "derive address");
    TEST_ASSERT(mxd_test_register_validator_pubkey(v->addr, v->pub, mxd_sig_pubkey_len(algo)) == 0, "register key");
}

/* Pre-v11 block: the signer order is not part of whole-chain verification,
 * and with no validator table loaded the admission path skips it as well. */
static void init_block(mxd_block_t *b, uint64_t nonce) {
    uint8_t prev[64];
    memset(prev, 0x11, 64);
    memset(b, 0, sizeof(*b));
    TEST_ASSERT(mxd_init_block(b, prev) == 0, "init block");
    b->validation_capacity = 8;
    b->validation_chain = calloc(b->validation_capacity, sizeof(mxd_validator_signature_t));
    TEST_ASSERT(b->validation_chain != NULL, "alloc validation chain");
    b->version = MXD_PROTOCOL_VERSION_10;
    b->height = 70;
    b->timestamp = 1790000000ULL;
    b->nonce = nonce;
    TEST_ASSERT(mxd_calculate_block_hash(b, b->block_hash) == 0, "hash block");
}

/* Canonical consensus message for the next chain position, signed with `key` under `algo`. */
static void sign_next(const mxd_block_t *b, uint8_t algo, const uint8_t *key, uint64_t ts,
                      uint8_t *sig, size_t *sig_len) {
    uint8_t chain_hash[64];
    mxd_compute_chain_hash(b, b->validation_count, chain_hash);
    uint8_t msg[MXD_DOMAIN_TAG_CONS_LEN + 64 + 64 + 8];
    size_t o = 0;
    memcpy(msg + o, MXD_DOMAIN_TAG_CONS, MXD_DOMAIN_TAG_CONS_LEN); o += MXD_DOMAIN_TAG_CONS_LEN;
    memcpy(msg + o, b->block_hash, 64); o += 64;
    memcpy(msg + o, chain_hash, 64); o += 64;
    uint64_t ts_be = mxd_htonll(ts);
    memcpy(msg + o, &ts_be, 8);
    *sig_len = MXD_SIGNATURE_MAX;
    TEST_ASSERT(mxd_sig_sign(algo, sig, sig_len, msg, sizeof(msg), key) == 0, "sign");
}

/* Admission path, as for a signature received from a peer. */
static int admit(mxd_block_t *b, const uint8_t id[32], uint8_t declared_algo,
                 uint8_t sign_algo, const uint8_t *key, uint64_t ts) {
    static uint8_t sig[MXD_SIGNATURE_MAX];
    size_t sig_len = 0;
    sign_next(b, sign_algo, key, ts, sig, &sig_len);
    return mxd_add_validator_signature_to_block(b, id, ts, declared_algo, sig, (uint16_t)sig_len, b->validation_count);
}

/* Append without any check, as a block that arrives with its chain already attached. */
static void attach(mxd_block_t *b, const uint8_t id[32], uint8_t declared_algo,
                   uint8_t sign_algo, const uint8_t *key, uint64_t ts) {
    static uint8_t sig[MXD_SIGNATURE_MAX];
    size_t sig_len = 0;
    sign_next(b, sign_algo, key, ts, sig, &sig_len);
    TEST_ASSERT(mxd_add_validator_signature(b, id, ts, declared_algo, sig, (uint16_t)sig_len) == 0, "attach signature");
}

static void test_honest_chains(void) {
    TEST_START("A: honest Ed25519 and ML-DSA-87 signatures verify on both paths");
    mxd_block_t b;
    init_block(&b, 1);
    TEST_ASSERT(admit(&b, ed_a.addr, MXD_SIGALG_ED25519, MXD_SIGALG_ED25519, ed_a.priv, T0) == 0, "Ed25519 validator admitted");
    TEST_ASSERT(admit(&b, pq_a.addr, MXD_SIGALG_DILITHIUM5, MXD_SIGALG_DILITHIUM5, pq_a.priv, T0 + 1) == 0, "ML-DSA-87 validator admitted");
    TEST_ASSERT(admit(&b, ed_b.addr, MXD_SIGALG_ED25519, MXD_SIGALG_ED25519, ed_b.priv, T0 + 2) == 0, "second Ed25519 validator admitted");
    TEST_ASSERT(admit(&b, pq_b.addr, MXD_SIGALG_DILITHIUM5, MXD_SIGALG_DILITHIUM5, pq_b.priv, T0 + 3) == 0, "second ML-DSA-87 validator admitted");
    TEST_ASSERT(b.validation_count == 4, "four signatures");
    TEST_ASSERT(mxd_verify_validation_chain_crypto(&b) == 0, "whole-chain verification accepts the mixed chain");
    mxd_free_block(&b);

    uint8_t algo = 0;
    static uint8_t key[MXD_PUBKEY_MAX_LEN];
    TEST_ASSERT(mxd_get_validator_verification_key(pq_a.addr, key, sizeof(key), &algo) == 0 && algo == MXD_SIGALG_DILITHIUM5,
                "registered ML-DSA-87 key reported with its algorithm");
    TEST_ASSERT(mxd_get_validator_verification_key(ed_a.addr, key, sizeof(key), &algo) == 0 && algo == MXD_SIGALG_ED25519,
                "registered Ed25519 key reported with its algorithm");
    uint8_t stranger[32];
    memset(stranger, 0xEE, 32);
    TEST_ASSERT(mxd_get_validator_verification_key(stranger, key, sizeof(key), &algo) != 0, "unknown validator has no key");
    TEST_END("A");
}

static void test_declared_algorithm_must_match(void) {
    TEST_START("B: a signature declaring another algorithm than the registered key is refused");
    mxd_block_t b;

    /* An ML-DSA-87 validator "signing" with an Ed25519 signature (made with an
     * unrelated Ed25519 key: nobody can produce one for the truncated key). */
    init_block(&b, 2);
    TEST_ASSERT(admit(&b, pq_a.addr, MXD_SIGALG_ED25519, MXD_SIGALG_ED25519, ed_a.priv, T0) != 0,
                "admission: Ed25519 signature for an ML-DSA-87 validator refused");
    TEST_ASSERT(b.validation_count == 0, "nothing appended");
    attach(&b, pq_a.addr, MXD_SIGALG_ED25519, MXD_SIGALG_ED25519, ed_a.priv, T0);
    TEST_ASSERT(mxd_verify_validation_chain_crypto(&b) != 0, "whole chain: Ed25519 signature for an ML-DSA-87 validator refused");
    mxd_free_block(&b);

    /* The other direction, with the worst case for a verifier that trusts the
     * declared algorithm: an Ed25519 validator whose 32 key bytes equal the
     * first 32 bytes of another validator's ML-DSA-87 key, and that other
     * validator signing in its name right after signing for itself. */
    validator_t victim;
    memset(&victim, 0, sizeof(victim));
    victim.algo = MXD_SIGALG_ED25519;
    memcpy(victim.pub, pq_a.pub, 32);
    TEST_ASSERT(mxd_derive_address(MXD_SIGALG_ED25519, victim.pub, 32, victim.addr) == 0, "derive address");
    TEST_ASSERT(mxd_test_register_validator_pubkey(victim.addr, victim.pub, 32) == 0, "register key");

    init_block(&b, 3);
    attach(&b, pq_a.addr, MXD_SIGALG_DILITHIUM5, MXD_SIGALG_DILITHIUM5, pq_a.priv, T0);
    attach(&b, victim.addr, MXD_SIGALG_DILITHIUM5, MXD_SIGALG_DILITHIUM5, pq_a.priv, T0 + 1);
    TEST_ASSERT(mxd_verify_validation_chain_crypto(&b) != 0, "whole chain: ML-DSA-87 signature for an Ed25519 validator refused");
    mxd_free_block(&b);

    init_block(&b, 4);
    static uint8_t sig0[MXD_SIGNATURE_MAX], sig1[MXD_SIGNATURE_MAX];
    size_t len0 = 0, len1 = 0;
    sign_next(&b, MXD_SIGALG_DILITHIUM5, pq_a.priv, T0, sig0, &len0);
    mxd_block_t after0 = b;                                  /* view of the chain once position 0 is in */
    after0.validation_chain = calloc(1, sizeof(mxd_validator_signature_t));
    TEST_ASSERT(after0.validation_chain != NULL, "alloc");
    after0.validation_capacity = 1;
    TEST_ASSERT(mxd_add_validator_signature(&after0, pq_a.addr, T0, MXD_SIGALG_DILITHIUM5, sig0, (uint16_t)len0) == 0, "preview");
    sign_next(&after0, MXD_SIGALG_DILITHIUM5, pq_a.priv, T0 + 1, sig1, &len1);
    free(after0.validation_chain);
    /* Both signatures ready: the two admissions run back to back. */
    TEST_ASSERT(mxd_add_validator_signature_to_block(&b, pq_a.addr, T0, MXD_SIGALG_DILITHIUM5, sig0, (uint16_t)len0, 0) == 0,
                "admission: the ML-DSA-87 validator's own signature");
    TEST_ASSERT(mxd_add_validator_signature_to_block(&b, victim.addr, T0 + 1, MXD_SIGALG_DILITHIUM5, sig1, (uint16_t)len1, 1) != 0,
                "admission: its ML-DSA-87 signature in the Ed25519 validator's name refused");
    TEST_ASSERT(b.validation_count == 1, "only the genuine signature is in the chain");
    mxd_free_block(&b);
    TEST_END("B");
}

static void test_key_length_must_match(void) {
    TEST_START("C: a registered key of the wrong length for its algorithm verifies nothing");
    /* 33 bytes registered for a validator: treated as Ed25519, whose keys are 32 bytes.
     * The signer holds the Ed25519 key formed by the first 32 of them. */
    validator_t odd;
    memset(&odd, 0, sizeof(odd));
    TEST_ASSERT(mxd_sig_keygen(MXD_SIGALG_ED25519, odd.pub, odd.priv) == 0, "keygen");
    odd.pub[32] = 0x7F;
    memset(odd.addr, 0xC3, 32);
    TEST_ASSERT(mxd_test_register_validator_pubkey(odd.addr, odd.pub, 33) == 0, "register a 33-byte key");

    uint8_t algo = 0;
    static uint8_t key[MXD_PUBKEY_MAX_LEN];
    TEST_ASSERT(mxd_get_validator_verification_key(odd.addr, key, sizeof(key), &algo) != 0, "no verification key for it");

    mxd_block_t b;
    init_block(&b, 5);
    TEST_ASSERT(admit(&b, odd.addr, MXD_SIGALG_ED25519, MXD_SIGALG_ED25519, odd.priv, T0) != 0, "admission refused");
    attach(&b, odd.addr, MXD_SIGALG_ED25519, MXD_SIGALG_ED25519, odd.priv, T0);
    TEST_ASSERT(mxd_verify_validation_chain_crypto(&b) != 0, "whole-chain verification refused");
    mxd_free_block(&b);
    TEST_END("C");
}

int main(void) {
    printf("=== Validation chain algorithm binding tests ===\n");
    mxd_test_clear_validator_pubkeys();
    make_validator(&ed_a, MXD_SIGALG_ED25519);
    make_validator(&ed_b, MXD_SIGALG_ED25519);
    make_validator(&pq_a, MXD_SIGALG_DILITHIUM5);
    make_validator(&pq_b, MXD_SIGALG_DILITHIUM5);

    test_honest_chains();
    test_declared_algorithm_must_match();
    test_key_length_must_match();

    mxd_test_clear_validator_pubkeys();
    printf("\nAll validation chain algorithm binding tests passed.\n");
    return 0;
}
