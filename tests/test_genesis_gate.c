/*
 * test_genesis_gate.c — genesis coordination ends with the genesis block.
 *
 *   A. On a node that already holds a genesis block the four genesis messages
 *      (ANNOUNCE, SIGN_REQUEST, SIGN_RESPONSE, SYNC) have no effect: no
 *      pending member is added, no validator key is registered, and the node
 *      key does not sign.
 *   B. On a node without a genesis block (a network being started) the same
 *      messages are processed as before.
 */

#include "../include/mxd_blockchain.h"
#include "../include/mxd_blockchain_db.h"
#include "../include/mxd_rsc.h"
#include "../include/mxd_p2p.h"
#include "../include/mxd_crypto.h"
#include "../include/mxd_address.h"
#include "../include/mxd_domain_tags.h"
#include "../include/mxd_endian.h"
#include "../include/mxd_ntp.h"
#include "test_utils.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define DB_PATH "test_genesis_gate_db"

extern void mxd_genesis_message_handler(const char *address, uint16_t port,
                                        mxd_message_type_t type,
                                        const void *payload,
                                        size_t payload_length);

typedef struct {
    uint8_t pub[MXD_PUBKEY_MAX_LEN];
    uint8_t priv[MXD_PRIVKEY_MAX_LEN];
    uint8_t addr[32];
} identity_t;

static identity_t L, S, T, U;   /* local node and three other announcers */

static void remove_stale_db(void) {
    if (system("rm -rf " DB_PATH " " DB_PATH "_fresh") != 0) {
        printf("warning: could not remove stale test databases\n");
    }
}

static void make_identity(identity_t *id) {
    TEST_ASSERT(mxd_sig_keygen(MXD_SIGALG_ED25519, id->pub, id->priv) == 0, "keygen");
    TEST_ASSERT(mxd_derive_address(MXD_SIGALG_ED25519, id->pub, 32, id->addr) == 0, "derive address");
}

/* Signature of a genesis announce: MXD-CONS-1 || addr32 || pubkey || timestamp_be. */
static void sign_announce(const identity_t *id, uint64_t ts, uint8_t *sig, size_t *sig_len) {
    uint8_t msg[MXD_DOMAIN_TAG_CONS_LEN + 32 + 32 + 8];
    size_t o = 0;
    memcpy(msg + o, MXD_DOMAIN_TAG_CONS, MXD_DOMAIN_TAG_CONS_LEN); o += MXD_DOMAIN_TAG_CONS_LEN;
    memcpy(msg + o, id->addr, 32); o += 32;
    memcpy(msg + o, id->pub, 32); o += 32;
    uint64_t ts_be = mxd_htonll(ts);
    memcpy(msg + o, &ts_be, 8);
    *sig_len = MXD_SIGNATURE_MAX;
    TEST_ASSERT(mxd_sig_sign(MXD_SIGALG_ED25519, sig, sig_len, msg, sizeof(msg), id->priv) == 0, "sign announce");
}

static int announce(const identity_t *id) {
    uint8_t sig[MXD_SIGNATURE_MAX];
    size_t sig_len = 0;
    uint64_t ts = mxd_now_ms();
    sign_announce(id, ts, sig, &sig_len);
    return mxd_handle_genesis_announce(MXD_SIGALG_ED25519, id->addr, id->pub, 32, ts, sig, (uint16_t)sig_len);
}

/* The same announce as it arrives from a peer:
 * algo_id(1) + addr32(32) + pubkey_len(2) + pubkey + timestamp(8) + sig_len(2) + sig. */
static void announce_from_wire(const identity_t *id) {
    uint8_t sig[MXD_SIGNATURE_MAX];
    size_t sig_len = 0;
    uint64_t ts = mxd_now_ms();
    sign_announce(id, ts, sig, &sig_len);

    uint8_t payload[1 + 32 + 2 + 32 + 8 + 2 + 64];
    size_t o = 0;
    payload[o++] = MXD_SIGALG_ED25519;
    memcpy(payload + o, id->addr, 32); o += 32;
    uint16_t pk_len = htons(32);
    memcpy(payload + o, &pk_len, 2); o += 2;
    memcpy(payload + o, id->pub, 32); o += 32;
    uint64_t ts_be = mxd_htonll(ts);
    memcpy(payload + o, &ts_be, 8); o += 8;
    uint16_t sl = htons((uint16_t)sig_len);
    memcpy(payload + o, &sl, 2); o += 2;
    memcpy(payload + o, sig, sig_len); o += sig_len;
    mxd_genesis_message_handler("127.0.0.1", 9, MXD_MSG_GENESIS_ANNOUNCE, payload, o);
}

static int key_registered(const identity_t *id) {
    uint8_t buf[MXD_PUBKEY_MAX_LEN];
    size_t len = 0;
    return mxd_get_validator_public_key(id->addr, buf, sizeof(buf), &len) == 0;
}

static void fill_member(mxd_genesis_member_t *m, const identity_t *id) {
    memset(m, 0, sizeof(*m));
    memcpy(m->node_address, id->addr, 32);
    m->algo_id = MXD_SIGALG_ED25519;
    memcpy(m->public_key, id->pub, 32);
}

/* A sign request addressed to the local node, listing it among three members. */
static int sign_request(void) {
    static mxd_genesis_member_t members[3];
    fill_member(&members[0], &L);
    fill_member(&members[1], &S);
    fill_member(&members[2], &T);
    uint8_t digest[64];
    memset(digest, 0x5A, sizeof(digest));
    return mxd_handle_genesis_sign_request(L.addr, digest, S.addr, 0, members, 3);
}

static void store_genesis_block(void) {
    uint8_t prev[64] = {0};
    mxd_block_t g;
    memset(&g, 0, sizeof(g));
    TEST_ASSERT(mxd_init_block(&g, prev) == 0, "init genesis");
    g.version = 8;
    g.height = 0;
    g.timestamp = 1700000000ULL;
    TEST_ASSERT(mxd_calculate_block_hash(&g, g.block_hash) == 0, "hash genesis");
    TEST_ASSERT(mxd_store_block(&g) == 0, "store genesis");
    mxd_free_block(&g);
}

static void test_inert_with_chain(void) {
    TEST_START("A: genesis messages have no effect once block 0 is stored");
    store_genesis_block();
    TEST_ASSERT(mxd_genesis_block_stored() == 1, "the node holds a genesis block");
    TEST_ASSERT(mxd_get_pending_genesis_count() == 1, "only the local node is a pending member");

    TEST_ASSERT(announce(&S) == 0, "announce is accepted as a no-op");
    TEST_ASSERT(mxd_get_pending_genesis_count() == 1, "announce did not add a pending member");
    TEST_ASSERT(!key_registered(&S), "announce did not register a validator key");

    announce_from_wire(&T);
    TEST_ASSERT(mxd_get_pending_genesis_count() == 1, "announce from the wire did not add a pending member");
    TEST_ASSERT(!key_registered(&T), "announce from the wire did not register a validator key");

    TEST_ASSERT(sign_request() == 0, "sign request is accepted as a no-op");
    TEST_ASSERT(mxd_is_genesis_locked() == 0, "sign request was not honoured (member list not locked, nothing signed)");

    uint8_t digest[64]; memset(digest, 0x5A, sizeof(digest));
    uint8_t sig[64]; memset(sig, 0x01, sizeof(sig));
    TEST_ASSERT(mxd_handle_genesis_sign_response(S.addr, L.addr, digest, sig, sizeof(sig)) == 0, "sign response ignored");
    TEST_ASSERT(mxd_handle_genesis_sync(S.addr, 3, digest, mxd_now_ms()) == 0, "sync ignored");
    TEST_ASSERT(mxd_get_pending_genesis_count() == 1 && mxd_is_genesis_locked() == 0, "state unchanged");
    TEST_END("A");
}

static void test_fresh_network_still_coordinates(void) {
    TEST_START("B: without a genesis block the coordination works as before");
    mxd_close_blockchain_db();
    TEST_ASSERT(mxd_init_blockchain_db(DB_PATH "_fresh") == 0, "fresh DB");
    TEST_ASSERT(mxd_genesis_block_stored() == 0, "no genesis block");

    TEST_ASSERT(announce(&S) == 0, "announce accepted");
    TEST_ASSERT(mxd_get_pending_genesis_count() == 2, "announce added a pending member");
    TEST_ASSERT(key_registered(&S), "announce registered the member key");

    announce_from_wire(&T);
    TEST_ASSERT(mxd_get_pending_genesis_count() == 3, "announce from the wire added a pending member");
    TEST_ASSERT(key_registered(&T), "announce from the wire registered the member key");

    TEST_ASSERT(announce(&S) == 0 && mxd_get_pending_genesis_count() == 3, "a repeated announce is not added twice");

    uint8_t digest[64]; memset(digest, 0x5A, sizeof(digest));
    TEST_ASSERT(mxd_handle_genesis_sync(S.addr, 3, digest, mxd_now_ms()) == 0, "sync accepted");

    TEST_ASSERT(sign_request() == 0, "sign request honoured");
    TEST_ASSERT(mxd_is_genesis_locked() == 1, "member list locked by the sign request");
    TEST_ASSERT(sign_request() != 0, "a second sign request is refused (already signed)");

    TEST_ASSERT(announce(&U) == 0 && mxd_get_pending_genesis_count() == 3, "no member is added after the lock");
    TEST_END("B");
}

int main(void) {
    printf("=== Genesis coordination gate tests ===\n");
    remove_stale_db();
    mxd_test_clear_validator_pubkeys();

    make_identity(&L);
    make_identity(&S);
    make_identity(&T);
    make_identity(&U);

    TEST_ASSERT(mxd_init_blockchain_db(DB_PATH) == 0, "init DB");
    TEST_ASSERT(mxd_init_genesis_coordination(L.addr, L.pub, L.priv, MXD_SIGALG_ED25519) == 0, "init genesis coordination");

    test_inert_with_chain();
    test_fresh_network_still_coordinates();

    mxd_cleanup_genesis_coordination();
    mxd_close_blockchain_db();
    mxd_test_clear_validator_pubkeys();
    remove_stale_db();
    printf("\nAll genesis gate tests passed.\n");
    return 0;
}
