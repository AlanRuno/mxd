/*
 * test_p2p_peers_payload.c — the PEERS reply never outgrows its buffer.
 *
 * mxd_p2p_build_peers_payload is what both GET_PEERS handlers use to answer.
 * The reply is capped at MXD_PEERS_PER_MESSAGE entries and the buffer is
 * sized for that cap, so with more active peers than the cap the builder has
 * to stop at the cap. Run under AddressSanitizer: any write past the buffer
 * aborts the test.
 */

#include "../include/mxd_p2p.h"
#include "../include/mxd_dht.h"
#include "test_utils.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static mxd_dht_node_t peers[MXD_MAX_PEERS];

/* Peer i: a 255-character address, a distinct port, a network type of `nt_len` characters. */
static void fill_peer(mxd_dht_node_t *p, size_t i, size_t nt_len, int active) {
    memset(p, 0, sizeof(*p));
    memset(p->address, 'a' + (int)(i % 26), sizeof(p->address) - 1);
    snprintf(p->address, sizeof(p->address), "peer-%03zu", i);
    p->address[strlen(p->address)] = '.';                    /* keep the full 255 characters */
    p->port = (uint16_t)(10000 + i);
    p->active = active;
    memset(p->network_type, 'n', nt_len);                    /* nt_len == 32 leaves no terminator */
}

/* Walk the payload like a receiver does; returns the number of entries, or -1 if malformed. */
static int parse(const uint8_t *payload, size_t len, size_t expect_nt_len, const size_t *expect_index) {
    if (len < 4) return -1;
    uint32_t count_be;
    memcpy(&count_be, payload, 4);
    uint32_t count = ntohl(count_be);
    size_t off = 4;
    for (uint32_t k = 0; k < count; k++) {
        if (off + 256 + 2 + 1 > len) return -1;
        const mxd_dht_node_t *src = &peers[expect_index[k]];
        if (memcmp(payload + off, src->address, 256) != 0) return -1;
        off += 256;
        uint16_t port_be;
        memcpy(&port_be, payload + off, 2);
        if (ntohs(port_be) != src->port) return -1;
        off += 2;
        size_t nt_len = payload[off];
        off += 1;
        if (nt_len != expect_nt_len || off + nt_len > len) return -1;
        if (memcmp(payload + off, src->network_type, nt_len) != 0) return -1;
        off += nt_len;
    }
    return (off == len) ? (int)count : -1;
}

static void check(size_t total, size_t nt_len, int every_other_inactive, size_t expect_count) {
    size_t expect_index[MXD_MAX_PEERS];
    size_t active = 0;
    for (size_t i = 0; i < total; i++) {
        int is_active = every_other_inactive ? (int)(i % 2) : 1;
        fill_peer(&peers[i], i, nt_len, is_active);
        if (is_active) expect_index[active++] = i;
    }

    size_t len = 0, count = 0;
    uint8_t *payload = mxd_p2p_build_peers_payload(peers, total, &len, &count);
    TEST_ASSERT(payload != NULL, "payload built");
    printf("  total=%zu active=%zu network_type_len=%zu -> entries=%zu, %zu bytes\n", total, active, nt_len, count, len);
    TEST_ASSERT(count == expect_count, "entry count");
    TEST_ASSERT(count <= MXD_PEERS_PER_MESSAGE, "never more than the cap");
    TEST_ASSERT(len == 4 + count * (256 + 2 + 1 + nt_len), "length matches the entries written");
    TEST_ASSERT(len <= 4 + MXD_PEERS_PER_MESSAGE * MXD_PEERS_ENTRY_MAX_SIZE, "length within the reply bound");
    TEST_ASSERT(parse(payload, len, nt_len, expect_index) == (int)count, "count field and entries agree; entries are the first active peers, in order");
    free(payload);
}

int main(void) {
    printf("=== PEERS payload tests ===\n");

    TEST_START("fewer active peers than the cap");
    check(0, 7, 0, 0);
    check(1, 7, 0, 1);
    check(10, 7, 1, 5);
    check(MXD_PEERS_PER_MESSAGE, 7, 0, MXD_PEERS_PER_MESSAGE);
    TEST_END("below the cap");

    TEST_START("more active peers than the cap");
    check(MXD_PEERS_PER_MESSAGE + 1, 7, 0, MXD_PEERS_PER_MESSAGE);
    check(110, 7, 0, MXD_PEERS_PER_MESSAGE);                 /* first size that overran with a 7-char network type */
    check(MXD_MAX_PEERS, 7, 0, MXD_PEERS_PER_MESSAGE);       /* full table */
    check(MXD_MAX_PEERS, 7, 1, MXD_PEERS_PER_MESSAGE);       /* 128 active, interleaved with inactive ones */
    TEST_END("above the cap");

    TEST_START("largest entries");
    check(MXD_MAX_PEERS, 31, 0, MXD_PEERS_PER_MESSAGE);      /* longest terminated network type */
    check(MXD_MAX_PEERS, 32, 0, MXD_PEERS_PER_MESSAGE);      /* field without a terminator */
    check(MXD_MAX_PEERS, 0, 0, MXD_PEERS_PER_MESSAGE);       /* empty network type */
    TEST_END("largest entries");

    size_t len = 123;
    TEST_ASSERT(mxd_p2p_build_peers_payload(NULL, 5, &len, NULL) == NULL && len == 0, "NULL peer array refused");

    printf("\nAll PEERS payload tests passed.\n");
    return 0;
}
