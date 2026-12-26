/*
 * test_genesis_sign_response.c — genesis sign response with an ML-DSA-87 key.
 *
 * A node whose identity is ML-DSA-87 answers a GENESIS_SIGN_REQUEST with a
 * 4627-byte signature. The response is assembled on the stack, so the buffer
 * must hold the largest supported signature; the Ed25519 case (64 bytes) is
 * kept as a control. Run under AddressSanitizer to catch any write past the
 * buffer.
 */

#include "../include/mxd_blockchain.h"
#include "../include/mxd_rsc.h"
#include "../include/mxd_crypto.h"
#include "../include/mxd_address.h"
#include "test_utils.h"

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct {
    uint8_t algo;
    uint8_t pub[MXD_PUBKEY_MAX_LEN];
    uint8_t priv[MXD_PRIVKEY_MAX_LEN];
    uint8_t addr[32];
} identity_t;

static void make_identity(identity_t *id, uint8_t algo) {
    memset(id, 0, sizeof(*id));
    id->algo = algo;
    TEST_ASSERT(mxd_sig_keygen(algo, id->pub, id->priv) == 0, "keygen");
    TEST_ASSERT(mxd_derive_address(algo, id->pub, mxd_sig_pubkey_len(algo), id->addr) == 0, "derive address");
}

static void fill_member(mxd_genesis_member_t *m, const identity_t *id) {
    memset(m, 0, sizeof(*m));
    memcpy(m->node_address, id->addr, 32);
    m->algo_id = id->algo;
    memcpy(m->public_key, id->pub, mxd_sig_pubkey_len(id->algo));
}

/* The handler signs at most once per process, so each case runs in a child. */
static int run_case(uint8_t local_algo) {
    fflush(stdout);
    pid_t pid = fork();
    TEST_ASSERT(pid >= 0, "fork");
    if (pid == 0) {
        static identity_t local, a, b;
        static mxd_genesis_member_t members[3];
        make_identity(&local, local_algo);
        make_identity(&a, MXD_SIGALG_ED25519);
        make_identity(&b, MXD_SIGALG_ED25519);
        if (mxd_init_genesis_coordination(local.addr, local.pub, local.priv, local_algo) != 0) _exit(10);
        fill_member(&members[0], &a);
        fill_member(&members[1], &local);
        fill_member(&members[2], &b);
        uint8_t digest[64];
        memset(digest, 0x3C, sizeof(digest));
        if (mxd_handle_genesis_sign_request(local.addr, digest, a.addr, 0, members, 3) != 0) _exit(11);
        if (mxd_is_genesis_locked() != 1) _exit(12);
        _exit(0);
    }
    int status = 0;
    TEST_ASSERT(waitpid(pid, &status, 0) == pid, "waitpid");
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    printf("  child terminated by signal %d\n", WIFSIGNALED(status) ? WTERMSIG(status) : -1);
    return -1;
}

int main(void) {
    printf("=== Genesis sign response buffer tests ===\n");

    TEST_START("Ed25519 identity answers a genesis sign request");
    TEST_ASSERT(run_case(MXD_SIGALG_ED25519) == 0, "request signed and answered");
    TEST_END("Ed25519");

    TEST_START("ML-DSA-87 identity answers a genesis sign request");
    TEST_ASSERT(mxd_sig_signature_len(MXD_SIGALG_DILITHIUM5) <= MXD_SIGNATURE_MAX, "largest signature fits MXD_SIGNATURE_MAX");
    TEST_ASSERT(run_case(MXD_SIGALG_DILITHIUM5) == 0, "request signed and answered without overrunning the response buffer");
    TEST_END("ML-DSA-87");

    printf("\nAll genesis sign response tests passed.\n");
    return 0;
}
