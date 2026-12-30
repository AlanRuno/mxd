/*
 * test_p2p_send_budget.c — a send to a peer never waits on that peer for
 * longer than it is told to.
 *
 * mxd_p2p_write_bounded() is the loop that writes every frame the node sends
 * to a peer, with the limits given by the caller. Each case connects two TCP
 * sockets over the loopback interface: this thread writes at one end with
 * that function, and the other end plays the peer.
 *
 *   A. The peer reads: everything is written, byte for byte.
 *   B. The peer never reads: the write gives up after the stall limit with
 *      ETIMEDOUT, long before its budget is spent.
 *   C. The peer keeps reading a little, never enough: the write gives up
 *      when its budget is spent, and not before.
 *   D. The peer reads slowly but steadily, with large socket buffers: the
 *      write is not taken for a stalled one, and everything is written.
 *   E. The peer has closed the connection: the write fails, and the process
 *      gets no SIGPIPE.
 *   F. Nothing to write succeeds; a descriptor that is not open fails.
 *
 * Before this function a send used a blocking send() in a loop. On a socket
 * without a send timeout (every accepted connection) it waited for as long as
 * the peer stayed connected without reading.
 */

#include "../include/mxd_p2p.h"
#include "test_utils.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define SMALL_BUFFER 16384  /* socket buffers of the cases with a slow peer */

/* Two connected TCP sockets over loopback: *writer and *peer. With `small`
 * both ends get small buffers, so that a write of a few megabytes cannot
 * simply disappear into the kernel. */
static void tcp_pair(int *writer, int *peer, int small) {
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    TEST_ASSERT(listener >= 0, "listener socket");
    int size = SMALL_BUFFER;
    if (small) {
        /* The accepted socket inherits the receive buffer of the listener. */
        TEST_ASSERT(setsockopt(listener, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)) == 0, "listener buffer");
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    TEST_ASSERT(bind(listener, (struct sockaddr *)&addr, sizeof(addr)) == 0, "bind");
    TEST_ASSERT(listen(listener, 1) == 0, "listen");
    socklen_t len = sizeof(addr);
    TEST_ASSERT(getsockname(listener, (struct sockaddr *)&addr, &len) == 0, "getsockname");

    *writer = socket(AF_INET, SOCK_STREAM, 0);
    TEST_ASSERT(*writer >= 0, "writer socket");
    if (small) {
        TEST_ASSERT(setsockopt(*writer, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)) == 0, "writer buffer");
    }
    TEST_ASSERT(connect(*writer, (struct sockaddr *)&addr, sizeof(addr)) == 0, "connect");
    *peer = accept(listener, NULL, NULL);
    TEST_ASSERT(*peer >= 0, "accept");
    close(listener);
}

static uint8_t *pattern(size_t n) {
    uint8_t *data = malloc(n);
    TEST_ASSERT(data != NULL, "alloc pattern");
    for (size_t i = 0; i < n; i++) {
        data[i] = (uint8_t)((i * 131u + (i >> 9)) & 0xff);
    }
    return data;
}

/* ---- the peer, as a thread ---- */

typedef struct {
    int fd;
    size_t chunk;         /* bytes taken per read */
    int pause_ms;         /* pause between reads; 0 reads as fast as it can */
    atomic_int stop;      /* set by the test to end a slow peer */
    uint8_t *copy;        /* where to keep what was read, or NULL */
    size_t copy_cap;
    size_t total;         /* bytes read; valid once the thread is joined */
} peer_t;

static void *peer_reads(void *arg) {
    peer_t *p = arg;
    uint8_t *buf = malloc(p->chunk);
    TEST_ASSERT(buf != NULL, "alloc peer buffer");
    while (!atomic_load(&p->stop)) {
        ssize_t n = recv(p->fd, buf, p->chunk, 0);
        if (n <= 0) {
            break;
        }
        if (p->copy && p->total + (size_t)n <= p->copy_cap) {
            memcpy(p->copy + p->total, buf, (size_t)n);
        }
        p->total += (size_t)n;
        if (p->pause_ms > 0) {
            usleep((useconds_t)p->pause_ms * 1000);
        }
    }
    free(buf);
    return NULL;
}

/* ---- cases ---- */

static void test_peer_reads_everything(void) {
    TEST_START("A. the peer reads: everything is written");
    const size_t n = 8u * 1024 * 1024;
    int writer, peer;
    tcp_pair(&writer, &peer, 0);
    uint8_t *data = pattern(n);
    peer_t p = { .fd = peer, .chunk = 65536, .copy = malloc(n), .copy_cap = n };
    TEST_ASSERT(p.copy != NULL, "alloc copy");
    pthread_t th;
    TEST_ASSERT(pthread_create(&th, NULL, peer_reads, &p) == 0, "peer thread");

    uint64_t t0 = get_current_time_ms();
    int rc = mxd_p2p_write_bounded(writer, data, n, 2000, 20000);
    uint64_t took = get_current_time_ms() - t0;
    close(writer); /* the peer sees the end and its thread returns */
    pthread_join(th, NULL);

    printf("  wrote %zu bytes in %llu ms, result %d; the peer read %zu\n", n, (unsigned long long)took, rc, p.total);
    TEST_ASSERT(rc == 0, "a write to a peer that reads succeeds");
    TEST_ASSERT(p.total == n, "the peer received every byte");
    TEST_ASSERT(memcmp(p.copy, data, n) == 0, "the bytes arrived unchanged and in order");
    close(peer);
    free(p.copy);
    free(data);
    TEST_END("A");
}

static void test_peer_never_reads(void) {
    TEST_START("B. the peer never reads: the write gives up after the stall limit");
    const size_t n = 4u * 1024 * 1024;
    const int stall_ms = 300, budget_ms = 20000;
    int writer, peer;
    tcp_pair(&writer, &peer, 1);
    uint8_t *data = pattern(n);

    uint64_t t0 = get_current_time_ms();
    errno = 0;
    int rc = mxd_p2p_write_bounded(writer, data, n, stall_ms, budget_ms);
    int err = errno;
    uint64_t took = get_current_time_ms() - t0;

    printf("  %zu bytes to a peer that reads nothing: result %d, errno %d (%s), after %llu ms (stall limit %d ms, budget %d ms)\n",
           n, rc, err, strerror(err), (unsigned long long)took, stall_ms, budget_ms);
    TEST_ASSERT(rc == -1, "the write fails");
    TEST_ASSERT(err == ETIMEDOUT, "and says the peer did not read in time");
    TEST_ASSERT(took >= (uint64_t)stall_ms - 50, "not before the stall limit");
    TEST_ASSERT(took < (uint64_t)stall_ms + 2500, "and soon after it, far from the budget");
    close(writer);
    close(peer);
    free(data);
    TEST_END("B");
}

static void test_peer_reads_too_slowly(void) {
    TEST_START("C. the peer reads a little all the time: the write gives up at its budget");
    const size_t n = 64u * 1024 * 1024;
    const int stall_ms = 1000, budget_ms = 1500;
    int writer, peer;
    tcp_pair(&writer, &peer, 1);
    uint8_t *data = pattern(n);
    /* About 800 KB a second: the socket keeps accepting bytes, so the stall
     * limit alone would never end this write. */
    peer_t p = { .fd = peer, .chunk = 8192, .pause_ms = 10 };
    pthread_t th;
    TEST_ASSERT(pthread_create(&th, NULL, peer_reads, &p) == 0, "peer thread");

    uint64_t t0 = get_current_time_ms();
    errno = 0;
    int rc = mxd_p2p_write_bounded(writer, data, n, stall_ms, budget_ms);
    int err = errno;
    uint64_t took = get_current_time_ms() - t0;
    atomic_store(&p.stop, 1);
    close(writer);
    pthread_join(th, NULL);

    printf("  %zu bytes to a peer that reads slowly: result %d, errno %d (%s), after %llu ms (budget %d ms); the peer had read %zu\n",
           n, rc, err, strerror(err), (unsigned long long)took, budget_ms, p.total);
    TEST_ASSERT(rc == -1, "the write fails");
    TEST_ASSERT(err == ETIMEDOUT, "and says the peer did not read in time");
    TEST_ASSERT(p.total > 0, "the peer was reading all along");
    TEST_ASSERT(took >= (uint64_t)budget_ms - 50, "the write went on while the peer kept reading");
    TEST_ASSERT(took < (uint64_t)budget_ms + 2500, "and ended at its budget");
    close(peer);
    free(data);
    TEST_END("C");
}

static void test_peer_reads_slowly_but_steadily(void) {
    TEST_START("D. the peer reads slowly but steadily: the write is not taken for a stalled one");
    const size_t n = 3u * 1024 * 1024;
    const int stall_ms = 2000, budget_ms = 60000;
    int writer, peer;
    tcp_pair(&writer, &peer, 0); /* buffers as large as the system makes them */
    uint8_t *data = pattern(n);
    /* About 320 KB a second. The socket of the writer is seldom "writable"
     * in the sense of poll() while this goes on, yet it accepts bytes all
     * the time. */
    peer_t p = { .fd = peer, .chunk = 16384, .pause_ms = 50, .copy = malloc(n), .copy_cap = n };
    TEST_ASSERT(p.copy != NULL, "alloc copy");
    pthread_t th;
    TEST_ASSERT(pthread_create(&th, NULL, peer_reads, &p) == 0, "peer thread");

    uint64_t t0 = get_current_time_ms();
    errno = 0;
    int rc = mxd_p2p_write_bounded(writer, data, n, stall_ms, budget_ms);
    int err = errno;
    uint64_t took = get_current_time_ms() - t0;
    close(writer);
    pthread_join(th, NULL);

    printf("  %zu bytes to a peer that reads slowly: result %d (errno %d) after %llu ms (stall limit %d ms); the peer read %zu\n",
           n, rc, rc ? err : 0, (unsigned long long)took, stall_ms, p.total);
    TEST_ASSERT(rc == 0, "the write succeeds");
    TEST_ASSERT(p.total == n && memcmp(p.copy, data, n) == 0, "and the peer received every byte, in order");
    close(peer);
    free(p.copy);
    free(data);
    TEST_END("D");
}

static void test_peer_closed(void) {
    TEST_START("E. the peer has closed: the write fails and there is no SIGPIPE");
    const size_t n = 4u * 1024 * 1024;
    signal(SIGPIPE, SIG_DFL); /* a SIGPIPE would end this process */
    int writer, peer;
    tcp_pair(&writer, &peer, 1);
    close(peer);
    uint8_t *data = pattern(n);

    uint64_t t0 = get_current_time_ms();
    errno = 0;
    int rc = mxd_p2p_write_bounded(writer, data, n, 2000, 10000);
    int err = errno;
    uint64_t took = get_current_time_ms() - t0;

    printf("  write to a closed peer: result %d, errno %d (%s), after %llu ms\n", rc, err, strerror(err), (unsigned long long)took);
    TEST_ASSERT(rc == -1, "the write fails");
    TEST_ASSERT(err == EPIPE || err == ECONNRESET, "with the error of a closed connection");
    TEST_ASSERT(took < 2000, "at once");
    close(writer);
    free(data);
    TEST_END("E");
}

static void test_arguments(void) {
    TEST_START("F. nothing to write, and a descriptor that is not open");
    int writer, peer;
    tcp_pair(&writer, &peer, 0);
    uint8_t byte = 7;
    TEST_ASSERT(mxd_p2p_write_bounded(writer, &byte, 0, 100, 100) == 0, "writing nothing succeeds");
    TEST_ASSERT(mxd_p2p_write_bounded(writer, &byte, 1, 100, 1000) == 0, "one byte is written");
    uint8_t got = 0;
    TEST_ASSERT(recv(peer, &got, 1, 0) == 1 && got == 7, "and arrives");
    TEST_ASSERT(mxd_p2p_write_bounded(-1, &byte, 1, 100, 100) == -1, "a negative descriptor fails");
    TEST_ASSERT(mxd_p2p_write_bounded(writer, NULL, 1, 100, 100) == -1, "no buffer fails");
    close(peer);
    close(writer);
    /* No other thread runs here, so the number is not taken by anything. */
    uint64_t t0 = get_current_time_ms();
    TEST_ASSERT(mxd_p2p_write_bounded(writer, &byte, 1, 5000, 5000) == -1, "a closed descriptor fails");
    TEST_ASSERT(get_current_time_ms() - t0 < 1000, "without waiting");
    TEST_END("F");
}

int main(void) {
    printf("=== P2P send budget tests ===\n");
    test_peer_reads_everything();
    test_peer_never_reads();
    test_peer_reads_too_slowly();
    test_peer_reads_slowly_but_steadily();
    test_peer_closed();
    test_arguments();
    printf("=== All P2P send budget tests passed ===\n");
    return 0;
}
