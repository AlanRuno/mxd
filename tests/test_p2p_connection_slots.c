/*
 * test_p2p_connection_slots.c — a connection slot and its socket have one
 * owner, and a peer that stops reading cannot hold the thread that sends to it.
 *
 * The node under test runs in this process. It gets two kinds of peers: plain
 * TCP sockets, which never complete a handshake, and a second node in a child
 * process, which does. The node refuses 127.0.0.1 as itself, so the sockets
 * come from 127.0.0.2 and up, and the second node, which cannot choose where
 * it connects from, uses an address of this machine that is not loopback.
 * Without such an address the cases with the second node are left out.
 *
 * With plain TCP peers:
 *
 *   A. A silent connection gives way to a new one from the same address: the
 *      old connection is closed, the new one is served, and each of the two
 *      is closed once. The test opens descriptors of its own between the two
 *      ends; they all stay open and nothing is written to them. (The accept
 *      thread closed the socket of the old connection and gave its slot to
 *      the new one; the thread of the old connection then closed the socket
 *      of the new one, and the thread of the new one closed that number a
 *      second time, whatever it had become.)
 *   B. A peer that connects and never reads: a send to it gives up after the
 *      stall limit, the connection is dropped, and the next sends to that
 *      address fail at once. (An accepted socket had no send limit, so the
 *      send never returned.)
 *   C. A peer that keeps reading, slowly: a frame of 1 MiB reaches it, and
 *      takes longer than the budget of a small frame.
 *   D. A, B and more, many times at once from several addresses while other
 *      threads send to them: no send outlasts its limits, every slot is
 *      released, no descriptor is left open, and none of the test's own is
 *      closed or written to.
 *
 * With the second node:
 *
 *   E. It connects and completes the handshake. Frames that several threads
 *      send to it at once arrive whole, and the connection stays up.
 *   F. It is stopped and reads nothing more: a send to it gives up after the
 *      stall limit and the connection is dropped. When it runs again it
 *      connects again.
 *   G. A connection whose thread is busy with a message keeps its slot after
 *      it was retired, and the slot is not given to anybody else. An address
 *      with two such slots gets no new one; when the threads are done both
 *      slots are released and the address can connect again.
 *
 * Stop and start:
 *
 *   H. Stopping the node releases every slot, and the node starts again.
 *   I. A connection thread that is still busy when the node stops keeps its
 *      slot through the next start, and releases it when it is done. (The
 *      next start cleared the table under that thread, which then closed
 *      descriptor 0.)
 */

#include "../include/mxd_p2p.h"
#include "../include/mxd_logging.h"
#include "test_utils.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sodium.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#define WIRE_HEADER_SIZE 92          /* size of a frame header on the wire */
#define MESSAGE_SIZE (1024 * 1024)   /* the largest frame payload */
#define SKIPPED 77                   /* exit code ctest reports as skipped */

#define RAW_ADDRESS "127.0.0.2"      /* where the plain TCP peers of A come from */
#define FRAME_TYPE MXD_MSG_TRANSACTIONS      /* frames the receiver checks and counts */
#define PIN_TYPE   MXD_MSG_GET_TRANSACTIONS  /* a frame that keeps the receiving thread busy */
#define BULK_TYPE  MXD_MSG_BLOCKS            /* frames nobody looks at */

static uint16_t node_port;
static char second_address[64];      /* where the second node comes from; empty if there is none */
static uint8_t node_public_key[crypto_sign_PUBLICKEYBYTES];
static uint8_t node_private_key[crypto_sign_SECRETKEYBYTES];

/* ---- helpers ---- */

static void sleep_ms(int ms) {
    usleep((useconds_t)ms * 1000);
}

static uint16_t free_port(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    TEST_ASSERT(s >= 0, "socket");
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    TEST_ASSERT(bind(s, (struct sockaddr *)&addr, sizeof(addr)) == 0, "bind");
    socklen_t len = sizeof(addr);
    TEST_ASSERT(getsockname(s, (struct sockaddr *)&addr, &len) == 0, "getsockname");
    close(s);
    return ntohs(addr.sin_port);
}

/* Connects to the node from the given local address. With `small` the socket
 * gets a small receive buffer, so a node that keeps sending to it soon finds
 * its own buffer full. Returns -1 if that address cannot be used. */
static int connect_from(const char *source, int small) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    TEST_ASSERT(s >= 0, "peer socket");
    if (small) {
        int size = 4096;
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
    }
    struct sockaddr_in src;
    memset(&src, 0, sizeof(src));
    src.sin_family = AF_INET;
    TEST_ASSERT(inet_pton(AF_INET, source, &src.sin_addr) == 1, "source address");
    if (bind(s, (struct sockaddr *)&src, sizeof(src)) != 0) {
        close(s);
        return -1;
    }
    /* From a loopback address to 127.0.0.1; from any other, to that address. */
    struct sockaddr_in dst = src;
    if ((ntohl(src.sin_addr.s_addr) >> 24) == 127) {
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }
    dst.sin_port = htons(node_port);
    if (connect(s, (struct sockaddr *)&dst, sizeof(dst)) != 0) {
        close(s);
        return -1;
    }
    return s;
}

/* An IPv4 address of this machine that is not loopback, or an empty string. */
static void find_local_address(char *out, size_t size) {
    out[0] = 0;
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list) != 0) {
        return;
    }
    for (struct ifaddrs *i = list; i != NULL; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET ||
            !(i->ifa_flags & IFF_UP) || (i->ifa_flags & IFF_LOOPBACK)) {
            continue;
        }
        const struct sockaddr_in *a = (const struct sockaddr_in *)i->ifa_addr;
        if (inet_ntop(AF_INET, &a->sin_addr, out, (socklen_t)size) != NULL) {
            break;
        }
        out[0] = 0;
    }
    freeifaddrs(list);
}

/* The node speaks first on a connection it accepted: it sends its handshake.
 * Waits until the header of that frame is there, without taking it. Returns
 * 0 if the node closed the connection instead, or sent nothing in time. */
static int node_greeted(int s, int timeout_ms) {
    uint64_t end = get_current_time_ms() + (uint64_t)timeout_ms;
    uint8_t header[WIRE_HEADER_SIZE];
    while (get_current_time_ms() < end) {
        struct pollfd pfd = { .fd = s, .events = POLLIN };
        if (poll(&pfd, 1, 50) > 0) {
            ssize_t n = recv(s, header, sizeof(header), MSG_PEEK | MSG_DONTWAIT);
            if (n == (ssize_t)sizeof(header)) {
                return 1;
            }
            if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                return 0;
            }
        }
    }
    return 0;
}

/* Reads and throws away what the node sent until the node closes the
 * connection. Returns 1 if it closed within the timeout. */
static int node_closed(int s, int timeout_ms) {
    uint64_t end = get_current_time_ms() + (uint64_t)timeout_ms;
    static _Thread_local uint8_t sink[65536];
    while (get_current_time_ms() < end) {
        struct pollfd pfd = { .fd = s, .events = POLLIN };
        if (poll(&pfd, 1, 50) > 0) {
            ssize_t n = recv(s, sink, sizeof(sink), MSG_DONTWAIT);
            if (n == 0) {
                return 1;
            }
            if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                return 1; /* reset: closed as well */
            }
        }
    }
    return 0;
}

/* Reads and throws away what the node sends for a while, and sends nothing.
 * Returns 1 if the connection was still open at the end. */
static int read_quietly(int s, int ms) {
    uint64_t end = get_current_time_ms() + (uint64_t)ms;
    static _Thread_local uint8_t sink[65536];
    while (get_current_time_ms() < end) {
        struct pollfd pfd = { .fd = s, .events = POLLIN };
        if (poll(&pfd, 1, 20) > 0) {
            ssize_t n = recv(s, sink, sizeof(sink), MSG_DONTWAIT);
            if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                return 0;
            }
        }
    }
    return 1;
}

/* A frame header that is not one: the node drops the connection on it. */
static void send_bad_header(int s) {
    uint8_t zeros[WIRE_HEADER_SIZE];
    memset(zeros, 0, sizeof(zeros));
    (void)send(s, zeros, sizeof(zeros), MSG_NOSIGNAL | MSG_DONTWAIT);
}

static int wait_slots(int expected, int timeout_ms) {
    uint64_t end = get_current_time_ms() + (uint64_t)timeout_ms;
    while (get_current_time_ms() < end) {
        if (mxd_test_p2p_slots_in_use() == expected) {
            return 1;
        }
        sleep_ms(10);
    }
    return mxd_test_p2p_slots_in_use() == expected;
}

static int wait_connections(int expected, int timeout_ms) {
    uint64_t end = get_current_time_ms() + (uint64_t)timeout_ms;
    while (get_current_time_ms() < end) {
        if (mxd_get_connection_count() == expected) {
            return 1;
        }
        sleep_ms(10);
    }
    return mxd_get_connection_count() == expected;
}

/* Number of open descriptors of this process, or -1 without /proc. */
static int open_descriptors(void) {
    int count = 0;
    DIR *d = opendir("/proc/self/fd");
    if (!d) {
        return -1;
    }
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] != '.') {
            count++;
        }
    }
    closedir(d);
    return count - 1; /* without the one opendir() holds */
}

/* Prints what each open descriptor is, for a run that leaves one behind. */
static void print_descriptors(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) {
        return;
    }
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.') {
            continue;
        }
        char path[300], target[256];
        snprintf(path, sizeof(path), "/proc/self/fd/%s", e->d_name);
        ssize_t n = readlink(path, target, sizeof(target) - 1);
        target[n > 0 ? n : 0] = 0;
        printf("    descriptor %s: %s\n", e->d_name, target);
    }
    closedir(d);
    fflush(stdout);
}

/* Waits until the node holds no slot and this process has `expected` open
 * descriptors, and until that has stayed so for a moment. A connection that
 * was still in the accept queue when its peer left is accepted and closed a
 * moment later. Returns 1 when it settled; *descriptors gets the last count. */
static int settles(int expected, int *descriptors, int timeout_ms) {
    uint64_t end = get_current_time_ms() + (uint64_t)timeout_ms;
    while (get_current_time_ms() < end) {
        *descriptors = open_descriptors();
        if (mxd_test_p2p_slots_in_use() == 0 && *descriptors == expected) {
            sleep_ms(200);
            *descriptors = open_descriptors();
            if (mxd_test_p2p_slots_in_use() == 0 && *descriptors == expected) {
                return 1;
            }
        }
        sleep_ms(20);
    }
    return 0;
}

/* A guard is a pair of connected sockets that belongs to the test. Each of
 * its two descriptors takes the lowest free number, often one a socket of
 * the node has just left. If the node closes such a number once more, or
 * writes to it, the pair shows it: an end is gone or has become something
 * else, the other end sees the end of the stream, or bytes arrive that the
 * test never sent. */
typedef struct {
    int fd[2];
    ino_t inode[2];
} guard_t;

static guard_t open_guard(void) {
    guard_t g;
    TEST_ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, g.fd) == 0, "open a guard");
    for (int i = 0; i < 2; i++) {
        struct stat st;
        TEST_ASSERT(fstat(g.fd[i], &st) == 0, "stat a guard");
        g.inode[i] = st.st_ino;
    }
    return g;
}

static int guard_intact(const guard_t *g) {
    for (int i = 0; i < 2; i++) {
        struct stat st;
        if (fstat(g->fd[i], &st) != 0 || !S_ISSOCK(st.st_mode) || st.st_ino != g->inode[i]) {
            return 0; /* closed, or closed and taken by something else */
        }
        uint8_t byte;
        ssize_t n = recv(g->fd[i], &byte, 1, MSG_PEEK | MSG_DONTWAIT);
        if (n >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
            return 0; /* bytes nobody should have sent, or the other end was closed */
        }
    }
    return 1;
}

static void close_guard(const guard_t *g) {
    close(g->fd[0]);
    close(g->fd[1]);
}

/* A thread that opens guards all the time and checks each after a short
 * while, until it is told to stop. */
static atomic_int guards_stop;
static atomic_int guards_damaged;

static void *guard_thread(void *arg) {
    (void)arg;
    while (!atomic_load(&guards_stop)) {
        guard_t guards[3];
        for (int i = 0; i < 3; i++) {
            guards[i] = open_guard();
        }
        sleep_ms(30);
        for (int i = 0; i < 3; i++) {
            if (!guard_intact(&guards[i])) {
                atomic_fetch_add(&guards_damaged, 1);
            } else {
                close_guard(&guards[i]);
            }
        }
    }
    return NULL;
}

/* ---- a frame the receiver can check ----
 * [total length][seed][bytes that follow from the seed]. If the frames of two
 * senders were mixed on the wire the receiver would lose the framing and the
 * frames that followed would not arrive. */

#define FRAME_MIN 8

static void fill_frame(uint8_t *buf, uint32_t length, uint32_t seed) {
    memcpy(buf, &length, 4);
    memcpy(buf + 4, &seed, 4);
    for (uint32_t i = 8; i < length; i++) {
        buf[i] = (uint8_t)(seed + i * 31u);
    }
}

static int frame_is_whole(const uint8_t *buf, size_t length) {
    uint32_t claimed, seed;
    if (length < FRAME_MIN) {
        return 0;
    }
    memcpy(&claimed, buf, 4);
    memcpy(&seed, buf + 4, 4);
    if (claimed != length) {
        return 0;
    }
    for (uint32_t i = 8; i < length; i++) {
        if (buf[i] != (uint8_t)(seed + i * 31u)) {
            return 0;
        }
    }
    return 1;
}

/* ---- the second node, in a child process ----
 * The test talks to it over two pipes: one byte to ask, a fixed answer back.
 *   'F'  send one frame to the node under test, connecting first if there is
 *        no connection; answers the result of the send
 *   'P'  the same with a frame that keeps the receiving thread busy
 *   'C'  answers how many whole frames it has received, and how many broken
 *   'X'  stop and exit
 */

static pid_t child_pid = -1;
static int to_child = -1, from_child = -1;
static atomic_int child_whole, child_broken;

static void child_on_message(const char *address, uint16_t port, mxd_message_type_t type,
                             const void *payload, size_t length) {
    (void)address; (void)port;
    if (type != FRAME_TYPE) {
        return;
    }
    atomic_fetch_add(frame_is_whole(payload, length) ? &child_whole : &child_broken, 1);
}

static void child_main(int commands, int answers, uint16_t own_port, uint16_t target_port) {
    prctl(PR_SET_PDEATHSIG, SIGKILL); /* never outlive the test */
    uint8_t public_key[crypto_sign_PUBLICKEYBYTES], private_key[crypto_sign_SECRETKEYBYTES];
    if (sodium_init() < 0 || crypto_sign_keypair(public_key, private_key) != 0) {
        _exit(3);
    }
    if (test_init_p2p_ed25519(own_port, public_key, private_key) != 0 ||
        mxd_set_message_handler(child_on_message) != 0 || mxd_start_p2p() != 0) {
        _exit(4);
    }
    uint8_t frame[1024];
    uint32_t seed = 1;
    for (;;) {
        char command;
        ssize_t n = read(commands, &command, 1);
        if (n != 1 || command == 'X') {
            break;
        }
        int32_t answer[2] = { 0, 0 };
        if (command == 'F' || command == 'P') {
            fill_frame(frame, sizeof(frame), seed++);
            answer[0] = mxd_send_message(second_address, target_port, command == 'F' ? FRAME_TYPE : PIN_TYPE,
                                         frame, sizeof(frame));
        } else if (command == 'C') {
            answer[0] = atomic_load(&child_whole);
            answer[1] = atomic_load(&child_broken);
        }
        if (write(answers, answer, sizeof(answer)) != (ssize_t)sizeof(answer)) {
            break;
        }
    }
    mxd_stop_p2p();
    _exit(0);
}

/* Asks the second node and waits for its answer. */
static void ask_child(char command, int32_t answer[2]) {
    TEST_ASSERT(write(to_child, &command, 1) == 1, "ask the second node");
    struct pollfd pfd = { .fd = from_child, .events = POLLIN };
    TEST_ASSERT(poll(&pfd, 1, 90000) == 1, "the second node answers");
    TEST_ASSERT(read(from_child, answer, 2 * sizeof(int32_t)) == (ssize_t)(2 * sizeof(int32_t)), "read its answer");
}

/* Has the second node send frames until the node under test counts its
 * connection (`connections` in all). The second node connects when it has no
 * connection; one it still believes in may turn out to be closed, hence the
 * repeats. */
static int second_node_connects(int connections, int timeout_ms) {
    uint64_t end = get_current_time_ms() + (uint64_t)timeout_ms;
    while (get_current_time_ms() < end) {
        int32_t answer[2];
        ask_child('F', answer);
        if (answer[0] == 0 && wait_connections(connections, 300)) {
            return 1;
        }
        sleep_ms(100);
    }
    return 0;
}

/* A small frame to the second node. A node pings a peer it has sent nothing
 * to for 15 seconds, and connects to it for that if there is no connection.
 * The cases below count slots while the second node is disconnected, so they
 * keep that from happening. */
static void write_to_second_node(void) {
    uint8_t note[64];
    memset(note, 0, sizeof(note));
    TEST_ASSERT(mxd_send_message_if_connected(second_address, 0, BULK_TYPE, note, sizeof(note)) == 0,
                "a small frame to the second node");
}

/* ---- the message handler of the node under test: a PIN frame keeps the
 * thread that received it busy until the test lets it go ---- */

static pthread_mutex_t pin_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t pin_cond = PTHREAD_COND_INITIALIZER;
static int pins_held, pins_released;

static void node_on_message(const char *address, uint16_t port, mxd_message_type_t type,
                            const void *payload, size_t length) {
    (void)address; (void)port; (void)payload; (void)length;
    if (type != PIN_TYPE) {
        return;
    }
    pthread_mutex_lock(&pin_mutex);
    pins_held++;
    pthread_cond_broadcast(&pin_cond);
    while (!pins_released) {
        pthread_cond_wait(&pin_cond, &pin_mutex);
    }
    pins_held--;
    pthread_cond_broadcast(&pin_cond);
    pthread_mutex_unlock(&pin_mutex);
}

static int wait_pins(int expected, int timeout_ms) {
    uint64_t end = get_current_time_ms() + (uint64_t)timeout_ms;
    int held;
    do {
        pthread_mutex_lock(&pin_mutex);
        held = pins_held;
        pthread_mutex_unlock(&pin_mutex);
        if (held == expected) {
            return 1;
        }
        sleep_ms(10);
    } while (get_current_time_ms() < end);
    return 0;
}

static void release_pins(int released) {
    pthread_mutex_lock(&pin_mutex);
    pins_released = released;
    pthread_cond_broadcast(&pin_cond);
    pthread_mutex_unlock(&pin_mutex);
}

/* ---- A ---- */

#define ROUNDS_A 6
#define GUARDS_A 4

static void test_stale_connection_gives_way(void) {
    TEST_START("A. a silent connection gives way to a new one, and each is closed once");
    mxd_test_set_p2p_timing(-1, -1, 0); /* silent for a second is stale */
    int refused_a = 0;

    for (int round = 0; round < ROUNDS_A; round++) {
        int old_conn = connect_from(RAW_ADDRESS, 0);
        TEST_ASSERT(old_conn >= 0, "first connection");
        TEST_ASSERT(node_greeted(old_conn, 3000), "the node serves the first connection");
        TEST_ASSERT(mxd_test_p2p_slots_in_use() == 1, "one slot is taken");

        /* The first connection says nothing. The node measures that silence
         * with the wall clock: if that clock is set back meanwhile, the node
         * still takes the first connection for a live one and refuses the
         * second as its duplicate. Then wait and connect once more. */
        int new_conn = -1;
        for (int attempt = 0; attempt < 6 && new_conn < 0; attempt++) {
            sleep_ms(1200);
            int s = connect_from(RAW_ADDRESS, 0);
            TEST_ASSERT(s >= 0, "second connection from the same address");
            if (node_greeted(s, 3000)) {
                new_conn = s;
            } else {
                refused_a++;
                close(s);
            }
        }
        TEST_ASSERT(new_conn >= 0, "the node serves the second connection");
        TEST_ASSERT(node_closed(old_conn, 3000), "and has closed the first one");

        /* What the thread of the first connection would wake up to if it were
         * still there: with the old code it now closed the socket of the
         * second connection. */
        send_bad_header(old_conn);
        sleep_ms(100);

        /* Descriptors of our own. If a socket number was closed by the wrong
         * thread, one of these takes it. */
        guard_t guards[GUARDS_A];
        for (int i = 0; i < GUARDS_A; i++) {
            guards[i] = open_guard();
        }

        /* The second connection ends: its thread closes its socket. With the
         * old code that was the second close of the same number, by now one
         * of the guards. */
        send_bad_header(new_conn);
        TEST_ASSERT(node_closed(new_conn, 3000), "the node closes the second connection");
        TEST_ASSERT(wait_slots(0, 3000), "both slots are released");

        for (int i = 0; i < GUARDS_A; i++) {
            TEST_ASSERT(guard_intact(&guards[i]), "a descriptor of the test was closed or written to by the node");
            close_guard(&guards[i]);
        }
        close(old_conn);
        close(new_conn);
    }
    printf("  %d rounds: the stale connection was closed, the new one served, no foreign descriptor touched"
           " (%d second connections refused first: wall clock set back)\n", ROUNDS_A, refused_a);
    TEST_END("A");
}

/* ---- B and F: sends to a peer that has stopped reading ---- */

#define MAX_STALLED_SENDS 64

typedef struct {
    const char *address;
    uint8_t *payload;
    int results[MAX_STALLED_SENDS + 3];
    uint64_t took_ms[MAX_STALLED_SENDS + 3];
    int sends;                 /* sends up to and including the first that failed */
    atomic_int done;
} stalled_sender_t;

static void *stalled_sender(void *arg) {
    stalled_sender_t *s = arg;
    int i = 0;
    /* Until one fails: the peer reads nothing, so its buffers fill. */
    for (; i < MAX_STALLED_SENDS; i++) {
        uint64_t t0 = get_current_time_ms();
        s->results[i] = mxd_send_message_if_connected(s->address, 0, BULK_TYPE, s->payload, MESSAGE_SIZE);
        s->took_ms[i] = get_current_time_ms() - t0;
        if (s->results[i] != 0) {
            i++;
            break;
        }
    }
    s->sends = i;
    /* Three more to the same address. */
    for (int k = 0; k < 3; k++) {
        uint64_t t0 = get_current_time_ms();
        s->results[i + k] = mxd_send_message_if_connected(s->address, 0, BULK_TYPE, s->payload, MESSAGE_SIZE);
        s->took_ms[i + k] = get_current_time_ms() - t0;
    }
    atomic_store(&s->done, 1);
    return NULL;
}

/* Sends to an address whose peer reads nothing and checks that the sender is
 * held for the stall limit and no longer, and that the connection is gone. */
static void send_to_peer_that_reads_nothing(const char *address, int stall_ms) {
    stalled_sender_t s;
    memset(&s, 0, sizeof(s));
    s.address = address;
    s.payload = calloc(1, MESSAGE_SIZE);
    TEST_ASSERT(s.payload != NULL, "alloc payload");
    atomic_init(&s.done, 0);
    pthread_t th;
    TEST_ASSERT(pthread_create(&th, NULL, stalled_sender, &s) == 0, "sender thread");

    uint64_t end = get_current_time_ms() + 30000;
    while (!atomic_load(&s.done) && get_current_time_ms() < end) {
        sleep_ms(20);
    }
    if (!atomic_load(&s.done)) {
        printf("  a send to a peer that reads nothing has not returned after 30 s\n");
        fflush(stdout);
    }
    TEST_ASSERT(atomic_load(&s.done), "a send to a peer that reads nothing never returned");
    pthread_join(th, NULL);

    int last = s.sends - 1;
    printf("  %d sends of %d bytes went through; send %d failed after %llu ms (stall limit %d ms)\n",
           last, MESSAGE_SIZE, s.sends, (unsigned long long)s.took_ms[last], stall_ms);
    TEST_ASSERT(s.results[last] != 0, "a send fails once the peer has stopped taking bytes");
    TEST_ASSERT(s.took_ms[last] >= (uint64_t)stall_ms - 50, "that send waited the stall limit");
    TEST_ASSERT(s.took_ms[last] < (uint64_t)stall_ms + 2500, "and no longer");
    for (int i = 0; i < last; i++) {
        TEST_ASSERT(s.results[i] == 0 && s.took_ms[i] < (uint64_t)stall_ms + 2500, "the sends before it were quick");
    }
    for (int k = 0; k < 3; k++) {
        printf("  next send to the same address: result %d after %llu ms\n",
               s.results[s.sends + k], (unsigned long long)s.took_ms[s.sends + k]);
        TEST_ASSERT(s.results[s.sends + k] != 0, "there is no connection to send on any more");
        TEST_ASSERT(s.took_ms[s.sends + k] < 200, "so the next send fails at once");
    }
    free(s.payload);
}

static void test_peer_that_never_reads(void) {
    TEST_START("B. a peer that never reads cannot hold a sender");
    const int stall_ms = 300;
    mxd_test_set_p2p_timing(stall_ms, 3000, 45);

    int peer = connect_from("127.0.0.3", 1);
    TEST_ASSERT(peer >= 0, "connection");
    TEST_ASSERT(node_greeted(peer, 3000), "the node serves the connection");
    /* From here the peer reads nothing. */

    send_to_peer_that_reads_nothing("127.0.0.3", stall_ms);

    TEST_ASSERT(node_closed(peer, 5000), "the node closed the connection");
    TEST_ASSERT(wait_slots(0, 3000), "and released its slot");
    close(peer);
    TEST_END("B");
}

/* ---- C ---- */

typedef struct {
    int fd;
    atomic_int stop;
} slow_reader_t;

/* Takes about 320 KiB a second, without ever pausing for long. */
static void *slow_reader(void *arg) {
    slow_reader_t *r = arg;
    uint8_t buf[16384];
    while (!atomic_load(&r->stop)) {
        if (recv(r->fd, buf, sizeof(buf), 0) <= 0) {
            break;
        }
        sleep_ms(50);
    }
    return NULL;
}

static void test_large_frame_gets_its_time(void) {
    TEST_START("C. a peer that reads slowly gets the time a large frame needs");
    /* The budget of a frame is this plus the time its payload takes at a
     * minimum rate: about 16 s more for 1 MiB. At the rate of this peer a
     * frame that has to wait for it needs several seconds. */
    const int stall_ms = 2000, budget_ms = 500;
    mxd_test_set_p2p_timing(stall_ms, budget_ms, 45);

    int peer = connect_from("127.0.0.10", 0);
    TEST_ASSERT(peer >= 0, "connection");
    TEST_ASSERT(node_greeted(peer, 3000), "the node serves the connection");
    slow_reader_t reader = { .fd = peer };
    pthread_t th;
    TEST_ASSERT(pthread_create(&th, NULL, slow_reader, &reader) == 0, "reader thread");

    uint8_t *payload = calloc(1, MESSAGE_SIZE);
    TEST_ASSERT(payload != NULL, "alloc payload");
    int sent = 0;
    uint64_t longest = 0;
    /* The first frames fit in the socket buffers. Go on until one had to
     * wait for the peer. */
    while (sent < 16 && longest <= (uint64_t)budget_ms + 300) {
        uint64_t t0 = get_current_time_ms();
        int rc = mxd_send_message_if_connected("127.0.0.10", 0, BULK_TYPE, payload, MESSAGE_SIZE);
        uint64_t took = get_current_time_ms() - t0;
        if (rc != 0) {
            printf("  frame %d failed after %llu ms\n", sent + 1, (unsigned long long)took);
            fflush(stdout);
        }
        TEST_ASSERT(rc == 0, "a frame of 1 MiB reaches a peer that keeps reading, however slowly");
        sent++;
        if (took > longest) {
            longest = took;
        }
    }
    printf("  %d frames of %d bytes sent; the one that had to wait for the peer took %llu ms (budget of a small frame: %d ms)\n",
           sent, MESSAGE_SIZE, (unsigned long long)longest, budget_ms);
    TEST_ASSERT(longest > (uint64_t)budget_ms + 300, "a frame took longer than the budget of a small one, and went through");
    TEST_ASSERT(longest < (uint64_t)budget_ms + 16000 + 3000, "within the budget for its size");

    atomic_store(&reader.stop, 1);
    shutdown(peer, SHUT_RDWR);
    pthread_join(th, NULL);
    close(peer);
    free(payload);
    TEST_ASSERT(wait_slots(0, 5000), "the slot is released when the peer leaves");
    TEST_END("C");
}

/* ---- D ---- */

#define ADDRESSES_D 4
#define SENDERS_D 3
#define RUN_MS_D 6000
#define STALL_MS_D 200
#define BUDGET_MS_D 1000

static const char *addresses_d[ADDRESSES_D] = { "127.0.0.4", "127.0.0.5", "127.0.0.6", "127.0.0.7" };
static atomic_int stop_d;
static atomic_int connections_d;
static atomic_int replaced_d;
static atomic_int sends_ok_d;
static atomic_int sends_failed_d;
static atomic_ullong longest_send_ms_d;

static unsigned next_random(unsigned *state) {
    *state = *state * 1103515245u + 12345u;
    return (*state >> 16) & 0x7fff;
}

/* A peer that connects again and again from one address and behaves in
 * every way that ends a connection. */
static void *peer_d(void *arg) {
    const char *address = arg;
    unsigned seed = (unsigned)(uintptr_t)arg * 2654435761u;
    while (!atomic_load(&stop_d)) {
        int s = connect_from(address, 1);
        if (s < 0) {
            sleep_ms(20);
            continue;
        }
        atomic_fetch_add(&connections_d, 1);
        if (!node_greeted(s, 2000)) {
            /* refused: the earlier connection from this address is not closed yet */
            close(s);
            sleep_ms(20);
            continue;
        }
        switch (next_random(&seed) % 4) {
            case 0: { /* say nothing but keep reading, then connect again from the same address:
                         the node retires this connection while other threads are sending on it */
                int still_open = read_quietly(s, 1100);
                int again = connect_from(address, 1);
                if (again >= 0) {
                    if (still_open && node_greeted(again, 2000) && node_closed(s, 2000)) {
                        atomic_fetch_add(&replaced_d, 1);
                    }
                    send_bad_header(s);
                    sleep_ms((int)(next_random(&seed) % 50));
                    send_bad_header(again);
                    sleep_ms((int)(next_random(&seed) % 50));
                    close(again);
                }
                break;
            }
            case 1: /* break the framing */
                send_bad_header(s);
                sleep_ms((int)(next_random(&seed) % 100));
                break;
            case 2: /* read nothing for a while, so that sends to it stall */
                sleep_ms(400 + (int)(next_random(&seed) % 400));
                break;
            default: /* just leave */
                sleep_ms((int)(next_random(&seed) % 30));
                break;
        }
        close(s);
    }
    return NULL;
}

static void *sender_d(void *arg) {
    unsigned seed = (unsigned)(uintptr_t)arg * 40503u + 7u;
    const size_t large = 256 * 1024, small = 512;
    uint8_t *payload = calloc(1, large);
    TEST_ASSERT(payload != NULL, "alloc payload");
    while (!atomic_load(&stop_d)) {
        const char *address = addresses_d[next_random(&seed) % ADDRESSES_D];
        /* Mostly small frames, and now and then one that fills the buffers
         * of a peer that does not read. */
        size_t size = (next_random(&seed) % 8 == 0) ? large : small;
        uint64_t t0 = get_current_time_ms();
        int rc = mxd_send_message_if_connected(address, 0, BULK_TYPE, payload, size);
        unsigned long long took = get_current_time_ms() - t0;
        atomic_fetch_add(rc == 0 ? &sends_ok_d : &sends_failed_d, 1);
        unsigned long long seen = atomic_load(&longest_send_ms_d);
        while (took > seen && !atomic_compare_exchange_weak(&longest_send_ms_d, &seen, took)) {
        }
        sleep_ms(1);
    }
    free(payload);
    return NULL;
}

static void test_many_connections_and_senders(int descriptors_before) {
    TEST_START("D. connections that end in every way while other threads send to them");
    mxd_test_set_p2p_timing(STALL_MS_D, BUDGET_MS_D, 0);

    pthread_t peers[ADDRESSES_D], senders[SENDERS_D], guard;
    for (int i = 0; i < ADDRESSES_D; i++) {
        TEST_ASSERT(pthread_create(&peers[i], NULL, peer_d, (void *)addresses_d[i]) == 0, "peer thread");
    }
    for (int i = 0; i < SENDERS_D; i++) {
        TEST_ASSERT(pthread_create(&senders[i], NULL, sender_d, (void *)(uintptr_t)(i + 1)) == 0, "sender thread");
    }
    TEST_ASSERT(pthread_create(&guard, NULL, guard_thread, NULL) == 0, "guard thread");

    sleep_ms(RUN_MS_D);
    atomic_store(&stop_d, 1);
    for (int i = 0; i < ADDRESSES_D; i++) {
        pthread_join(peers[i], NULL);
    }
    for (int i = 0; i < SENDERS_D; i++) {
        pthread_join(senders[i], NULL);
    }
    atomic_store(&guards_stop, 1);
    pthread_join(guard, NULL);
    atomic_store(&guards_stop, 0);

    int descriptors_after = -1;
    int settled = settles(descriptors_before, &descriptors_after, 10000);
    printf("  %d connections; %d silent ones were retired for a new one while threads sent on them; "
           "%d sends went through and %d failed; longest send %llu ms\n",
           atomic_load(&connections_d), atomic_load(&replaced_d), atomic_load(&sends_ok_d),
           atomic_load(&sends_failed_d), (unsigned long long)atomic_load(&longest_send_ms_d));
    printf("  slots in use at the end: %d; open descriptors before %d, after %d; guards damaged: %d\n",
           mxd_test_p2p_slots_in_use(), descriptors_before, descriptors_after, atomic_load(&guards_damaged));
    fflush(stdout);
    if (!settled) {
        print_descriptors();
    }

    TEST_ASSERT(atomic_load(&connections_d) > 20, "connections were made");
    TEST_ASSERT(atomic_load(&replaced_d) > 0, "silent connections gave way to new ones");
    TEST_ASSERT(atomic_load(&sends_ok_d) > 0, "sends went through");
    /* A frame to a peer that reads nothing fails at the stall limit; a queue
     * of senders behind it adds a little. */
    TEST_ASSERT(atomic_load(&longest_send_ms_d) < BUDGET_MS_D + 2500, "no send outlasted its limits");
    TEST_ASSERT(atomic_load(&guards_damaged) == 0, "no descriptor of the test was closed or written to by the node");
    TEST_ASSERT(settled, "every slot is released and no descriptor is left open");
    TEST_END("D");
}

/* ---- E ---- */

#define SENDERS_E 4
#define FRAMES_E 250

static atomic_int failed_sends_e;

static void *sender_e(void *arg) {
    unsigned seed = (unsigned)(uintptr_t)arg * 7919u + 3u;
    uint8_t *frame = malloc(65536);
    TEST_ASSERT(frame != NULL, "alloc frame");
    for (int i = 0; i < FRAMES_E; i++) {
        /* All sizes, so that header and payload leave in several writes. */
        uint32_t length = FRAME_MIN + next_random(&seed) % (65536 - FRAME_MIN);
        if (i % 16 == 0) {
            length = 65536;
        }
        fill_frame(frame, length, (uint32_t)((uintptr_t)arg << 16) + (uint32_t)i);
        if (mxd_send_message_if_connected(second_address, 0, FRAME_TYPE, frame, length) != 0) {
            atomic_fetch_add(&failed_sends_e, 1);
        }
    }
    free(frame);
    return NULL;
}

static void test_second_node_gets_whole_frames(void) {
    TEST_START("E. a second node completes the handshake, and frames from several threads arrive whole");
    mxd_test_set_p2p_timing(5000, 10000, 45);

    TEST_ASSERT(second_node_connects(1, 15000), "the second node connects and completes the handshake");
    TEST_ASSERT(mxd_test_p2p_slots_in_use() == 1, "its connection takes one slot");

    int32_t before[2];
    ask_child('C', before);

    pthread_t senders[SENDERS_E];
    for (int i = 0; i < SENDERS_E; i++) {
        TEST_ASSERT(pthread_create(&senders[i], NULL, sender_e, (void *)(uintptr_t)(i + 1)) == 0, "sender thread");
    }
    for (int i = 0; i < SENDERS_E; i++) {
        pthread_join(senders[i], NULL);
    }

    int32_t after[2] = { 0, 0 };
    uint64_t end = get_current_time_ms() + 60000;
    while (get_current_time_ms() < end) {
        ask_child('C', after);
        if (after[0] - before[0] >= SENDERS_E * FRAMES_E || after[1] != before[1]) {
            break;
        }
        sleep_ms(50);
    }
    printf("  %d threads sent %d frames each: %d sends failed; the second node received %d whole and %d broken\n",
           SENDERS_E, FRAMES_E, atomic_load(&failed_sends_e), after[0] - before[0], after[1] - before[1]);
    TEST_ASSERT(atomic_load(&failed_sends_e) == 0, "every send went through");
    TEST_ASSERT(after[1] == before[1], "no frame arrived broken");
    TEST_ASSERT(after[0] - before[0] == SENDERS_E * FRAMES_E, "every frame arrived whole");
    TEST_ASSERT(mxd_get_connection_count() == 1, "and the connection is still up");
    TEST_END("E");
}

/* ---- F ---- */

static void test_second_node_stops_reading(void) {
    TEST_START("F. a peer that completed the handshake and stops reading cannot hold a sender");
    const int stall_ms = 300;
    mxd_test_set_p2p_timing(stall_ms, 3000, 45);

    TEST_ASSERT(mxd_get_connection_count() == 1, "the second node is connected");
    TEST_ASSERT(kill(child_pid, SIGSTOP) == 0, "stop the second node");

    send_to_peer_that_reads_nothing(second_address, stall_ms);
    TEST_ASSERT(mxd_get_connection_count() == 0, "the node dropped the connection");
    TEST_ASSERT(wait_slots(0, 3000), "and released its slot");

    TEST_ASSERT(kill(child_pid, SIGCONT) == 0, "let the second node run again");
    mxd_test_set_p2p_timing(5000, 10000, 45);
    TEST_ASSERT(second_node_connects(1, 20000), "it connects again");
    write_to_second_node();
    TEST_END("F");
}

/* ---- G ---- */

/* Connects from the address of the second node until the node under test
 * has retired the connection it counted for that address and served the new
 * one (a clock that is set back delays that, see A). Returns the socket. */
static int replace_by_new_connection(void) {
    for (int attempt = 0; attempt < 5; attempt++) {
        sleep_ms(1200);
        int s = connect_from(second_address, 0);
        TEST_ASSERT(s >= 0, "connection from the address of the second node");
        if (node_greeted(s, 1000)) {
            return s;
        }
        close(s); /* refused as the duplicate of a connection the node still counts as live */
    }
    TEST_ASSERT(0, "the node never took the silent connection for a stale one");
    return -1;
}

static void test_busy_handler_keeps_its_slot(void) {
    TEST_START("G. a retired connection keeps its slot while its thread is busy, and an address has two such slots at most");
    mxd_test_set_p2p_timing(-1, -1, 0); /* silent for a second is stale */
    int32_t answer[2];

    /* The thread of the first connection of the second node gets busy. */
    write_to_second_node();
    ask_child('P', answer);
    TEST_ASSERT(answer[0] == 0 && wait_pins(1, 5000), "the thread of the first connection is busy with a message");

    /* A new connection from that address retires it. The new one is served
     * and gets a slot of its own; the first slot stays with its thread. */
    int first = replace_by_new_connection();
    TEST_ASSERT(mxd_test_p2p_slots_in_use() == 2, "the new connection has a second slot: the first one is still held");
    send_bad_header(first);
    TEST_ASSERT(node_closed(first, 3000), "the new connection ends");
    close(first);
    TEST_ASSERT(wait_slots(1, 3000), "and its slot is released; the first slot is still held");

    /* The second node connects again and its thread gets busy too. */
    TEST_ASSERT(second_node_connects(1, 20000), "the second node connects again");
    write_to_second_node();
    ask_child('P', answer);
    TEST_ASSERT(answer[0] == 0 && wait_pins(2, 5000), "the thread of its second connection is busy as well");
    TEST_ASSERT(mxd_test_p2p_slots_in_use() == 2, "two slots are held for that address");

    /* Once more a new connection takes the place of the silent one. Now the
     * address has two retired slots, each still held by its thread. */
    int second = replace_by_new_connection();
    TEST_ASSERT(mxd_test_p2p_slots_in_use() == 3, "the new connection has a third slot");
    send_bad_header(second);
    TEST_ASSERT(node_closed(second, 3000), "the new connection ends");
    close(second);
    TEST_ASSERT(wait_slots(2, 3000), "and its slot is released; two slots are still held");
    TEST_ASSERT(mxd_get_connection_count() == 0, "none of them counts as a connection");

    /* With two such slots the address gets no new one. */
    int refused = connect_from(second_address, 0);
    TEST_ASSERT(refused >= 0 && !node_greeted(refused, 1000), "a new connection from that address is refused");
    close(refused);
    ask_child('F', answer);
    TEST_ASSERT(answer[0] != 0, "and so is the second node itself");
    TEST_ASSERT(mxd_test_p2p_slots_in_use() == 2 && mxd_get_connection_count() == 0, "the two slots are still held by their threads, and no other");

    /* The threads finish: both slots are released, and the address can
     * connect again. */
    release_pins(1);
    TEST_ASSERT(wait_pins(0, 5000), "the two threads finish their message");
    TEST_ASSERT(wait_slots(0, 5000), "both slots are released");
    release_pins(0);
    int again = connect_from(second_address, 0);
    TEST_ASSERT(again >= 0 && node_greeted(again, 3000), "a connection from that address is served again");
    send_bad_header(again);
    TEST_ASSERT(node_closed(again, 3000), "and closed on a bad header");
    close(again);
    TEST_ASSERT(wait_slots(0, 3000), "its slot is released");
    TEST_END("G");
}

/* ---- H ---- */

static void start_node_again(void) {
    TEST_ASSERT(test_init_p2p_ed25519(node_port, node_public_key, node_private_key) == 0, "P2P initialised again");
    TEST_ASSERT(mxd_start_p2p() == 0, "P2P started again");
}

static void test_stop_and_start_again(void) {
    TEST_START("H. stopping the node releases every slot, and it starts again");
    mxd_test_set_p2p_timing(5000, 10000, 45);
    int a = connect_from("127.0.0.8", 0);
    int b = connect_from("127.0.0.9", 0);
    TEST_ASSERT(a >= 0 && b >= 0, "two connections");
    TEST_ASSERT(node_greeted(a, 3000) && node_greeted(b, 3000), "the node serves both");
    int taken = 2;
    if (second_address[0]) {
        TEST_ASSERT(second_node_connects(3, 20000), "and the second node is connected");
        taken = 3;
        /* It must not connect again by itself while the slots are counted. */
        TEST_ASSERT(kill(child_pid, SIGSTOP) == 0, "hold the second node");
    }
    TEST_ASSERT(mxd_test_p2p_slots_in_use() == taken, "each connection has its slot");

    TEST_ASSERT(mxd_stop_p2p() == 0, "the node stops");
    TEST_ASSERT(mxd_test_p2p_slots_in_use() == 0, "no slot is taken when it has stopped");
    TEST_ASSERT(node_closed(a, 3000) && node_closed(b, 3000), "and the connections are closed");
    close(a);
    close(b);

    start_node_again();
    TEST_ASSERT(mxd_test_p2p_slots_in_use() == 0, "with an empty table");
    int c = connect_from("127.0.0.8", 0);
    TEST_ASSERT(c >= 0 && node_greeted(c, 3000), "it serves a connection again");
    close(c);
    TEST_ASSERT(wait_slots(0, 3000), "and releases its slot when the peer leaves");

    if (second_address[0]) {
        TEST_ASSERT(kill(child_pid, SIGCONT) == 0, "let the second node run again");
        TEST_ASSERT(second_node_connects(1, 30000), "the second node connects to it again");
        int32_t before[2], after[2];
        ask_child('C', before);
        uint8_t frame[2048];
        fill_frame(frame, sizeof(frame), 77);
        TEST_ASSERT(mxd_send_message_if_connected(second_address, 0, FRAME_TYPE, frame, sizeof(frame)) == 0, "a frame is sent to it");
        uint64_t end = get_current_time_ms() + 5000;
        do {
            ask_child('C', after);
            sleep_ms(20);
        } while (after[0] == before[0] && get_current_time_ms() < end);
        TEST_ASSERT(after[0] == before[0] + 1 && after[1] == before[1], "and arrives whole");
    }
    TEST_END("H");
}

/* ---- I ---- */

static void test_thread_busy_across_stop_and_start(void) {
    TEST_START("I. a connection thread that is still busy at stop keeps its slot through the next start");
    int descriptor_0_open = (fcntl(0, F_GETFD) != -1);
    int32_t answer[2];

    /* The thread of the connection of the second node gets busy. */
    TEST_ASSERT(mxd_get_connection_count() == 1 && mxd_test_p2p_slots_in_use() == 1, "the second node is connected");
    ask_child('P', answer);
    TEST_ASSERT(answer[0] == 0 && wait_pins(1, 5000), "the thread of its connection is busy with a message");
    /* It must not connect again by itself while the slots are counted. */
    TEST_ASSERT(kill(child_pid, SIGSTOP) == 0, "hold the second node");

    /* The node stops without that thread. */
    TEST_ASSERT(mxd_stop_p2p() == 0, "the node stops");
    TEST_ASSERT(mxd_test_p2p_slots_in_use() == 1, "the busy thread still holds its slot");
    TEST_ASSERT(mxd_get_connection_count() == 0, "which is no connection any more");

    /* It starts again. The slot is still that thread's. */
    start_node_again();
    TEST_ASSERT(mxd_test_p2p_slots_in_use() == 1, "the slot is still held after the node started again");
    int c = connect_from("127.0.0.8", 0);
    TEST_ASSERT(c >= 0 && node_greeted(c, 3000), "the node serves a new connection");
    TEST_ASSERT(mxd_test_p2p_slots_in_use() == 2, "in another slot");
    send_bad_header(c);
    TEST_ASSERT(node_closed(c, 3000), "and closes it on a bad header");
    close(c);
    TEST_ASSERT(wait_slots(1, 3000), "its slot is released; the busy thread still holds the other");

    /* The thread finishes, closes its own socket and releases its slot. */
    release_pins(1);
    TEST_ASSERT(wait_pins(0, 5000), "the thread finishes its message");
    TEST_ASSERT(wait_slots(0, 5000), "and releases its slot");
    release_pins(0);
    if (descriptor_0_open) {
        TEST_ASSERT(fcntl(0, F_GETFD) != -1, "descriptor 0 is still open");
    }
    c = connect_from("127.0.0.8", 0);
    TEST_ASSERT(c >= 0 && node_greeted(c, 3000), "the node still serves connections");
    close(c);
    TEST_ASSERT(wait_slots(0, 3000), "and releases their slots");

    TEST_ASSERT(kill(child_pid, SIGCONT) == 0, "let the second node run again");
    TEST_END("I");
}

int main(void) {
    printf("=== P2P connection slot tests ===\n");
    fflush(stdout);
    setenv("MXD_ENABLE_PEER_CONNECTOR", "0", 1);
    unsetenv("MXD_PUBLIC_IP"); /* the node would take that address for its own */
    node_port = free_port();
    uint16_t second_port;
    do {
        second_port = free_port();
    } while (second_port == node_port);

    /* The second node, before this process has any thread. */
    find_local_address(second_address, sizeof(second_address));
    if (second_address[0]) {
        int commands[2], answers[2];
        TEST_ASSERT(pipe(commands) == 0 && pipe(answers) == 0, "pipes");
        child_pid = fork();
        TEST_ASSERT(child_pid >= 0, "fork");
        if (child_pid == 0) {
            close(commands[1]);
            close(answers[0]);
            child_main(commands[0], answers[1], second_port, node_port);
        }
        close(commands[0]);
        close(answers[1]);
        to_child = commands[1];
        from_child = answers[0];
    }

    if (getenv("MXD_TEST_LOG")) {
        /* The node's own log, to follow a failing run. */
        mxd_log_config_t log_config = { .level = MXD_LOG_DEBUG, .output_file = NULL, .enable_console = 1, .enable_json = 0 };
        mxd_init_logging(&log_config);
    }

    TEST_ASSERT(sodium_init() >= 0, "sodium");
    TEST_ASSERT(crypto_sign_keypair(node_public_key, node_private_key) == 0, "node key");
    TEST_ASSERT(test_init_p2p_ed25519(node_port, node_public_key, node_private_key) == 0, "P2P initialised");
    TEST_ASSERT(mxd_set_message_handler(node_on_message) == 0, "message handler");
    TEST_ASSERT(mxd_start_p2p() == 0, "P2P started");
    printf("  node on port %u; the second node comes from %s\n", node_port,
           second_address[0] ? second_address : "nowhere (no address that is not loopback: E, F, G and I are left out)");

    /* The peers need loopback addresses other than 127.0.0.1. */
    int probe = connect_from(RAW_ADDRESS, 0);
    if (probe < 0) {
        printf("  cannot connect from %s on this system: tests skipped\n", RAW_ADDRESS);
        if (child_pid > 0) {
            kill(child_pid, SIGKILL);
        }
        mxd_stop_p2p();
        return SKIPPED;
    }
    TEST_ASSERT(node_greeted(probe, 3000), "the node serves a connection");
    send_bad_header(probe);
    TEST_ASSERT(node_closed(probe, 3000), "and closes it on a bad header");
    close(probe);
    TEST_ASSERT(wait_slots(0, 3000), "its slot is released");

    int descriptors_before = open_descriptors();

    test_stale_connection_gives_way();
    test_peer_that_never_reads();
    test_large_frame_gets_its_time();
    test_many_connections_and_senders(descriptors_before);

    /* From here to the end a thread keeps opening guards and checking them. */
    pthread_t guard;
    TEST_ASSERT(pthread_create(&guard, NULL, guard_thread, NULL) == 0, "guard thread");

    if (second_address[0]) {
        test_second_node_gets_whole_frames();
        test_second_node_stops_reading();
        test_busy_handler_keeps_its_slot();
    }
    test_stop_and_start_again();
    if (second_address[0]) {
        test_thread_busy_across_stop_and_start();
    }

    TEST_ASSERT(mxd_stop_p2p() == 0, "the node stops for good");
    atomic_store(&guards_stop, 1);
    pthread_join(guard, NULL);
    /* Everything the node opened is closed: what was open before A, less the
     * listening socket. */
    int descriptors_after = -1;
    int settled = settles(descriptors_before - 1, &descriptors_after, 10000);
    printf("  at the end: slots in use %d; open descriptors %d (before the first case %d, with the listening socket);"
           " guards damaged %d\n",
           mxd_test_p2p_slots_in_use(), descriptors_after, descriptors_before, atomic_load(&guards_damaged));
    fflush(stdout);
    if (!settled) {
        print_descriptors();
    }
    TEST_ASSERT(atomic_load(&guards_damaged) == 0, "no descriptor of the test was closed or written to by the node");
    TEST_ASSERT(settled, "every slot is released and no descriptor is left open");

    if (second_address[0]) {
        char quit = 'X';
        (void)!write(to_child, &quit, 1);
        int status = 0;
        TEST_ASSERT(waitpid(child_pid, &status, 0) == child_pid, "the second node ends");
        TEST_ASSERT(WIFEXITED(status) && WEXITSTATUS(status) == 0, "and ends well");
    }

    printf("=== All P2P connection slot tests passed ===\n");
    return 0;
}
