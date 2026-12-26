/*
 * mxd_state_view.c — working copy of the node state with an undo journal.
 *
 * See include/mxd_state_view.h.
 */

#include "../include/mxd_state_view.h"
#include "../include/mxd_rocksdb_globals.h"
#include "../include/mxd_error.h"
#include "../include/mxd_logging.h"

#include <rocksdb/c.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

/* One key the view has written: its current value, or a tombstone. */
typedef struct {
    uint8_t *key;
    size_t   key_len;
    uint8_t *value;        /* NULL when deleted or empty */
    size_t   value_len;
    int      deleted;
    uint32_t journal_epoch; /* epoch of the journal that already saved its before-image */
} view_entry_t;

/* Before-image of one key, in the order the keys were first written. */
typedef struct {
    uint8_t *key;
    size_t   key_len;
    int      had_prev;
    uint8_t *prev;
    size_t   prev_len;
} journal_entry_t;

struct mxd_state_view {
    view_entry_t *entries;
    size_t        count;
    size_t        capacity;
    uint32_t     *slots;      /* open addressing: index into entries + 1, 0 = empty */
    size_t        slot_count; /* power of two */

    int              journaling;
    uint32_t         epoch;
    journal_entry_t *journal;
    size_t           journal_count;
    size_t           journal_capacity;
};

static uint64_t hash_key(const uint8_t *key, size_t len) {
    uint64_t h = 1469598103934665603ULL;          /* FNV-1a */
    for (size_t i = 0; i < len; i++) {
        h ^= key[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static view_entry_t *find_entry(const mxd_state_view_t *view, const uint8_t *key, size_t key_len) {
    if (view->slot_count == 0) return NULL;
    size_t mask = view->slot_count - 1;
    size_t i = (size_t)hash_key(key, key_len) & mask;
    while (view->slots[i] != 0) {
        view_entry_t *e = &view->entries[view->slots[i] - 1];
        if (e->key_len == key_len && memcmp(e->key, key, key_len) == 0) {
            return e;
        }
        i = (i + 1) & mask;
    }
    return NULL;
}

static int rebuild_slots(mxd_state_view_t *view, size_t slot_count) {
    uint32_t *slots = calloc(slot_count, sizeof(uint32_t));
    if (!slots) return -1;
    size_t mask = slot_count - 1;
    for (size_t n = 0; n < view->count; n++) {
        size_t i = (size_t)hash_key(view->entries[n].key, view->entries[n].key_len) & mask;
        while (slots[i] != 0) i = (i + 1) & mask;
        slots[i] = (uint32_t)(n + 1);
    }
    free(view->slots);
    view->slots = slots;
    view->slot_count = slot_count;
    return 0;
}

static view_entry_t *add_entry(mxd_state_view_t *view, const uint8_t *key, size_t key_len) {
    if (view->count == view->capacity) {
        size_t cap = view->capacity ? view->capacity * 2 : 64;
        view_entry_t *grown = realloc(view->entries, cap * sizeof(view_entry_t));
        if (!grown) return NULL;
        view->entries = grown;
        view->capacity = cap;
    }
    /* Keep the table at most half full. */
    if ((view->count + 1) * 2 > view->slot_count) {
        size_t slots = view->slot_count ? view->slot_count * 2 : 128;
        if (rebuild_slots(view, slots) != 0) return NULL;
    }
    view_entry_t *e = &view->entries[view->count];
    memset(e, 0, sizeof(*e));
    e->key = malloc(key_len ? key_len : 1);
    if (!e->key) return NULL;
    memcpy(e->key, key, key_len);
    e->key_len = key_len;

    size_t mask = view->slot_count - 1;
    size_t i = (size_t)hash_key(key, key_len) & mask;
    while (view->slots[i] != 0) i = (i + 1) & mask;
    view->slots[i] = (uint32_t)(view->count + 1);
    view->count++;
    return e;
}

static void clear_journal(mxd_state_view_t *view) {
    for (size_t i = 0; i < view->journal_count; i++) {
        free(view->journal[i].key);
        free(view->journal[i].prev);
    }
    view->journal_count = 0;
}

static void clear_entries(mxd_state_view_t *view) {
    for (size_t i = 0; i < view->count; i++) {
        free(view->entries[i].key);
        free(view->entries[i].value);
    }
    view->count = 0;
    if (view->slots) memset(view->slots, 0, view->slot_count * sizeof(uint32_t));
}

mxd_state_view_t *mxd_state_view_create(void) {
    if (!mxd_get_rocksdb_db()) return NULL;
    return calloc(1, sizeof(mxd_state_view_t));
}

void mxd_state_view_destroy(mxd_state_view_t *view) {
    if (!view) return;
    clear_entries(view);
    clear_journal(view);
    free(view->entries);
    free(view->slots);
    free(view->journal);
    free(view);
}

/* Value of a key in the database alone. 0 found, 1 absent, -1 error. */
static int db_get(const uint8_t *key, size_t key_len, uint8_t **value, size_t *value_len) {
    rocksdb_t *db = mxd_get_rocksdb_db();
    if (!db) return -1;
    char *err = NULL;
    size_t len = 0;
    char *val = rocksdb_get(db, mxd_get_rocksdb_readoptions(), (const char *)key, key_len, &len, &err);
    if (err) {
        MXD_LOG_ERROR("view", "Database read failed: %s", err);
        free(err);
        free(val);
        return -1;
    }
    if (!val) return 1;
    if (value) {
        /* Hand back a buffer the caller can free even for an empty value. */
        uint8_t *copy = malloc(len ? len : 1);
        if (!copy) { free(val); return -1; }
        memcpy(copy, val, len);
        *value = copy;
    }
    if (value_len) *value_len = len;
    free(val);
    return 0;
}

int mxd_state_view_get(mxd_state_view_t *view, const uint8_t *key, size_t key_len,
                       uint8_t **value, size_t *value_len) {
    if (!view || !key) return -1;
    view_entry_t *e = find_entry(view, key, key_len);
    if (!e) {
        return db_get(key, key_len, value, value_len);
    }
    if (e->deleted) return 1;
    if (value) {
        uint8_t *copy = malloc(e->value_len ? e->value_len : 1);
        if (!copy) return -1;
        if (e->value_len) memcpy(copy, e->value, e->value_len);
        *value = copy;
    }
    if (value_len) *value_len = e->value_len;
    return 0;
}

/* Record the before-image of a key the open journal has not seen yet. */
static int journal_before_image(mxd_state_view_t *view, view_entry_t *e,
                                const uint8_t *key, size_t key_len) {
    if (view->journal_count == view->journal_capacity) {
        size_t cap = view->journal_capacity ? view->journal_capacity * 2 : 64;
        journal_entry_t *grown = realloc(view->journal, cap * sizeof(journal_entry_t));
        if (!grown) return -1;
        view->journal = grown;
        view->journal_capacity = cap;
    }
    journal_entry_t *j = &view->journal[view->journal_count];
    memset(j, 0, sizeof(*j));

    if (e) {
        if (!e->deleted) {
            j->had_prev = 1;
            j->prev_len = e->value_len;
            j->prev = malloc(e->value_len ? e->value_len : 1);
            if (!j->prev) return -1;
            if (e->value_len) memcpy(j->prev, e->value, e->value_len);
        }
    } else {
        int rc = db_get(key, key_len, &j->prev, &j->prev_len);
        if (rc < 0) return -1;
        j->had_prev = (rc == 0);
    }
    j->key = malloc(key_len ? key_len : 1);
    if (!j->key) { free(j->prev); return -1; }
    memcpy(j->key, key, key_len);
    j->key_len = key_len;
    view->journal_count++;
    return 0;
}

static int view_write(mxd_state_view_t *view, const uint8_t *key, size_t key_len,
                      const uint8_t *value, size_t value_len, int deleted, int journaled) {
    if (!view || !key || key_len == 0 || key_len > UINT16_MAX || value_len > UINT32_MAX) return -1;
    view_entry_t *e = find_entry(view, key, key_len);

    if (journaled && view->journaling && (!e || e->journal_epoch != view->epoch)) {
        if (journal_before_image(view, e, key, key_len) != 0) return -1;
    }
    if (!e) {
        e = add_entry(view, key, key_len);
        if (!e) return -1;
    }
    if (journaled && view->journaling) {
        e->journal_epoch = view->epoch;
    }

    uint8_t *copy = NULL;
    if (!deleted && value_len > 0) {
        copy = malloc(value_len);
        if (!copy) return -1;
        memcpy(copy, value, value_len);
    }
    free(e->value);
    e->value = copy;
    e->value_len = deleted ? 0 : value_len;
    e->deleted = deleted;
    return 0;
}

int mxd_state_view_put(mxd_state_view_t *view, const uint8_t *key, size_t key_len,
                       const uint8_t *value, size_t value_len) {
    if (value_len > 0 && !value) return -1;
    return view_write(view, key, key_len, value, value_len, 0, 1);
}

int mxd_state_view_delete(mxd_state_view_t *view, const uint8_t *key, size_t key_len) {
    return view_write(view, key, key_len, NULL, 0, 1, 1);
}

int mxd_state_view_journal_begin(mxd_state_view_t *view) {
    if (!view || view->journaling) return -1;
    clear_journal(view);
    view->epoch++;
    if (view->epoch == 0) {                 /* wrapped: no entry may look journaled */
        for (size_t i = 0; i < view->count; i++) view->entries[i].journal_epoch = 0;
        view->epoch = 1;
    }
    view->journaling = 1;
    return 0;
}

/* Undo record layout (big-endian):
 *   u32 count
 *   count x { u16 key_len | key | u8 had_prev | u32 prev_len | prev } */
int mxd_state_view_journal_end(mxd_state_view_t *view, uint8_t **undo, size_t *undo_len) {
    if (!view || !view->journaling || !undo || !undo_len) return -1;
    view->journaling = 0;

    size_t size = 4;
    for (size_t i = 0; i < view->journal_count; i++) {
        size += 2 + view->journal[i].key_len + 1 + 4 + view->journal[i].prev_len;
    }
    uint8_t *buf = malloc(size);
    if (!buf) { clear_journal(view); return -1; }
    uint8_t *p = buf;
    uint32_t n = (uint32_t)view->journal_count;
    *p++ = (uint8_t)(n >> 24); *p++ = (uint8_t)(n >> 16); *p++ = (uint8_t)(n >> 8); *p++ = (uint8_t)n;
    for (size_t i = 0; i < view->journal_count; i++) {
        const journal_entry_t *j = &view->journal[i];
        *p++ = (uint8_t)(j->key_len >> 8); *p++ = (uint8_t)j->key_len;
        memcpy(p, j->key, j->key_len); p += j->key_len;
        *p++ = j->had_prev ? 1 : 0;
        uint32_t pl = (uint32_t)j->prev_len;
        *p++ = (uint8_t)(pl >> 24); *p++ = (uint8_t)(pl >> 16); *p++ = (uint8_t)(pl >> 8); *p++ = (uint8_t)pl;
        if (j->prev_len) { memcpy(p, j->prev, j->prev_len); p += j->prev_len; }
    }
    clear_journal(view);
    *undo = buf;
    *undo_len = size;
    return 0;
}

int mxd_state_view_journal_rollback(mxd_state_view_t *view) {
    if (!view || !view->journaling) return -1;
    view->journaling = 0;
    int rc = 0;
    for (size_t i = view->journal_count; i-- > 0; ) {
        const journal_entry_t *j = &view->journal[i];
        if (view_write(view, j->key, j->key_len, j->prev, j->prev_len, !j->had_prev, 0) != 0) rc = -1;
    }
    clear_journal(view);
    return rc;
}

int mxd_state_view_apply_undo(mxd_state_view_t *view, const uint8_t *undo, size_t undo_len) {
    if (!view || !undo || undo_len < 4) return -1;
    const uint8_t *p = undo;
    const uint8_t *end = undo + undo_len;
    uint32_t n = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
    p += 4;

    /* Parse first, so a malformed record changes nothing; then restore in
     * reverse order of the original writes. */
    typedef struct { const uint8_t *key; size_t key_len; int had_prev; const uint8_t *prev; size_t prev_len; } item_t;
    if (n > undo_len) return -1;
    item_t *items = calloc(n ? n : 1, sizeof(item_t));
    if (!items) return -1;
    for (uint32_t i = 0; i < n; i++) {
        if ((size_t)(end - p) < 2) { free(items); return -1; }
        size_t kl = ((size_t)p[0] << 8) | p[1];
        p += 2;
        if (kl == 0 || (size_t)(end - p) < kl + 1 + 4) { free(items); return -1; }
        items[i].key = p; items[i].key_len = kl;
        p += kl;
        items[i].had_prev = (*p++ != 0);
        size_t pl = ((size_t)p[0] << 24) | ((size_t)p[1] << 16) | ((size_t)p[2] << 8) | p[3];
        p += 4;
        if ((size_t)(end - p) < pl) { free(items); return -1; }
        items[i].prev = p; items[i].prev_len = pl;
        p += pl;
    }
    if (p != end) { free(items); return -1; }

    int rc = 0;
    for (uint32_t i = n; i-- > 0; ) {
        int w = items[i].had_prev
            ? mxd_state_view_put(view, items[i].key, items[i].key_len, items[i].prev, items[i].prev_len)
            : mxd_state_view_delete(view, items[i].key, items[i].key_len);
        if (w != 0) rc = -1;
    }
    free(items);
    return rc;
}

size_t mxd_state_view_pending(const mxd_state_view_t *view) {
    return view ? view->count : 0;
}

/* Write options of a durable commit: the batch is synced to disk before the
 * write returns. Created once and kept for the life of the process. */
static rocksdb_writeoptions_t *g_durable_options = NULL;
static pthread_once_t g_durable_once = PTHREAD_ONCE_INIT;
static unsigned long g_durable_commits = 0;

static void create_durable_options(void) {
    g_durable_options = rocksdb_writeoptions_create();
    if (g_durable_options) {
        rocksdb_writeoptions_set_sync(g_durable_options, 1);
    }
}

static int commit_with(mxd_state_view_t *view, rocksdb_writeoptions_t *options) {
    if (!view || view->journaling || !options) return -1;
    rocksdb_t *db = mxd_get_rocksdb_db();
    if (!db) return -1;
    if (view->count == 0) return 0;

    rocksdb_writebatch_t *batch = rocksdb_writebatch_create();
    if (!batch) return -1;
    for (size_t i = 0; i < view->count; i++) {
        const view_entry_t *e = &view->entries[i];
        if (e->deleted) {
            rocksdb_writebatch_delete(batch, (const char *)e->key, e->key_len);
        } else {
            rocksdb_writebatch_put(batch, (const char *)e->key, e->key_len,
                                   (const char *)(e->value ? e->value : (const uint8_t *)""), e->value_len);
        }
    }
    char *err = NULL;
    rocksdb_write(db, options, batch, &err);
    rocksdb_writebatch_destroy(batch);
    if (err) {
        int io = mxd_is_io_error(err);
        MXD_LOG_ERROR("view", "State commit failed: %s", err);
        free(err);
        return io ? MXD_ERR_IO : -1;
    }
    clear_entries(view);
    return 0;
}

int mxd_state_view_commit(mxd_state_view_t *view) {
    return commit_with(view, mxd_get_rocksdb_writeoptions());
}

int mxd_state_view_commit_durable(mxd_state_view_t *view) {
    pthread_once(&g_durable_once, create_durable_options);
    int had_changes = (view && view->count > 0);
    int rc = commit_with(view, g_durable_options);
    if (rc == 0 && had_changes) {
        __atomic_add_fetch(&g_durable_commits, 1, __ATOMIC_RELAXED);
    }
    return rc;
}

unsigned long mxd_state_view_durable_commits(void) {
    return __atomic_load_n(&g_durable_commits, __ATOMIC_RELAXED);
}
