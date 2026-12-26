/*
 * test_state_view.c — the working copy of the state that v12 blocks are
 * validated against, and its undo journal.
 *
 *   A. Reads look at the view first and then at the database; writes stay in
 *      the view until it is committed; a view that is dropped leaves no trace.
 *   B. The journal records before-images; applying the undo record puts every
 *      key back exactly as it was, whatever sequence of writes it saw.
 *   C. UTXO records and block records go through the view and land, with the
 *      block count, in one commit.
 *
 * Checks are explicit rather than assert(): a Release build defines NDEBUG.
 */

#include "../include/mxd_state_view.h"
#include "../include/mxd_blockchain.h"
#include "../include/mxd_blockchain_db.h"
#include "../include/mxd_rocksdb_globals.h"
#include "../include/mxd_utxo.h"

#include <rocksdb/c.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define DB_PATH "test_state_view_db"

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, msg); \
        fflush(stdout); \
        exit(1); \
    } \
} while (0)

#define SECTION(name) do { printf("\n=== %s ===\n", name); fflush(stdout); } while (0)

static void db_put(const char *key, const char *value) {
    char *err = NULL;
    rocksdb_put(mxd_get_rocksdb_db(), mxd_get_rocksdb_writeoptions(), key, strlen(key), value, strlen(value), &err);
    CHECK(err == NULL, "direct put");
}

/* Value of a key in the database itself ("" when stored empty, NULL when absent). */
static char *db_get(const char *key) {
    char *err = NULL;
    size_t len = 0;
    char *v = rocksdb_get(mxd_get_rocksdb_db(), mxd_get_rocksdb_readoptions(), key, strlen(key), &len, &err);
    CHECK(err == NULL, "direct get");
    if (!v) return NULL;
    char *s = malloc(len + 1);
    memcpy(s, v, len);
    s[len] = '\0';
    free(v);
    return s;
}

static int db_is(const char *key, const char *expected) {
    char *v = db_get(key);
    int same = (expected == NULL) ? (v == NULL) : (v != NULL && strcmp(v, expected) == 0);
    free(v);
    return same;
}

static int view_is(mxd_state_view_t *view, const char *key, const char *expected) {
    uint8_t *v = NULL;
    size_t len = 0;
    int rc = mxd_state_view_get(view, (const uint8_t *)key, strlen(key), &v, &len);
    if (rc < 0) return 0;
    int same;
    if (expected == NULL) {
        same = (rc == 1);
    } else {
        same = (rc == 0 && len == strlen(expected) && memcmp(v, expected, len) == 0);
    }
    free(v);
    return same;
}

static int vput(mxd_state_view_t *view, const char *key, const char *value) {
    return mxd_state_view_put(view, (const uint8_t *)key, strlen(key), (const uint8_t *)value, strlen(value));
}

static int vdel(mxd_state_view_t *view, const char *key) {
    return mxd_state_view_delete(view, (const uint8_t *)key, strlen(key));
}

/* ------------------------------------------------------------------------- */
static void test_overlay(void) {
    SECTION("A: the view overlays the database and commits in one batch");
    db_put("t:a", "1");
    db_put("t:b", "2");

    mxd_state_view_t *v = mxd_state_view_create();
    CHECK(v != NULL, "create view");
    CHECK(view_is(v, "t:a", "1") && view_is(v, "t:b", "2"), "reads fall through to the database");
    CHECK(view_is(v, "t:none", NULL), "a missing key is absent");

    CHECK(vput(v, "t:a", "10") == 0 && vput(v, "t:c", "30") == 0 && vdel(v, "t:b") == 0, "writes");
    CHECK(view_is(v, "t:a", "10") && view_is(v, "t:c", "30") && view_is(v, "t:b", NULL), "the view sees its own writes");
    CHECK(db_is("t:a", "1") && db_is("t:b", "2") && db_is("t:c", NULL), "the database does not, before commit");
    CHECK(mxd_state_view_pending(v) == 3, "three keys pending");

    /* A key written and then deleted, and one deleted and then written. */
    CHECK(vput(v, "t:d", "x") == 0 && vdel(v, "t:d") == 0, "put then delete");
    CHECK(vdel(v, "t:a") == 0 && vput(v, "t:a", "11") == 0, "delete then put");
    CHECK(view_is(v, "t:d", NULL) && view_is(v, "t:a", "11"), "the last write wins");

    /* An empty value is a value. */
    CHECK(mxd_state_view_put(v, (const uint8_t *)"t:e", 3, NULL, 0) == 0, "empty value");
    CHECK(view_is(v, "t:e", ""), "an empty value exists");

    CHECK(mxd_state_view_commit(v) == 0, "commit");
    CHECK(db_is("t:a", "11") && db_is("t:b", NULL) && db_is("t:c", "30") && db_is("t:d", NULL) && db_is("t:e", ""),
          "after commit the database holds exactly the view");
    CHECK(mxd_state_view_pending(v) == 0, "the view is empty after commit");
    mxd_state_view_destroy(v);

    /* A dropped view leaves no trace. */
    v = mxd_state_view_create();
    CHECK(vput(v, "t:a", "999") == 0 && vdel(v, "t:c") == 0 && vput(v, "t:new", "n") == 0, "writes");
    mxd_state_view_destroy(v);
    CHECK(db_is("t:a", "11") && db_is("t:c", "30") && db_is("t:new", NULL), "a view that is dropped changes nothing");

    /* Many keys: the table grows. */
    v = mxd_state_view_create();
    char key[32], val[32];
    for (int i = 0; i < 5000; i++) {
        snprintf(key, sizeof(key), "t:many:%d", i);
        snprintf(val, sizeof(val), "v%d", i);
        CHECK(vput(v, key, val) == 0, "put many");
    }
    for (int i = 0; i < 5000; i += 7) {
        snprintf(key, sizeof(key), "t:many:%d", i);
        snprintf(val, sizeof(val), "v%d", i);
        CHECK(view_is(v, key, val), "read back many");
    }
    CHECK(mxd_state_view_pending(v) == 5000, "5000 keys pending");
    mxd_state_view_destroy(v);
}

/* ------------------------------------------------------------------------- */
static void test_journal(void) {
    SECTION("B: the undo record restores every key exactly");
    db_put("j:keep", "k");
    db_put("j:over", "old");
    db_put("j:gone", "g");
    db_put("j:twice", "t0");

    mxd_state_view_t *v = mxd_state_view_create();
    /* A write made before the journal opens is not the journal's business,
     * but it is the before-image of a later journaled write to that key. */
    CHECK(vput(v, "j:pre", "p0") == 0, "pre-journal write");

    CHECK(mxd_state_view_journal_begin(v) == 0, "open journal");
    CHECK(mxd_state_view_journal_begin(v) != 0, "only one journal at a time");
    CHECK(vput(v, "j:over", "new") == 0, "overwrite an existing key");
    CHECK(vdel(v, "j:gone") == 0, "delete an existing key");
    CHECK(vput(v, "j:fresh", "f") == 0, "create a key");
    CHECK(vput(v, "j:twice", "t1") == 0 && vput(v, "j:twice", "t2") == 0, "write a key twice");
    CHECK(vput(v, "j:temp", "x") == 0 && vdel(v, "j:temp") == 0, "create and delete a key");
    CHECK(vput(v, "j:pre", "p1") == 0, "overwrite the pre-journal key");
    CHECK(mxd_state_view_commit(v) != 0, "a view cannot be committed with its journal open");

    uint8_t *undo = NULL;
    size_t undo_len = 0;
    CHECK(mxd_state_view_journal_end(v, &undo, &undo_len) == 0 && undo != NULL && undo_len > 4, "close journal");
    CHECK(mxd_state_view_commit(v) == 0, "commit");
    CHECK(db_is("j:over", "new") && db_is("j:gone", NULL) && db_is("j:fresh", "f") && db_is("j:twice", "t2") &&
          db_is("j:temp", NULL) && db_is("j:pre", "p1") && db_is("j:keep", "k"), "the writes are in the database");

    /* Undo in a second view and commit: back to the state at journal open. */
    mxd_state_view_t *u = mxd_state_view_create();
    CHECK(mxd_state_view_apply_undo(u, undo, undo_len) == 0, "apply undo");
    CHECK(view_is(u, "j:over", "old") && view_is(u, "j:gone", "g") && view_is(u, "j:fresh", NULL), "undone inside the view");
    CHECK(db_is("j:over", "new"), "and not yet in the database");
    CHECK(mxd_state_view_commit(u) == 0, "commit undo");
    CHECK(db_is("j:over", "old") && db_is("j:gone", "g") && db_is("j:fresh", NULL) && db_is("j:twice", "t0") &&
          db_is("j:temp", NULL) && db_is("j:pre", "p0") && db_is("j:keep", "k"),
          "every key is back to its value when the journal opened");
    mxd_state_view_destroy(u);

    /* A truncated or padded record changes nothing. */
    mxd_state_view_t *bad = mxd_state_view_create();
    CHECK(mxd_state_view_apply_undo(bad, undo, undo_len - 1) != 0, "truncated undo record refused");
    CHECK(mxd_state_view_apply_undo(bad, undo, 3) != 0, "too short to hold a count");
    uint8_t *padded = malloc(undo_len + 1);
    memcpy(padded, undo, undo_len);
    padded[undo_len] = 0;
    CHECK(mxd_state_view_apply_undo(bad, padded, undo_len + 1) != 0, "trailing bytes refused");
    CHECK(mxd_state_view_pending(bad) == 0, "a refused record wrote nothing");
    free(padded);
    mxd_state_view_destroy(bad);
    free(undo);

    /* Rollback: abandon what the open journal saw and keep using the view. */
    CHECK(vput(v, "j:stay", "s") == 0, "a write outside the journal");
    CHECK(mxd_state_view_journal_begin(v) == 0, "open journal again");
    CHECK(vput(v, "j:over", "bad") == 0 && vdel(v, "j:keep") == 0 && vput(v, "j:stay", "s2") == 0, "writes to abandon");
    CHECK(mxd_state_view_journal_rollback(v) == 0, "rollback");
    CHECK(view_is(v, "j:over", "old") && view_is(v, "j:keep", "k") && view_is(v, "j:stay", "s"),
          "the view is as it was when the journal opened");
    CHECK(mxd_state_view_commit(v) == 0, "commit after rollback");
    CHECK(db_is("j:stay", "s") && db_is("j:over", "old") && db_is("j:keep", "k"), "only the writes outside the journal landed");

    /* An empty journal gives an empty, valid record. */
    CHECK(mxd_state_view_journal_begin(v) == 0, "open");
    CHECK(mxd_state_view_journal_end(v, &undo, &undo_len) == 0 && undo_len == 4, "empty record");
    CHECK(mxd_state_view_apply_undo(v, undo, undo_len) == 0, "an empty record applies");
    free(undo);
    mxd_state_view_destroy(v);
}

/* ------------------------------------------------------------------------- */
static void test_utxo_and_blocks(void) {
    SECTION("C: UTXO and block records land with the block count in one commit");
    uint8_t owner[32]; memset(owner, 0xA1, 32);
    uint8_t txh[64]; memset(txh, 0xB2, 64);

    mxd_state_view_t *v = mxd_state_view_create();
    mxd_utxo_t out;
    memset(&out, 0, sizeof(out));
    memcpy(out.tx_hash, txh, 64);
    out.output_index = 3;
    memcpy(out.owner_key, owner, 32);
    out.amount = 12345;
    out.required_signatures = 1;

    mxd_utxo_t got;
    CHECK(mxd_utxo_view_get(v, txh, 3, &got) == 1, "the output does not exist yet");
    CHECK(mxd_utxo_view_put(v, &out) == 0, "create the output in the view");
    CHECK(mxd_utxo_view_get(v, txh, 3, &got) == 0 && got.amount == 12345 && !got.is_spent &&
          memcmp(got.owner_key, owner, 32) == 0, "the view returns it");
    CHECK(mxd_find_utxo(txh, 3, &got) != 0, "the database does not have it yet");
    CHECK(mxd_get_balance(owner) == 0, "nor the balance");

    /* A block record and the block count go into the same view. */
    uint8_t zero[64] = {0};
    mxd_block_t g;
    memset(&g, 0, sizeof(g));
    CHECK(mxd_init_block(&g, zero) == 0, "init block");
    g.version = 12;
    g.height = 0;
    g.timestamp = 1700000000ULL;
    CHECK(mxd_calculate_block_hash(&g, g.block_hash) == 0, "hash");
    CHECK(mxd_db_view_put_block(v, &g, 1) == 0, "block record into the view");

    mxd_block_t probe;
    memset(&probe, 0, sizeof(probe));
    CHECK(mxd_retrieve_block_by_height(0, &probe) != 0, "the block is not in the database yet");
    uint32_t count = 99;
    CHECK(mxd_get_blockchain_height(&count) == 0 && count == 0, "nor the block count");

    CHECK(mxd_db_view_commit_with_height(v, 1) == 0, "one commit");
    CHECK(mxd_find_utxo(txh, 3, &got) == 0 && got.amount == 12345, "the output is in the database");
    CHECK(mxd_get_balance(owner) == 12345, "its owner index too");
    CHECK(mxd_retrieve_block_by_height(0, &probe) == 0 && memcmp(probe.block_hash, g.block_hash, 64) == 0, "the block by height");
    mxd_free_block(&probe);
    memset(&probe, 0, sizeof(probe));
    CHECK(mxd_retrieve_block_by_hash(g.block_hash, &probe) == 0, "the block by hash");
    mxd_free_block(&probe);
    CHECK(mxd_get_blockchain_height(&count) == 0 && count == 1, "the block count");
    CHECK(mxd_block_is_canonical(&g) == 1, "the block is the one of the chain at its height");

    /* Spend it under a journal, then undo: the output is unspent again. */
    CHECK(mxd_state_view_journal_begin(v) == 0, "open journal");
    CHECK(mxd_utxo_view_get(v, txh, 3, &got) == 0, "read");
    got.is_spent = 1;
    CHECK(mxd_utxo_view_put(v, &got) == 0, "mark spent");
    uint8_t *undo = NULL; size_t undo_len = 0;
    CHECK(mxd_state_view_journal_end(v, &undo, &undo_len) == 0, "close journal");
    CHECK(mxd_db_view_delete_height_key(v, 0) == 0, "take the height out of the index, same view");
    CHECK(mxd_db_view_commit_with_height(v, 0) == 0, "commit");
    CHECK(mxd_find_utxo(txh, 3, &got) == 0 && got.is_spent == 1, "spent in the database");
    CHECK(mxd_get_balance(owner) == 0, "balance gone");
    memset(&probe, 0, sizeof(probe));
    CHECK(mxd_retrieve_block_by_height(0, &probe) != 0, "height key gone");
    CHECK(mxd_retrieve_block_by_hash(g.block_hash, &probe) == 0, "the block stays under its hash");
    mxd_free_block(&probe);
    CHECK(mxd_block_is_canonical(&g) == 0, "and is no longer part of the chain");

    CHECK(mxd_state_view_apply_undo(v, undo, undo_len) == 0 && mxd_state_view_commit(v) == 0, "undo the spend");
    CHECK(mxd_find_utxo(txh, 3, &got) == 0 && got.is_spent == 0 && mxd_get_balance(owner) == 12345, "unspent again, exactly as before");
    free(undo);

    mxd_free_block(&g);
    mxd_state_view_destroy(v);
}

int main(void) {
    printf("=== State view tests ===\n");
    if (system("rm -rf " DB_PATH) != 0) printf("warning: could not remove stale test database\n");
    CHECK(mxd_state_view_create() == NULL, "no view without an open database");
    CHECK(mxd_init_blockchain_db(DB_PATH) == 0, "init DB");

    test_overlay();
    test_journal();
    test_utxo_and_blocks();

    mxd_close_blockchain_db();
    if (system("rm -rf " DB_PATH) != 0) printf("warning: could not remove test database\n");
    printf("\nAll state view tests passed.\n");
    return 0;
}
