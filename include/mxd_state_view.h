#ifndef MXD_STATE_VIEW_H
#define MXD_STATE_VIEW_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stddef.h>
#include <stdint.h>

/*
 * A working copy of the node state (MXD-CONS-02 §6).
 *
 * A view sits on top of the database: a read looks first at what the view
 * has changed and then at the database; a write stays in the view. Nothing
 * reaches the database until mxd_state_view_commit(), which writes every
 * change of the view in ONE batch, or mxd_state_view_destroy(), which drops
 * them. A block is validated against a view and either all of it lands or
 * none of it does.
 *
 * While a journal is open the view also records, for every key it writes,
 * the value the key had before the journal was opened (or that it did not
 * exist). Closing the journal returns those before-images as an undo record:
 * applying the record puts every key back exactly as it was. The record of a
 * block is what the block really changed, not what its bytes say it would.
 *
 * A view is not thread-safe; its owner serializes access.
 */
typedef struct mxd_state_view mxd_state_view_t;

/* A view over the open database. NULL when no database is open. */
mxd_state_view_t *mxd_state_view_create(void);

/* Drop the view and everything written to it since the last commit. */
void mxd_state_view_destroy(mxd_state_view_t *view);

/* Read a key. Returns 0 and a malloc'd copy in *value (the caller frees it),
 * 1 when the key does not exist, -1 on error. value/value_len may be NULL to
 * test for existence only. */
int mxd_state_view_get(mxd_state_view_t *view, const uint8_t *key, size_t key_len,
                       uint8_t **value, size_t *value_len);

/* Write or delete a key in the view. Return 0 on success. */
int mxd_state_view_put(mxd_state_view_t *view, const uint8_t *key, size_t key_len,
                       const uint8_t *value, size_t value_len);
int mxd_state_view_delete(mxd_state_view_t *view, const uint8_t *key, size_t key_len);

/* Open a journal: from here on the first write to each key records its
 * before-image. Only one journal is open at a time. */
int mxd_state_view_journal_begin(mxd_state_view_t *view);

/* Close the journal and return the undo record of the writes made while it
 * was open (malloc'd, the caller frees it). */
int mxd_state_view_journal_end(mxd_state_view_t *view, uint8_t **undo, size_t *undo_len);

/* Close the journal and restore, inside the view, every key written while it
 * was open. Used when what was being applied turns out invalid and the view
 * must go on being used. */
int mxd_state_view_journal_rollback(mxd_state_view_t *view);

/* Apply an undo record to the view: every key of the record goes back to its
 * before-image. Returns 0 on success, -1 on a malformed record. */
int mxd_state_view_apply_undo(mxd_state_view_t *view, const uint8_t *undo, size_t undo_len);

/* Number of keys the view would write or delete on commit. */
size_t mxd_state_view_pending(const mxd_state_view_t *view);

/* Write every change of the view to the database in one atomic batch and
 * leave the view empty. Returns 0, or MXD_ERR_IO / -1 with the database
 * untouched. */
int mxd_state_view_commit(mxd_state_view_t *view);

/* The same, and the batch is on disk when the call returns, whatever the
 * write options the database was opened with. Used for what must survive a
 * power cut once it is acknowledged: the batch of a block and the state
 * rewritten before the first v12 block. */
int mxd_state_view_commit_durable(mxd_state_view_t *view);

/* Number of durable commits that wrote something, since the process started. */
unsigned long mxd_state_view_durable_commits(void);

#ifdef __cplusplus
}
#endif

#endif /* MXD_STATE_VIEW_H */
