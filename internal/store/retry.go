package store

import (
	"context"
	"database/sql"
	"errors"
)

// commitCheckResult commits SaveCheckResult's transaction. Tests replace it
// to make COMMIT fail, which must never be reported as retryable: the
// caller cannot tell whether the result was written, and a retry could
// insert it (and count it in daily_uptime) twice.
var commitCheckResult = func(tx *sql.Tx) error { return tx.Commit() }

// notCommittedError marks an error returned by SaveCheckResult before COMMIT
// was attempted: the transaction was rolled back and nothing was written.
type notCommittedError struct{ err error }

func (e *notCommittedError) Error() string { return e.err.Error() }
func (e *notCommittedError) Unwrap() error { return e.err }

func notCommitted(err error) error { return &notCommittedError{err: err} }

// NotCommitted marks err as an error that happened before a transaction was
// committed (nothing written). It is for CheckerStore implementations other
// than SQLiteStore, such as test fakes.
func NotCommitted(err error) error { return notCommitted(err) }

// RetryableSaveError reports whether an error from SaveCheckResult may be
// retried by calling SaveCheckResult again with the same result: it was
// returned before COMMIT was attempted (so the result was not written and a
// retry cannot insert it twice), it is SQLITE_BUSY or SQLITE_LOCKED (another
// connection held the write lock past busy_timeout), and it is not a
// cancellation or deadline. COMMIT errors are never retryable: the caller
// cannot tell whether the result was written.
func RetryableSaveError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var nc *notCommittedError
	if !errors.As(err, &nc) {
		return false
	}
	return isTransientTxError(nc.err)
}
