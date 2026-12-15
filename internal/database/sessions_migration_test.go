package database

// Regression test for the "Could not start session. Try again." login failure:
// a sessions table created by a pre-2FA binary lacks otp_hash/otp_expires (and
// possibly state/ip/...), so CreateSession's INSERT failed with "no such column".
// New() must reconcile those columns onto an old sessions table at startup.

import (
	"database/sql"
	"testing"
)

func TestSessionsTableReconciledFromOldSchema(t *testing.T) {
	dbfile := t.TempDir() + "/old.db"

	// Pre-create a minimal, pre-2FA sessions table (+ a row, to prove the ALTERs
	// work even when the table already has data).
	raw, err := sql.Open("sqlite", dbfile)
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	if _, err := raw.Exec(`CREATE TABLE sessions (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL,
		created_at DATETIME NOT NULL,
		expires_at DATETIME NOT NULL)`); err != nil {
		t.Fatalf("create old sessions: %v", err)
	}
	if _, err := raw.Exec(`INSERT INTO sessions (id,user_id,created_at,expires_at) VALUES ('x','u',datetime('now'),datetime('now'))`); err != nil {
		t.Fatalf("seed old session row: %v", err)
	}
	raw.Close()

	db, err := New(dbfile)
	if err != nil {
		t.Fatalf("New() on an old-schema DB must not fail: %v", err)
	}
	defer db.Close()

	for _, col := range []string{"otp_hash", "otp_expires", "state", "last_seen_at", "ip", "user_agent"} {
		var has int
		db.Get(&has, "SELECT COUNT(*) FROM pragma_table_info('sessions') WHERE name='"+col+"'")
		if has == 0 {
			t.Errorf("sessions.%s was not added by the reconcile migration — login INSERT would still fail", col)
		}
	}
}
