package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	bolt "go.etcd.io/bbolt"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/fsutil"
)

type Operation struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Stage    string `json:"stage"`
	Binding  string `json:"binding"`
	Revision int64  `json:"revision,omitempty"`
}

// Hold is called under the run lock before starting workers. Release after joining them.
func (l *Ledger) Hold() (func(), error) {
	l.dbMu.Lock()
	if l.db != nil {
		l.dbMu.Unlock()
		return nil, errors.New("ledger is already held")
	}
	db, err := openBolt(l.boltPath, false)
	if err != nil {
		l.dbMu.Unlock()
		return nil, err
	}
	l.db = db
	l.dbMu.Unlock()
	return func() {
		l.dbMu.Lock()
		defer l.dbMu.Unlock()
		if l.db == db {
			_ = db.Close()
			l.db = nil
		}
	}, nil
}
func (l *Ledger) open(ro bool) (*bolt.DB, func(), error) {
	l.dbMu.RLock()
	if l.db != nil {
		db := l.db
		return db, l.dbMu.RUnlock, nil
	}
	l.dbMu.RUnlock()
	db, err := openBolt(l.boltPath, ro)
	return db, func() { _ = db.Close() }, err
}

func (l *Ledger) ReadMeta(key string, out any) error {
	db, closeDB, err := l.open(true)
	if err != nil {
		return err
	}
	defer closeDB()
	return db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(bucketMeta).Get([]byte(key))
		if raw == nil {
			return os.ErrNotExist
		}
		return json.Unmarshal(raw, out)
	})
}

// Before a schema transition, snapshot an existing bbolt file atomically without
// running the initializer. Missing / empty files must not be mistaken for a fresh join.
func BackupLedger(path string) error {
	if err := RejectSymlink(path); err != nil {
		return err
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st.Size() == 0 {
		return errors.New("empty ledger; restore the previous snapshot")
	}
	db, err := openBolt(path, true)
	if err != nil {
		return err
	}
	defer db.Close()
	backupPath := path + ".before-coordinator"
	if err := RejectSymlink(backupPath); err != nil {
		return err
	}
	return db.View(func(tx *bolt.Tx) error {
		m := tx.Bucket(bucketMeta)
		if m == nil || m.Get([]byte("epoch")) == nil || m.Get([]byte("next_seq")) == nil {
			return errors.New("ledger is missing identity or sequence")
		}
		if m.Get([]byte("management")) != nil {
			return nil
		}
		parent := filepath.Dir(backupPath)
		tmp, err := os.CreateTemp(parent, ".before-coordinator-*.tmp")
		if err != nil {
			return err
		}
		tmpPath := tmp.Name()
		cleanup := true
		defer func() {
			if cleanup {
				_ = os.Remove(tmpPath)
			}
		}()
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			return err
		}
		if _, err := tx.WriteTo(tmp); err != nil {
			_ = tmp.Close()
			return err
		}
		if err := tmp.Sync(); err != nil {
			_ = tmp.Close()
			return err
		}
		if err := tmp.Close(); err != nil {
			return err
		}
		if err := os.Rename(tmpPath, backupPath); err != nil {
			return err
		}
		cleanup = false
		return fsutil.SyncDir(parent)
	})
}

// StartBinding resets only the sampling epoch and transient binding error state.
// Old outbox, totals and sequence survive a verified return to the same server.
func (l *Ledger) StartBinding(id string, request map[string]any) error {
	db, closeDB, err := l.open(false)
	if err != nil {
		return err
	}
	defer closeDB()
	return db.Update(func(tx *bolt.Tx) error {
		m := tx.Bucket(bucketMeta)
		for _, b := range [][]byte{bucketAliases, bucketBaselines, bucketRejected} {
			if err := tx.DeleteBucket(b); err != nil {
				return err
			}
			if _, err := tx.CreateBucket(b); err != nil {
				return err
			}
		}
		for _, k := range []string{
			"managed_digest", "target_revision", "last_sync_at", "last_sample_at",
			"conflict", "sync_error", "apply_error", "collector_error",
			"collector_error_at", "error_at", "auth_error", "last_apply_at",
			"service_running", "core_epoch", "activity",
			"registration_aliases", "registration_fingerprint", "adoption_prepared",
		} {
			if err := m.Delete([]byte(k)); err != nil {
				return err
			}
		}
		for k, v := range map[string]any{"applied_revision": 0, "management": "registering", "registration_payload": request, "pending_op": Operation{ID: id, Kind: "join", Stage: "submitted", Binding: id}} {
			if err := putMetaTx(m, k, v); err != nil {
				return err
			}
		}
		return nil
	})
}
