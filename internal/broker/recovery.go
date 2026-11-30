// Recovery of interrupted work and changes to active or stored jobs.
package broker

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// verifyObject checks the retained original against its expected digest and size.
func (b *Broker) verifyObject(path, digest string, size int64) error {
	f, err := openPrivate(path, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() != size || size < 0 || size > MaxInputBytes {
		return failure("INPUT_HASH_MISMATCH", 409)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, MaxInputBytes+1))
	if err != nil || n != size || hex.EncodeToString(h.Sum(nil)) != digest {
		return failure("INPUT_HASH_MISMATCH", 409)
	}
	return nil
}

// publishObject verifies and syncs the stored original before removing the partial copy.
func (b *Broker) publishObject(objectID, digest string, size int64) error {
	tmp := filepath.Join(b.config.DataDir, "partial", objectID)
	final := filepath.Join(b.config.DataDir, "objects", objectID)
	_, err := os.Lstat(final)
	if errors.Is(err, os.ErrNotExist) {
		if err = b.verifyObject(tmp, digest, size); err != nil {
			return failure("RECOVERY_REQUIRED", 503)
		}
		if err = os.Link(tmp, final); err != nil {
			return failure("RECOVERY_REQUIRED", 503)
		}
	} else if err != nil {
		return failure("RECOVERY_REQUIRED", 503)
	}
	if err = b.verifyObject(final, digest, size); err != nil {
		return failure("RECOVERY_REQUIRED", 503)
	}
	if err = syncDirectory(filepath.Dir(final)); err != nil {
		return storageError()
	}
	if _, err = os.Lstat(tmp); err == nil {
		if err = b.verifyObject(tmp, digest, size); err != nil {
			return failure("RECOVERY_REQUIRED", 503)
		}
		if err = os.Remove(tmp); err != nil {
			return failure("CLEANUP_PENDING", 503)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return storageError()
	}
	if syncDirectory(filepath.Dir(tmp)) != nil {
		return storageError()
	}
	return nil
}

// recover resumes incomplete persistent work before starting new jobs.
func (b *Broker) recover() error {
	type reserved struct {
		job, object, digest string
		size                int64
		cancelled           int
	}
	// Scan each reservation's input and the persisted status of its copy.
	unfinished, err := queryRows(context.Background(), b.db, func(row *sql.Rows) (reserved, error) {
		var r reserved
		err := row.Scan(&r.job, &r.object, &r.digest, &r.size, &r.cancelled)
		return r, err
	}, "SELECT job_id,object_id,complete_sha,complete_size,cancel_requested FROM reservations")
	if err != nil {
		return err
	}
	for _, r := range unfinished {
		j, err := readJob(context.Background(), b.db, r.job)
		if err != nil {
			return err
		}
		terminal := j.IntakeStatus == "FAILED" || j.IntakeStatus == "CANCELLED"
		if !terminal && r.digest != "" && r.cancelled == 0 {
			if err = b.publishObject(r.object, r.digest, r.size); err != nil {
				b.recoveryBlocked = true
				continue
			}
			if _, err = b.commitInput(r.job, r.object, r.digest, r.size); err != nil {
				return err
			}
		} else {
			code := "INTERRUPTED"
			if r.cancelled != 0 {
				code = "CANCELLED"
			}
			_, err = b.failIntakeLocked(r.job, r.object, failure(code, 409), false)
			var expected *Error
			if !errors.As(err, &expected) || expected.Receipt == nil {
				return storageError()
			}
		}
	}
	type deletion struct{ object, job string }
	// Scan the persisted job and object binding for each unfinished deletion.
	deletions, err := queryRows(context.Background(), b.db, func(row *sql.Rows) (deletion, error) {
		var d deletion
		err := row.Scan(&d.object, &d.job)
		return d, err
	}, "SELECT object_id,job_id FROM object_deletions")
	if err != nil {
		return err
	}
	for _, d := range deletions {
		if _, err = b.finishOriginalDeletion(context.Background(), d.job, d.object); err != nil {
			b.recoveryBlocked = true
		}
	}
	partials := make(map[string]bool)
	objects := make(map[string]bool)
	pending, err := b.queryIDs(context.Background(), "SELECT object_id FROM reservations")
	if err != nil {
		return err
	}
	for _, id := range pending {
		partials[id] = true
		objects[id] = true
	}
	type stored struct {
		id, job string
		size    int64
	}
	// Scan each retained original's identity and expected size for the disk reconciliation.
	originals, err := queryRows(context.Background(), b.db, func(row *sql.Rows) (stored, error) {
		var o stored
		err := row.Scan(&o.id, &o.job, &o.size)
		return o, err
	}, "SELECT id,job_id,size FROM objects WHERE available=1")
	if err != nil {
		return err
	}
	for _, o := range originals {
		objects[o.id] = true
		info, e := os.Lstat(filepath.Join(b.config.DataDir, "objects", o.id))
		code := ""
		if errors.Is(e, os.ErrNotExist) {
			code = "INPUT_MISSING"
		} else if e != nil || !info.Mode().IsRegular() || info.Size() != o.size {
			code = "RECOVERY_REQUIRED"
		}
		if code != "" {
			b.recoveryBlocked = true
			j, e := readJob(context.Background(), b.db, o.job)
			if e != nil {
				return e
			}
			if j.InputReceipt != nil {
				j.InputReceipt.ContentAvailable = false
			}
			found := false
			for _, reason := range j.ReasonCodes {
				if reason == code {
					found = true
				}
			}
			if !found {
				j.ReasonCodes = append(j.ReasonCodes, code)
			}
			if _, e = b.db.Exec("UPDATE jobs SET data=? WHERE id=?", encode(j), o.job); e != nil {
				return storageError()
			}
		}
	}
	for dir, known := range map[string]map[string]bool{"partial": partials, "objects": objects} {
		entries, err := os.ReadDir(filepath.Join(b.config.DataDir, dir))
		if err != nil {
			return storageError()
		}
		for _, entry := range entries {
			if !known[entry.Name()] || entry.Type()&os.ModeType != 0 {
				b.recoveryBlocked = true
			}
		}
	}
	return nil
}

// Cancel requests cancellation of the selected job.
func (b *Broker) Cancel(ctx context.Context, id string) (Job, error) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return Job{}, failure("SERVICE_STOPPING", 503)
	}
	j, err := readJob(ctx, b.db, id)
	if err != nil {
		b.mu.Unlock()
		return Job{}, err
	}
	if j.Terminal() {
		b.mu.Unlock()
		return j, nil
	}
	for index, queued := range b.urlQueue {
		if queued.job.JobID == id {
			b.urlQueue = append(b.urlQueue[:index], b.urlQueue[index+1:]...)
			receipt, cancelErr := b.failIntakeLocked(id, queued.objectID, failure("CANCELLED", 409), false)
			b.mu.Unlock()
			if receipt.JobID == id {
				return receipt.Job, nil
			}
			return Job{}, cancelErr
		}
	}
	if j.Phase == "WAITING_FOR_UPDATE" || j.Phase == "QUEUED_FOR_SCAN" && j.WaitReason == "DEFINITION_UPDATE" {
		err = b.settleUpdateJobLocked(id, j.AttemptID, j.UpdateID, false, "CANCELLED")
		if err == nil {
			j, err = readJob(ctx, b.db, id)
		}
		b.mu.Unlock()
		return j, err
	}
	if j.IntakeStatus == "COMMITTED" {
		if run := b.scanActive; run != nil && run.job.JobID == id {
			if _, err = b.db.ExecContext(ctx, "UPDATE runtime_runs SET cancel_requested=1 WHERE attempt_id=?", j.AttemptID); err != nil {
				b.mu.Unlock()
				return Job{}, storageError()
			}
			run.stop()
		} else {
			if err = b.finishQueued(id, "CANCELLED"); err == nil {
				j, err = readJob(ctx, b.db, id)
			}
		}
		b.mu.Unlock()
		return j, err
	}
	if _, err = b.db.ExecContext(ctx, "UPDATE reservations SET cancel_requested=1 WHERE job_id=?", id); err != nil {
		b.mu.Unlock()
		return Job{}, storageError()
	}
	var closer io.Closer
	if run := b.active[id]; run != nil {
		run.cancel()
		closer = run.closer
	}
	b.mu.Unlock()
	if closer != nil {
		closer.Close()
	}
	return j, nil
}

// Rescan queues a new attempt for an available stored original.
func (b *Broker) Rescan(ctx context.Context, id string) (Job, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return Job{}, failure("SERVICE_STOPPING", 503)
	}
	if b.recoveryBlocked {
		return Job{}, failure("RECOVERY_REQUIRED", 503)
	}
	tx, err := b.db.BeginTx(ctx, nil)
	if err != nil {
		return Job{}, storageError()
	}
	defer tx.Rollback()
	j, err := readJob(ctx, tx, id)
	if err != nil {
		return Job{}, err
	}
	if !j.Terminal() {
		return Job{}, failure("RESOURCE_BUSY", 429)
	}
	if j.InputReceipt == nil || !j.InputReceipt.ContentAvailable {
		return Job{}, failure("INPUT_MISSING", 409)
	}
	if err = b.verifyObject(filepath.Join(b.config.DataDir, "objects", j.InputReceipt.ObjectID), j.InputReceipt.SHA256, j.InputReceipt.ByteSize); err != nil {
		return Job{}, failure("INPUT_HASH_MISMATCH", 409)
	}
	if b.config.VM != nil {
		var queued int
		if tx.QueryRow("SELECT (SELECT count(*) FROM scan_queue)+(SELECT count(*) FROM update_waiters)").Scan(&queued) != nil {
			return Job{}, storageError()
		}
		var acquiring int
		if tx.QueryRow("SELECT count(*) FROM reservations").Scan(&acquiring) != nil {
			return Job{}, storageError()
		}
		if queued+acquiring >= 20 {
			return Job{}, failure("RESOURCE_BUSY", 429)
		}
	}
	// A rescan reuses the stored original, so it charges no new original bytes but passes the same management checks.
	if err = b.admission(tx, 0); err != nil {
		return Job{}, err
	}
	j.AttemptID = newID("attempt")
	j.UpdateID, j.WaitReason = "", ""
	j.Phase = "FINISHED"
	j.Verdict = "HOLD"
	j.ReasonCodes = []string{"INCOMPLETE_REQUIRED_CHECKS"}
	j.ExecutionErrors = []string{}
	j.FinishedAt = nowText()
	j.Release.Eligible = false
	j.Coverage = pendingCoverage()
	j.ScanDetails = nil
	j.ConfirmedRejections = []RejectionEvidence{}
	j.RuntimeCleanupComplete = true
	if b.config.VM != nil {
		j.Phase = "QUEUED_FOR_SCAN"
		j.Verdict = "UNDECIDED"
		j.ReasonCodes = []string{}
		j.FinishedAt = ""
		j.RuntimeCleanupComplete = false
		if _, err = tx.Exec("INSERT INTO scan_queue(job_id,attempt_id) VALUES(?,?)", id, j.AttemptID); err != nil {
			return Job{}, storageError()
		}
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO attempts(id,job_id,data) VALUES(?,?,?)", j.AttemptID, id, encode(j)); err != nil {
		return Job{}, storageError()
	}
	if writeJob(ctx, tx, j) != nil || tx.Commit() != nil {
		return Job{}, storageError()
	}
	b.wakeScan()
	return j, nil
}
