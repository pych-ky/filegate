// Persistent coordination of scans waiting for a definition update.
package broker

import (
	"context"
	"database/sql"
	"errors"
	updatecontrol "filegate.local/filegate/internal/update"
)

// A false result removes this job from the scan queue before the caller continues.
func (b *Broker) prepareUpdateScanLocked(id string) (bool, error) {
	if b.updates == nil || !b.updates.enabled {
		return true, nil
	}
	now, err := updatecontrol.ReadClock()
	if err != nil {
		return false, failure(err.Error(), 503)
	}
	control, err := b.updates.store.Read(now)
	if err != nil {
		var updateError updatecontrol.Error
		if errors.As(err, &updateError) {
			return false, failure(string(updateError), 503)
		}
		return false, storageError()
	}
	fresh, err := b.freshScanDefinition(control, nil)
	if err != nil {
		return false, err
	}
	if b.updates.active != nil {
		return false, b.parkUpdateJobLocked(id, b.updates.active.id)
	}
	if fresh && control.ActiveUpdateID == "" {
		return true, nil
	}
	if control.ActiveUpdateID != "" && (fresh || control.State == "IN_FLIGHT") {
		return false, b.parkUpdateJobLocked(id, control.ActiveUpdateID)
	}
	if control.State == "READY" && control.ActiveUpdateID == "" {
		updateID, err := b.startUpdateLocked(now)
		if err == nil {
			return false, b.parkUpdateJobLocked(id, updateID)
		}
		return false, b.settleUpdateJobLocked(id, "", control.LastUpdateID, false, errorReason(err))
	}
	reason := "DEFINITION_UPDATE"
	switch control.State {
	case "COOLDOWN":
		reason = "UPDATE_COOLDOWN"
	case "UNKNOWN":
		reason = "UPDATE_STATE_UNKNOWN"
	}
	if control.Reason != "" {
		reason = control.Reason
	}
	return false, b.settleUpdateJobLocked(id, "", control.LastUpdateID, false, reason)
}

// parkUpdateJobLocked records a job waiting for a usable definition.
func (b *Broker) parkUpdateJobLocked(id, updateID string) error {
	ctx := context.Background()
	tx, err := b.db.BeginTx(ctx, nil)
	if err != nil {
		return storageError()
	}
	defer tx.Rollback()
	j, err := readJob(ctx, tx, id)
	if err != nil {
		return err
	}
	if j.Terminal() {
		return failure("STALE_ATTEMPT", 409)
	}
	j.Phase, j.WaitReason, j.UpdateID = "QUEUED_FOR_SCAN", "DEFINITION_UPDATE", updateID
	if _, err = tx.Exec("INSERT INTO update_waiters(attempt_id,job_id,update_id) VALUES(?,?,?)", j.AttemptID, id, updateID); err != nil {
		return storageError()
	}
	if _, err = tx.Exec("INSERT INTO resource_pins(owner_id,object_id) VALUES(?,?)", j.AttemptID, j.InputReceipt.ObjectID); err != nil {
		return storageError()
	}
	if _, err = tx.Exec("DELETE FROM scan_queue WHERE job_id=? AND attempt_id=?", id, j.AttemptID); err != nil {
		return storageError()
	}
	if writeJobAndAttempt(ctx, tx, j) != nil {
		return storageError()
	}
	if tx.Commit() != nil {
		return storageError()
	}
	return nil
}

// settleUpdateJobLocked moves a waiting job forward or records why it cannot resume.
func (b *Broker) settleUpdateJobLocked(id, attemptID, updateID string, fresh bool, reason string) error {
	ctx := context.Background()
	tx, err := b.db.BeginTx(ctx, nil)
	if err != nil {
		return storageError()
	}
	defer tx.Rollback()
	j, err := readJob(ctx, tx, id)
	if err != nil {
		return err
	}
	if attemptID == "" {
		attemptID = j.AttemptID
	}
	if !j.Terminal() && j.AttemptID == attemptID {
		j.UpdateID = updateID
		j.WaitReason = ""
		if fresh {
			j.Phase, j.RuntimeCleanupComplete = "QUEUED_FOR_SCAN", false
			if _, err = tx.Exec("INSERT OR IGNORE INTO scan_queue(job_id,attempt_id) VALUES(?,?)", id, attemptID); err != nil {
				return storageError()
			}
		} else {
			j.Phase, j.FinishedAt, j.RuntimeCleanupComplete = "FAILED", nowText(), true
			if len(j.ConfirmedRejections) == 0 {
				j.Verdict = "HOLD"
			}
			if reason == "CANCELLED" {
				j.Phase = "CANCELLED"
				j.ExecutionErrors = append(j.ExecutionErrors, reason)
				j.ReasonCodes = append(j.ReasonCodes, reason)
			} else {
				j.ExecutionErrors = append(j.ExecutionErrors, "DATABASE_STALE", reason)
				j.ReasonCodes = append(j.ReasonCodes, "DATABASE_STALE", reason)
			}
			j.Coverage.AVResult = "inconclusive"
			if _, err = tx.Exec("DELETE FROM scan_queue WHERE job_id=? AND attempt_id=?", id, attemptID); err != nil {
				return storageError()
			}
		}
		if writeJobAndAttempt(ctx, tx, j) != nil {
			return storageError()
		}
	}
	if _, err = tx.Exec("DELETE FROM resource_pins WHERE owner_id=?", attemptID); err != nil {
		return storageError()
	}
	if _, err = tx.Exec("DELETE FROM update_waiters WHERE attempt_id=?", attemptID); err != nil {
		return storageError()
	}
	if tx.Commit() != nil {
		return storageError()
	}
	return nil
}

// resolveUpdateWaitersLocked settles jobs waiting on the current definition control state.
func (b *Broker) resolveUpdateWaitersLocked(control updatecontrol.Control, now updatecontrol.Clock) error {
	type waiter struct{ job, attempt, update string }
	// Scan the job, scan attempt and update that make up a waiter's binding.
	waiters, err := queryRows(context.Background(), b.db, func(row *sql.Rows) (waiter, error) {
		var w waiter
		err := row.Scan(&w.job, &w.attempt, &w.update)
		return w, err
	}, "SELECT job_id,attempt_id,update_id FROM update_waiters ORDER BY rowid")
	if err != nil {
		return err
	}
	fresh, err := b.freshScanDefinition(control, nil)
	if err != nil {
		return err
	}
	if fresh && control.ActiveUpdateID != "" {
		return nil
	}
	reason := control.Reason
	if control.LastUpdateID != "" && control.ActiveUpdateID == "" {
		attempt, err := b.updates.store.Attempt(control.LastUpdateID)
		if err != nil {
			return storageError()
		}
		if attempt.Reason != "" {
			reason = attempt.Reason
		}
	}
	if reason == "" {
		if control.State == "COOLDOWN" {
			reason = "UPDATE_COOLDOWN"
		} else {
			reason = "DEFINITION_UPDATE"
		}
	}
	for _, w := range waiters {
		if err := b.settleUpdateJobLocked(w.job, w.attempt, w.update, fresh, reason); err != nil {
			return err
		}
	}
	b.wakeScan()
	return nil
}
