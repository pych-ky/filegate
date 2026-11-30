// Binding scan attempts to the adopted antivirus definitions.
package broker

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"

	"filegate.local/filegate/internal/av"
	updatecontrol "filegate.local/filegate/internal/update"
)

// scanDefinition selects the definition set and records its binding for a scan.
func (b *Broker) scanDefinition() (*updatecontrol.ScanDefinition, error) {
	if b.updates == nil || !b.updates.enabled {
		return nil, nil
	}
	now, err := updatecontrol.ReadClock()
	if err != nil {
		return nil, failure("UPDATE_CLOCK_UNCERTAIN", 503)
	}
	definition, err := b.updates.store.ScanDefinition(now)
	if err != nil {
		var updateError updatecontrol.Error
		if errors.As(err, &updateError) {
			return nil, failure(string(updateError), 503)
		}
		return nil, storageError()
	}
	return &definition, nil
}

// readScanDefinition reads the definition binding stored with an attempt.
func (b *Broker) readScanDefinition(attemptID string) (*updatecontrol.ScanDefinition, error) {
	var body []byte
	var updateID string
	err := b.db.QueryRowContext(context.Background(), "SELECT update_id,data FROM scan_definition_snapshots WHERE attempt_id=?", attemptID).Scan(&updateID, &body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	var definition updatecontrol.ScanDefinition
	if err != nil || strictJSON(body, &definition) != nil || definition.UpdateID != updateID || !identifier(updateID) ||
		!validDigest(definition.ManifestSHA256) || !validDigest(definition.ImageManifestSHA256) || definition.Binding.FixtureDefinitionsOnly ||
		definition.ImagePath != filepath.Join(b.config.DataDir, "definitions", updateID, "definitions.ext4") {
		return nil, storageError()
	}
	return &definition, nil
}

// definitionBinding returns the binding used by the scan's antivirus report.
func (r *scanRun) definitionBinding() *av.Binding {
	if r.definition == nil {
		return nil
	}
	return &r.definition.Binding
}

// A time-fresh historical image remains an update cache, not a current scan input.
// A non-nil admit is an optional caller's budget check, and its refusal is returned unchanged.
func (b *Broker) freshScanDefinition(control updatecontrol.Control, admit func(*sql.Tx) error) (bool, error) {
	if !updatecontrol.Fresh(control, control.Clock) {
		return false, nil
	}
	_, err := b.updates.store.CurrentScanDefinitionAdmitted(control.Clock, admit)
	return currentDefinitionAvailable(err)
}

// currentDefinitionAvailable checks whether a usable current definition exists.
func currentDefinitionAvailable(err error) (bool, error) {
	if errors.Is(err, updatecontrol.Error("REVALIDATION_REQUIRED")) || errors.Is(err, updatecontrol.Error("DEFINITION_CACHE_MISSING")) {
		return false, nil
	}
	if err != nil {
		var updateError updatecontrol.Error
		if errors.As(err, &updateError) {
			return false, failure(string(updateError), 503)
		}
		var denied *Error
		if errors.As(err, &denied) {
			return false, err
		}
		return false, storageError()
	}
	return true, nil
}
