// Stage-zero evidence and authorization ledger checks.
package buildtools

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type GateResult struct {
	Stage                    int      `json:"stage"`
	Passed                   bool     `json:"passed"`
	Incomplete               []string `json:"incomplete"`
	MissingEvidenceFiles     []string `json:"missing_evidence_files"`
	CustomerOperationEnabled bool     `json:"customer_operation_enabled"`
}

// Gate checks the stage-zero ledger and whether each required evidence file is present.
func Gate(verification string) (GateResult, int, error) {
	result := GateResult{Stage: 0, Incomplete: []string{}, MissingEvidenceFiles: []string{}}
	var err error
	if verification == "" {
		verification, err = DefaultVerification()
		verification = filepath.Join(verification, "inputs")
	} else {
		verification, err = canonical(verification)
	}
	if err != nil {
		return result, 2, err
	}
	experiments := filepath.Join(verification, "experiments")
	body, err := os.ReadFile(filepath.Join(experiments, "stage0-gates.json"))
	if err != nil {
		return result, 2, err
	}
	var record struct {
		Gates []struct {
			ID       string   `json:"id"`
			Status   string   `json:"status"`
			Evidence []string `json:"evidence"`
		} `json:"gates"`
		Stage1AuthorizedByGate   *bool `json:"stage1_authorized_by_gate"`
		CustomerOperationEnabled *bool `json:"customer_operation_enabled"`
	}
	if err = json.Unmarshal(body, &record); err != nil {
		return result, 2, err
	}
	if len(record.Gates) == 0 || record.Stage1AuthorizedByGate == nil || record.CustomerOperationEnabled == nil {
		return result, 2, errors.New("stage-zero ledger requires gates and authorization flags")
	}
	seen := map[string]bool{}
	for _, gate := range record.Gates {
		id := strings.TrimSpace(gate.ID)
		if id == "" || seen[id] || strings.TrimSpace(gate.Status) == "" {
			return result, 2, fmt.Errorf("invalid or duplicate stage-zero gate: %q", gate.ID)
		}
		seen[id] = true
		if gate.Status != "verified_experiment" {
			result.Incomplete = append(result.Incomplete, gate.ID)
		} else if len(gate.Evidence) == 0 {
			return result, 2, fmt.Errorf("verified stage-zero gate has no evidence: %q", gate.ID)
		}
		for _, name := range gate.Evidence {
			if strings.TrimSpace(name) == "" {
				return result, 2, fmt.Errorf("stage-zero evidence path is empty: %q", gate.ID)
			}
			path := filepath.Join(experiments, name)
			if filepath.IsAbs(name) {
				path = name
			}
			if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
				result.MissingEvidenceFiles = append(result.MissingEvidenceFiles, name)
			}
		}
	}
	complete := len(result.Incomplete) == 0
	if len(result.MissingEvidenceFiles) != 0 || *record.Stage1AuthorizedByGate != complete || *record.CustomerOperationEnabled {
		return result, 2, nil
	}
	if !complete {
		return result, 1, nil
	}
	result.Passed = true
	return result, 0, nil
}
