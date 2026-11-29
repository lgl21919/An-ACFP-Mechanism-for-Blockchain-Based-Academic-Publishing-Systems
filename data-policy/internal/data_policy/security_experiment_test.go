package data_policy

import (
	"github.com/tap-thesis/privacy-protection-data/pkg/types"
	"bytes"
	"testing"
)

// rubricScore maps policy types to a comparable confidentiality-strength score (qualitative, consistent scale for the paper).
// Note: not bit-security; reflects threshold schemes, proxy re-encryption capability, and intentional public-surface downgrade.
func rubricScore(policyType string) float64 {
	switch policyType {
	case "ECDH_HKDF":
		return 3.0
	case "SSS":
		return 5.0
	case "PROXY_REENCRYPTION":
		return 4.2
	case "MPC":
		return 5.5
	case "PUBLIC":
		return 1.0
	default:
		return 2.0
	}
}

func sumRubricForWorkflow(m *EnhancedDataPolicyManager, steps []workflowStep, forceUniformECDH bool) float64 {
	var total float64
	for _, s := range steps {
		var pt string
		if forceUniformECDH {
			pt = "ECDH_HKDF"
		} else {
			pol, err := m.GetEncryptionPolicyWithLevel(s.phase, s.dt, s.level)
			if err != nil {
				continue
			}
			pt = pol.GetPolicyType()
		}
		total += rubricScore(pt)
	}
	return total
}

// TestSecurityScore_AdaptiveExceedsUniformECDH
// Baseline B1: classic end-to-end — assume ECDH+AEAD only throughout (Uniform ECDH).
// Proposed: switch ECDH / SSS / PRE / MPC / PUBLIC by phase/data type/security level.
func TestSecurityScore_AdaptiveExceedsUniformECDH(t *testing.T) {
	m := NewEnhancedDataPolicyManager()
	proposed := sumRubricForWorkflow(m, securityExperimentWorkflow, false)
	baseline := sumRubricForWorkflow(m, securityExperimentWorkflow, true)
	if proposed <= baseline {
		t.Fatalf("expected adaptive confidentiality score higher than uniform ECDH: proposed=%.2f baseline=%.2f", proposed, baseline)
	}
	t.Logf("confidentiality score (experiment profile): adaptive=%.2f, uniform ECDH baseline=%.2f, delta=%.2f", proposed, baseline, proposed-baseline)
}

// TestSecurityScore_AdaptiveExceedsPhaseStaticLevel1
// Baseline B2: phase-fixed policies always at Level1 (no PRE/MPC/SSS upgrade path).
func TestSecurityScore_AdaptiveExceedsPhaseStaticLevel1(t *testing.T) {
	m := NewEnhancedDataPolicyManager()
	stepsL1 := make([]workflowStep, len(securityExperimentWorkflow))
	copy(stepsL1, securityExperimentWorkflow)
	for i := range stepsL1 {
		stepsL1[i].level = types.DataSecLevel1
	}
	var phaseStatic float64
	for _, s := range stepsL1 {
		var pt string
		switch s.phase {
		case types.PhaseSubmission, types.PhaseReview:
			pt = "ECDH_HKDF"
		case types.PhasePublication:
			if s.dt == string(types.DataTypeMessage) {
				pt = "PUBLIC"
			} else {
				pt = "ECDH_HKDF"
			}
		}
		phaseStatic += rubricScore(pt)
	}
	proposed := sumRubricForWorkflow(m, securityExperimentWorkflow, false)
	if proposed <= phaseStatic {
		t.Fatalf("expected adaptive Level2/3 profile higher than phase-static Level1: proposed=%.2f phaseStatic=%.2f", proposed, phaseStatic)
	}
	t.Logf("confidentiality score: adaptive(Level2/3)=%.2f, phase-static Level1=%.2f", proposed, phaseStatic)
}

func TestECDH_WrongParticipantCannotDecrypt(t *testing.T) {
	p := NewECDHEncryptionPolicy()
	participants := []string{"author", "editor"}
	plain := []byte("manuscript-under-review")
	ct, meta, err := p.Encrypt(plain, participants)
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.Decrypt(ct, meta, "reviewer-not-in-participants")
	if err == nil {
		t.Fatal("non-participant should not be able to decrypt")
	}
	pt, err := p.Decrypt(ct, meta, "author")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, plain) {
		t.Fatal("participant decryption results are inconsistent")
	}
}

func TestSSS_DecryptFailsBelowThreshold(t *testing.T) {
	p := NewSSSEncryptionPolicy()
	participants := []string{"r1", "r2", "r3", "r4", "r5"}
	plain := []byte("shared-secret-manuscript-key")
	ct, meta, err := p.Encrypt(plain, participants)
	if err != nil {
		t.Fatal(err)
	}
	th := int(meta[participants[0]][0])
	if th < 2 {
		t.Fatalf("expected threshold >= 2, got %d", th)
	}
	trunc := make(map[string][]byte, th-1)
	for i := 0; i < th-1 && i < len(participants); i++ {
		trunc[participants[i]] = meta[participants[i]]
	}
	_, err = p.Decrypt(ct, trunc, participants[0])
	if err == nil {
		t.Fatal("AES key must not be recoverable when share count is below threshold")
	}
}
