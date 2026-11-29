package data_policy

import (
	"fmt"
	"strings"

	"github.com/tap-thesis/privacy-protection-data/pkg/types"
)

// BaselineProfile Comparison profiles: B1 uniform ECDH, B2 phase-static, Adaptive IAPP+DAPP.
type BaselineProfile string

const (
	ProfileB1UniformECDH  BaselineProfile = "B1"
	ProfileB2PhaseStatic  BaselineProfile = "B2"
	ProfileAdaptive       BaselineProfile = "Adaptive"
)

// AttackVectorID qualitative attack-vector IDs under the fixed eight-step workflow.
type AttackVectorID string

const (
	AttackSinglePointKey      AttackVectorID = "single_point_key"
	AttackReviewerCollusion   AttackVectorID = "reviewer_collusion"
	AttackInsiderEditor       AttackVectorID = "insider_editor"
	AttackPREDelegate         AttackVectorID = "pre_delegate"
)

// AttackSurfaceEntry one attack-surface entry: qualitative notes plus mitigation score (1=worst, 5=best; 0=N/A).
type AttackSurfaceEntry struct {
	ID           AttackVectorID
	Vector       string // paper table header: Attack Vector
	B1Qual       string
	B2Qual       string
	AdaptiveQual string
	B1Score      float64 // 0 = N/A, excluded from totals
	B2Score      float64
	AdaptiveScore float64
	Notes        string
}

// DefaultAttackSurfaceRubric attack-surface rubric under the eight-step workflow (qualitative + quantitative).
// Quantitative scores sit alongside DefaultRubricWeights sensitivity experiments; not a bit-level security proof.
func DefaultAttackSurfaceRubric() []AttackSurfaceEntry {
	return []AttackSurfaceEntry{
		{
			ID:           AttackSinglePointKey,
			Vector:       "Single-point key compromise",
			B1Qual:       "Full plaintext access at any stage",
			B2Qual:       "Full plaintext access at any stage",
			AdaptiveQual: "Partial (only current stage)",
			B1Score:      1.0,
			B2Score:      1.0,
			AdaptiveScore: 3.0,
			Notes:        "Adaptive per-phase keys and level upgrades shrink blast radius",
		},
		{
			ID:           AttackReviewerCollusion,
			Vector:       "Compromised reviewer collusion",
			B1Qual:       "Can read all manuscripts",
			B2Qual:       "Can read all manuscripts",
			AdaptiveQual: "Restricted (SSS threshold)",
			B1Score:      1.0,
			B2Score:      1.0,
			AdaptiveScore: 4.0,
			Notes:        "REVIEW manuscript/recommendation steps enable SSS/MPC threshold schemes",
		},
		{
			ID:           AttackInsiderEditor,
			Vector:       "Insider editor targeting author list",
			B1Qual:       "Always sees real identity",
			B2Qual:       "Always sees real identity",
			AdaptiveQual: "Prevented (anonymous mode)",
			B1Score:      1.0,
			B2Score:      1.0,
			AdaptiveScore: 5.0,
			Notes:        "IAPP double-blind review: author/reviewer pseudonym or anonymous",
		},
		{
			ID:           AttackPREDelegate,
			Vector:       "Compromised proxy re-encryption delegate",
			B1Qual:       "N/A",
			B2Qual:       "N/A",
			AdaptiveQual: "Limited (delegated scope)",
			B1Score:      0.0,
			B2Score:      0.0,
			AdaptiveScore: 3.0,
			Notes:        "Only Adaptive exposes a PRE surface; B1/B2 have no proxy surface (N/A)",
		},
	}
}

// SumAttackSurfaceScore sums mitigation scores for a profile (skips N/A where score=0).
func SumAttackSurfaceScore(entries []AttackSurfaceEntry, profile BaselineProfile) float64 {
	var total float64
	for _, e := range entries {
		switch profile {
		case ProfileB1UniformECDH:
			total += e.B1Score
		case ProfileB2PhaseStatic:
			total += e.B2Score
		case ProfileAdaptive:
			total += e.AdaptiveScore
		}
	}
	return total
}

// SumSharedAttackSurfaceScore sums only attack vectors applicable to B1/B2/Adaptive (excludes PRE _delegate).
func SumSharedAttackSurfaceScore(entries []AttackSurfaceEntry, profile BaselineProfile) float64 {
	var total float64
	for _, e := range entries {
		if e.ID == AttackPREDelegate {
			continue
		}
		switch profile {
		case ProfileB1UniformECDH:
			total += e.B1Score
		case ProfileB2PhaseStatic:
			total += e.B2Score
		case ProfileAdaptive:
			total += e.AdaptiveScore
		}
	}
	return total
}

// AttackSurfaceOrderingHolds whether Adaptive attack-surface mitigation is strictly greater than both B1 and B2.
func AttackSurfaceOrderingHolds(adaptive, b1, b2 float64) bool {
	return adaptive > b1 && adaptive > b2
}

// PolicyAttackMitigationWeights marginal attack-surface mitigation by policy type (orthogonal to confidentiality rubric).
// explains why the Adaptive profile scores higher on attack-surface along the eight-step workflow.
func PolicyAttackMitigationWeights() map[string]float64 {
	return map[string]float64{
		"ECDH_HKDF":           1.0, // baseline: large single-point key exposure
		"SSS":                 2.5, // thresholding reduces reviewer collusion
		"PROXY_REENCRYPTION": 1.8, // functionality traded for delegation attack surface
		"MPC":                 3.0, // strong isolation for final recommendations
		"PUBLIC":              0.5, // intentional public surface
	}
}

// SumWorkflowAttackExposure accumulates exposure along the eight-step workflow = Σ(5 - mitigation(policy)); lower is better.
// complements SumAdaptiveRubric (higher confidentiality is better): this measures residual exposure from an attack-surface view.
func SumWorkflowAttackExposure(steps []workflowStep, profile BaselineProfile, m *EnhancedDataPolicyManager) float64 {
	mit := PolicyAttackMitigationWeights()
	var exposure float64
	maxMit := 5.0

	for _, s := range steps {
		pt := policyTypeForProfile(s, profile, m)
		mval, ok := mit[pt]
		if !ok {
			mval = 1.0
		}
		exposure += maxMit - mval
	}
	return exposure
}

func policyTypeForProfile(s workflowStep, profile BaselineProfile, m *EnhancedDataPolicyManager) string {
	switch profile {
	case ProfileB1UniformECDH:
		return "ECDH_HKDF"
	case ProfileB2PhaseStatic:
		if s.phase == types.PhasePublication && s.dt == string(types.DataTypeMessage) {
			return "PUBLIC"
		}
		return "ECDH_HKDF"
	case ProfileAdaptive:
		pol, err := m.GetEncryptionPolicyWithLevel(s.phase, s.dt, s.level)
		if err != nil {
			return "ECDH_HKDF"
		}
		return pol.GetPolicyType()
	default:
		return "ECDH_HKDF"
	}
}

// AttackSurfaceReport summary for paper / export.
type AttackSurfaceReport struct {
	Entries           []AttackSurfaceEntry
	B1Total           float64
	B2Total           float64
	AdaptiveTotal     float64
	B1Shared          float64
	B2Shared          float64
	AdaptiveShared    float64
	B1Exposure        float64
	B2Exposure        float64
	AdaptiveExposure  float64
	OrderingHolds     bool
	WorkflowStepCount int
}

// BuildAttackSurfaceReport builds the attack-surface rubric report for the fixed eight-step workflow.
func BuildAttackSurfaceReport(m *EnhancedDataPolicyManager) AttackSurfaceReport {
	entries := DefaultAttackSurfaceRubric()
	steps := securityExperimentWorkflow
	b1 := SumAttackSurfaceScore(entries, ProfileB1UniformECDH)
	b2 := SumAttackSurfaceScore(entries, ProfileB2PhaseStatic)
	ad := SumAttackSurfaceScore(entries, ProfileAdaptive)
	return AttackSurfaceReport{
		Entries:           entries,
		B1Total:           b1,
		B2Total:           b2,
		AdaptiveTotal:     ad,
		B1Shared:          SumSharedAttackSurfaceScore(entries, ProfileB1UniformECDH),
		B2Shared:          SumSharedAttackSurfaceScore(entries, ProfileB2PhaseStatic),
		AdaptiveShared:    SumSharedAttackSurfaceScore(entries, ProfileAdaptive),
		B1Exposure:        SumWorkflowAttackExposure(steps, ProfileB1UniformECDH, m),
		B2Exposure:        SumWorkflowAttackExposure(steps, ProfileB2PhaseStatic, m),
		AdaptiveExposure:  SumWorkflowAttackExposure(steps, ProfileAdaptive, m),
		OrderingHolds:     AttackSurfaceOrderingHolds(ad, b1, b2),
		WorkflowStepCount: len(steps),
	}
}

// FormatAttackSurfaceReport prints qualitative + quantitative attack-surface results (no LaTeX).
func FormatAttackSurfaceReport(report AttackSurfaceReport) string {
	var b strings.Builder
	b.WriteString("=== Attack-surface rubric results ===\n")
	b.WriteString("--- Qualitative ---\n")
	b.WriteString(fmt.Sprintf("%-22s | %-28s | %-28s | %s\n",
		"Attack Vector", "B1 (Uniform ECDH)", "B2 (Phase-Static)", "Adaptive"))
	for _, e := range report.Entries {
		b.WriteString(fmt.Sprintf("%-22s | %-28s | %-28s | %s\n",
			string(e.Vector), e.B1Qual, e.B2Qual, e.AdaptiveQual))
	}
	b.WriteString("--- Quantitative (higher better; N/A=0) ---\n")
	b.WriteString(fmt.Sprintf("%-22s | %6s | %6s | %8s\n", "Attack Vector", "B1", "B2", "Adaptive"))
	for _, e := range report.Entries {
		b.WriteString(fmt.Sprintf("%-22s | %6s | %6s | %8s\n",
			string(e.Vector), scoreCellAS(e.B1Score), scoreCellAS(e.B2Score), scoreCellAS(e.AdaptiveScore)))
	}
	b.WriteString(fmt.Sprintf("Total (all vectors)     | %6.0f | %6.0f | %8.0f\n",
		report.B1Total, report.B2Total, report.AdaptiveTotal))
	b.WriteString(fmt.Sprintf("Total (shared vectors)  | %6.0f | %6.0f | %8.0f\n",
		report.B1Shared, report.B2Shared, report.AdaptiveShared))
	b.WriteString(fmt.Sprintf("Workflow exposure (↓)   | %6.1f | %6.1f | %8.1f\n",
		report.B1Exposure, report.B2Exposure, report.AdaptiveExposure))
	b.WriteString(fmt.Sprintf("Ordering Adaptive>B1,B2: %v | steps=%d\n",
		report.OrderingHolds, report.WorkflowStepCount))
	return b.String()
}

func scoreCellAS(s float64) string {
	if s <= 0 {
		return "N/A"
	}
	return fmt.Sprintf("%.0f", s)
}

// FormatLegacyRubricWeights prints confidentiality rubric weights (no LaTeX).
func FormatLegacyRubricWeights(w map[string]float64) string {
	if w == nil {
		w = DefaultRubricWeights()
	}
	var b strings.Builder
	b.WriteString("=== Legacy confidentiality rubric weights ===\n")
	b.WriteString(fmt.Sprintf("%-20s | %s\n", "Policy Type", "Weight"))
	for _, k := range RubricPolicyKeys {
		b.WriteString(fmt.Sprintf("%-20s | %.1f\n", k, w[k]))
	}
	return b.String()
}
