package data_policy

import (
	"github.com/tap-thesis/privacy-protection-data/pkg/types"
	"fmt"
)

// RubricPolicyKeys policy types included in sensitivity perturbation (aligned with rubricScore / GetPolicyType).
var RubricPolicyKeys = []string{
	"ECDH_HKDF",
	"SSS",
	"PROXY_REENCRYPTION",
	"MPC",
	"PUBLIC",
}

// DefaultRubricWeights aligned with default rubricScore values in security_experiment_test.go.
func DefaultRubricWeights() map[string]float64 {
	return map[string]float64{
		"ECDH_HKDF":           3.0,
		"SSS":                 5.0,
		"PROXY_REENCRYPTION": 4.2,
		"MPC":                 5.5,
		"PUBLIC":              1.0,
	}
}

func cloneRubricWeights(src map[string]float64) map[string]float64 {
	dst := make(map[string]float64, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func rubricLookup(policyType string, w map[string]float64) float64 {
	if v, ok := w[policyType]; ok {
		return v
	}
	return 2.0
}

// SumAdaptiveRubric sums securityExperimentWorkflow under the given weight vector.
func SumAdaptiveRubric(m *EnhancedDataPolicyManager, steps []workflowStep, w map[string]float64) float64 {
	var total float64
	for _, s := range steps {
		pol, err := m.GetEncryptionPolicyWithLevel(s.phase, s.dt, s.level)
		if err != nil {
			continue
		}
		total += rubricLookup(pol.GetPolicyType(), w)
	}
	return total
}

// SumB1Rubric B1: every step scored as ECDH_HKDF.
func SumB1Rubric(nSteps int, w map[string]float64) float64 {
	return float64(nSteps) * rubricLookup("ECDH_HKDF", w)
}

// SumB2Rubric B2: aligned with security_experiment_test — ECDH everywhere except publication·message as PUBLIC.
func SumB2Rubric(steps []workflowStep, w map[string]float64) float64 {
	var total float64
	for _, s := range steps {
		if s.phase == types.PhasePublication && s.dt == string(types.DataTypeMessage) {
			total += rubricLookup("PUBLIC", w)
			continue
		}
		total += rubricLookup("ECDH_HKDF", w)
	}
	return total
}

// OrderingHolds whether the adaptive total is strictly greater than both B1 and B2.
func OrderingHolds(adaptive, b1, b2 float64) bool {
	return adaptive > b1 && adaptive > b2
}

// PerturbOneKey copies base, multiplies key by factor, leaves others unchanged.
func PerturbOneKey(base map[string]float64, key string, factor float64) map[string]float64 {
	out := cloneRubricWeights(base)
	out[key] *= factor
	return out
}

// JointTiltWeights Joint tilt: raise ECDH (favors B1/B2), lower other policy weights (hurts adaptive profile).
// tilt ∈ [0,1): ECDH *= 1+tilt; others *= 1-tilt.
func JointTiltWeights(base map[string]float64, tilt float64) map[string]float64 {
	out := cloneRubricWeights(base)
	for k, v := range out {
		if k == "ECDH_HKDF" {
			out[k] = v * (1 + tilt)
		} else {
			out[k] = v * (1 - tilt)
		}
	}
	return out
}

// SensitivityCase records scores and whether ordering holds under one perturbation (for logs / paper tables).
type SensitivityCase struct {
	Label    string
	Adaptive float64
	B1       float64
	B2       float64
	Holds    bool
}

// ScanUnivariatePerturbations multiplies each policy weight by (1±fraction) in turn; returns all cases.
func ScanUnivariatePerturbations(m *EnhancedDataPolicyManager, base map[string]float64, fraction float64) []SensitivityCase {
	steps := securityExperimentWorkflow
	n := len(steps)
	var cases []SensitivityCase
	for _, key := range RubricPolicyKeys {
		for _, sign := range []float64{-1.0, 1.0} {
			factor := 1 + sign*fraction
			label := fmt.Sprintf("%s×%.4g", key, factor)
			w := PerturbOneKey(base, key, factor)
			ad := SumAdaptiveRubric(m, steps, w)
			b1 := SumB1Rubric(n, w)
			b2 := SumB2Rubric(steps, w)
			cases = append(cases, SensitivityCase{label, ad, b1, b2, OrderingHolds(ad, b1, b2)})
		}
	}
	return cases
}
