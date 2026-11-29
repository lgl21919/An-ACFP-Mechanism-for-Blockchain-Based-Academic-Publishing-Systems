package data_policy

import "github.com/tap-thesis/privacy-protection-data/pkg/types"

// workflowStep describes a phase × data-type × security-level triple compared in the experiment.
type workflowStep struct {
	phase types.PublishingPhase
	dt    string
	level types.DataSecurityLevel
}

// securityExperimentWorkflow typical high-security experiment profile (aligned with security_experiment_test.go).
var securityExperimentWorkflow = []workflowStep{
	{types.PhaseSubmission, DataTypeManuscript, types.DataSecLevel2},
	{types.PhaseSubmission, DataTypeMessage, types.DataSecLevel2},
	{types.PhaseReview, DataTypeManuscript, types.DataSecLevel2},
	{types.PhaseReview, DataTypeSupplementaryData, types.DataSecLevel2},
	{types.PhaseReview, DataTypeMessage, types.DataSecLevel2},
	{types.PhaseReview, DataTypeFinalRecommendation, types.DataSecLevel3},
	{types.PhasePublication, DataTypeManuscript, types.DataSecLevel2},
	{types.PhasePublication, DataTypeMessage, types.DataSecLevel0},
}

// SecurityWorkflowStep exported workflow step for performance benchmarks (phase × data type × level).
type SecurityWorkflowStep struct {
	Phase    types.PublishingPhase
	DataType string
	Level    types.DataSecurityLevel
}

// SecurityExperimentWorkflowSteps returns the fixed 8-step security experiment profile (aligned with rubric experiments).
func SecurityExperimentWorkflowSteps() []SecurityWorkflowStep {
	out := make([]SecurityWorkflowStep, len(securityExperimentWorkflow))
	for i, s := range securityExperimentWorkflow {
		out[i] = SecurityWorkflowStep{Phase: s.phase, DataType: s.dt, Level: s.level}
	}
	return out
}
