package main

import (
	"github.com/tap-thesis/privacy-protection-data/internal/data_policy"
	"github.com/tap-thesis/privacy-protection-data/pkg/types"
	"fmt"
	"strings"
	"time"
)

const manuscriptPayloadBytes = 64 * 1024 // 64 KB, corresponding to the large-payload row in paper Table crypto-latency

// PerformanceStats performance statistics structure
type PerformanceStats struct {
	TotalOps      int           // total operation count
	SuccessOps    int           // success count
	FailedOps     int           // failure count
	TotalDuration time.Duration // total duration
	MinDuration   time.Duration // min duration
	MaxDuration   time.Duration // max duration
	Durations     []time.Duration // duration records for all operations
}

func main() {
	fmt.Println("=== Academic Publishing System - Data Protection Policy Testing and Performance Evaluation ===")
	fmt.Println()

	// Initialize data protection policy manager
	dataPolicyManager := data_policy.NewEnhancedDataPolicyManager()

	// Show registered policy information
	showRegisteredPolicies()

	// Test Registered Policy Combinations
	fmt.Println("=== Test Registered Policy Combinations ===")
	testRegisteredPolicyCombinations(dataPolicyManager)

	// Performance test
	fmt.Println("\n=== Performance Test (default payload ~80B)===")
	performanceTest(dataPolicyManager)

	// 64KB manuscript payload (paper table: ECDH / SSS)
	fmt.Println("\n=== Performance Test (64KB manuscript payload, Enc+Dec round-trip)===")
	performanceTest64KBManuscript(dataPolicyManager)

	// Workflow integration overhead (Adaptive vs B1/B2)
	fmt.Println("\n=== Workflow Integration Overhead Test (8-step profile, Enc+Dec cumulative)===")
	performanceTestWorkflow(dataPolicyManager)

	// Large scale: participant count n scaling (64KB manuscript)
	fmt.Println("\n=== Scale Test (64KB manuscript, n scaling)===")
	performanceTestScaleN(dataPolicyManager)

	// Policy Retrieval Performance Test
	fmt.Println("\n=== Policy Retrieval Performance Test ===")
	policyRetrievalPerformanceTest(dataPolicyManager)
}

// showRegisteredPolicies Show registered policy information
func showRegisteredPolicies() {
	fmt.Println("=== Registered Data Protection Policies ===")
	fmt.Println("Based on the configuration in DataPolicyManager.go, registered policy combinations are as follows:")
	fmt.Println()
	fmt.Println("Submission phase (SUBMISSION):")
	fmt.Println("  - Manuscript: Level 1 (ECDH), Level 2 (SSS)")
	fmt.Println("  - Message: Level 1 (ECDH), Level 2 (PRE)")
	fmt.Println("  - EncryptionKey: Level 1 (PRE)")
	fmt.Println()
	fmt.Println("Review phase (REVIEW):")
	fmt.Println("  - Manuscript: Level 1 (ECDH), Level 2 (SSS)")
	fmt.Println("  - SupplementaryData: Level 1 (ECDH), Level 2 (PRE)")
	fmt.Println("  - Message: Level 1 (ECDH), Level 2 (PRE)")
	fmt.Println("  - FinalRecommendation: Level 1 (ECDH), Level 2 (PRE), Level 3 (MPC)")
	fmt.Println("  - EncryptionKey: Level 1 (PRE)")
	fmt.Println()
	fmt.Println("Publication phase (PUBLICATION):")
	fmt.Println("  - Manuscript: Level 1 (ECDH), Level 2 (SSS)")
	fmt.Println("  - Message: Level 0 (Public)")
	fmt.Println("  - EncryptionKey: Level 1 (PRE)")
	fmt.Println()
}

// testRegisteredPolicyCombinations Test Registered Policy Combinations
func testRegisteredPolicyCombinations(manager *data_policy.EnhancedDataPolicyManager) {
	// Define test cases based on policies registered in DataPolicyManager.go
	testCases := []struct {
		name     string
		phase    types.PublishingPhase
		dataType string
		level    types.DataSecurityLevel
	}{
		// Submission phase
		{"Submission-Manuscript-Level1", types.PhaseSubmission, data_policy.DataTypeManuscript, types.DataSecLevel1},
		{"Submission-Manuscript-Level2", types.PhaseSubmission, data_policy.DataTypeManuscript, types.DataSecLevel2},
		{"Submission-Message-Level1", types.PhaseSubmission, data_policy.DataTypeMessage, types.DataSecLevel1},
		{"Submission-Message-Level2", types.PhaseSubmission, data_policy.DataTypeMessage, types.DataSecLevel2},
		{"Submission-EncryptionKey-Level1", types.PhaseSubmission, data_policy.DataTypeEncryptionKey, types.DataSecLevel1},
		
		// Review phase
		{"Review-Manuscript-Level1", types.PhaseReview, data_policy.DataTypeManuscript, types.DataSecLevel1},
		{"Review-Manuscript-Level2", types.PhaseReview, data_policy.DataTypeManuscript, types.DataSecLevel2},
		{"Review-SupplementaryData-Level1", types.PhaseReview, data_policy.DataTypeSupplementaryData, types.DataSecLevel1},
		{"Review-SupplementaryData-Level2", types.PhaseReview, data_policy.DataTypeSupplementaryData, types.DataSecLevel2},
		{"Review-Message-Level1", types.PhaseReview, data_policy.DataTypeMessage, types.DataSecLevel1},
		{"Review-Message-Level2", types.PhaseReview, data_policy.DataTypeMessage, types.DataSecLevel2},
		{"Review-FinalRecommendation-Level1", types.PhaseReview, data_policy.DataTypeFinalRecommendation, types.DataSecLevel1},
		{"Review-FinalRecommendation-Level2", types.PhaseReview, data_policy.DataTypeFinalRecommendation, types.DataSecLevel2},
		{"Review-FinalRecommendation-Level3", types.PhaseReview, data_policy.DataTypeFinalRecommendation, types.DataSecLevel3},
		{"Review-EncryptionKey-Level1", types.PhaseReview, data_policy.DataTypeEncryptionKey, types.DataSecLevel1},
		
		// Publication phase
		{"Publication-Manuscript-Level1", types.PhasePublication, data_policy.DataTypeManuscript, types.DataSecLevel1},
		{"Publication-Manuscript-Level2", types.PhasePublication, data_policy.DataTypeManuscript, types.DataSecLevel2},
		{"Publication-Message-Level0", types.PhasePublication, data_policy.DataTypeMessage, types.DataSecLevel0},
		{"Publication-EncryptionKey-Level1", types.PhasePublication, data_policy.DataTypeEncryptionKey, types.DataSecLevel1},
	}
	
	totalCombinations := len(testCases)
	successCount := 0
	failCount := 0
	
	fmt.Println("Starting tests for registered policy combinations...")
	fmt.Println(strings.Repeat("=", 80))
	
	for _, testCase := range testCases {
		// Get policy
		policy, err := manager.GetEncryptionPolicyWithLevel(testCase.phase, testCase.dataType, testCase.level)
		
		if err != nil {
			fmt.Printf("[FAIL] %-40s | Error: %v\n", testCase.name, err)
			failCount++
			continue
		}
		
		policyType := policy.GetPolicyType()
		fmt.Printf("[OK] %-40s | Policy: %s\n", testCase.name, policyType)
		successCount++
	}
	
	fmt.Println(strings.Repeat("=", 80))
	fmt.Printf("\nTest result statistics:\n")
	fmt.Printf("  Total combinations: %d\n", totalCombinations)
	fmt.Printf("  Successes: %d\n", successCount)
	fmt.Printf("  Failures: %d\n", failCount)
	fmt.Printf("  Success rate: %.2f%%\n", float64(successCount)/float64(totalCombinations)*100)
}

// makeTestPayload Generate a test payload of the given size; when size<=0 use the default short string (~80B).
func makeTestPayload(size int) []byte {
	if size <= 0 {
		return []byte("This is test data for performance testing.")
	}
	payload := make([]byte, size)
	for i := range payload {
		payload[i] = byte(i % 256)
	}
	return payload
}

// performanceTest64KBManuscript Specialized ECDH (Level1) and SSS (Level2) tests under 64KB payload.
func performanceTest64KBManuscript(manager *data_policy.EnhancedDataPolicyManager) {
	testData := makeTestPayload(manuscriptPayloadBytes)
	participants := []string{"participant1", "participant2", "participant3"}
	fmt.Printf("Payload size: %d bytes (64 KB)\n", len(testData))

	cases := []struct {
		name       string
		phase      types.PublishingPhase
		dataType   string
		level      types.DataSecurityLevel
		iterations int
	}{
		{"64KB-Manuscript-ECDH-Level1 [ECDH_HKDF]", types.PhaseSubmission, data_policy.DataTypeManuscript, types.DataSecLevel1, 100},
		{"64KB-Manuscript-SSS-Level2 [SSS]", types.PhaseSubmission, data_policy.DataTypeManuscript, types.DataSecLevel2, 100},
	}

	for _, tc := range cases {
		fmt.Printf("\nRunning test case: %s\n", tc.name)
		stats := runPerformanceTest(manager, tc.phase, tc.dataType, tc.level, tc.iterations, testData, participants)
		printPerformanceReport(tc.name, stats, len(testData))
	}
}

// performanceTest Performance test
func performanceTest(manager *data_policy.EnhancedDataPolicyManager) {
	// Test case configuration
	testCases := []struct {
		name       string
		phase      types.PublishingPhase
		dataType   string
		level      types.DataSecurityLevel
		iterations int
	}{
		{"Submission-Manuscript-Level1", types.PhaseSubmission, data_policy.DataTypeManuscript, types.DataSecLevel1, 100},
		{"Submission-Manuscript-Level2", types.PhaseSubmission, data_policy.DataTypeManuscript, types.DataSecLevel2, 100},
		{"Submission-Message-Level1", types.PhaseSubmission, data_policy.DataTypeMessage, types.DataSecLevel1, 100},
		{"Submission-Message-Level2", types.PhaseSubmission, data_policy.DataTypeMessage, types.DataSecLevel2, 100},
		{"Submission-Key-Level1", types.PhaseSubmission, data_policy.DataTypeEncryptionKey, types.DataSecLevel1, 100},
		{"Review-Manuscript-Level1", types.PhaseReview, data_policy.DataTypeManuscript, types.DataSecLevel1, 100},
		{"Review-Manuscript-Level2", types.PhaseReview, data_policy.DataTypeManuscript, types.DataSecLevel2, 100},
		{"Review-SupplementaryData-Level1", types.PhaseReview, data_policy.DataTypeSupplementaryData, types.DataSecLevel1, 100},
		{"Review-SupplementaryData-Level2", types.PhaseReview, data_policy.DataTypeSupplementaryData, types.DataSecLevel2, 100},
		{"Review-Message-Level1", types.PhaseReview, data_policy.DataTypeMessage, types.DataSecLevel1, 100},
		{"Review-Message-Level2", types.PhaseReview, data_policy.DataTypeMessage, types.DataSecLevel2, 100},
		{"Review-FinalRecommendation-Level1", types.PhaseReview, data_policy.DataTypeFinalRecommendation, types.DataSecLevel1, 100},
		{"Review-FinalRecommendation-Level2", types.PhaseReview, data_policy.DataTypeFinalRecommendation, types.DataSecLevel2, 100},
		{"Review-FinalRecommendation-Level3", types.PhaseReview, data_policy.DataTypeFinalRecommendation, types.DataSecLevel3, 100},
		{"Review-Key-Level1", types.PhaseReview, data_policy.DataTypeEncryptionKey, types.DataSecLevel1, 100},
		{"Publication-Manuscript-Level1", types.PhasePublication, data_policy.DataTypeManuscript, types.DataSecLevel1, 100},
		{"Publication-Manuscript-Level2", types.PhasePublication, data_policy.DataTypeManuscript, types.DataSecLevel2, 100},
		{"Publication-Message-Level0", types.PhasePublication, data_policy.DataTypeMessage, types.DataSecLevel0, 100},
		{"Publication-Key-Level1", types.PhasePublication, data_policy.DataTypeEncryptionKey, types.DataSecLevel1, 100},
	}
	
	// Test data (default short payload)
	testData := makeTestPayload(0)
	participants := []string{"participant1", "participant2", "participant3"}
	
	// Execute all test cases
	for _, testCase := range testCases {
		fmt.Printf("\nRunning test case: %s\n", testCase.name)
		stats := runPerformanceTest(manager, testCase.phase, testCase.dataType, testCase.level, 
			testCase.iterations, testData, participants)
		printPerformanceReport(testCase.name, stats, len(testData))
	}
}

// runPerformanceTest Run a single performance test
func runPerformanceTest(manager *data_policy.EnhancedDataPolicyManager, 
	phase types.PublishingPhase, dataType string, level types.DataSecurityLevel,
	iterations int, testData []byte, participants []string) *PerformanceStats {
	
	stats := &PerformanceStats{
		TotalOps:    iterations,
		MinDuration: time.Hour, // Initialize to a large value
		MaxDuration: 0,
		Durations:   make([]time.Duration, 0, iterations),
	}
	
	totalStartTime := time.Now()
	
	for i := 0; i < iterations; i++ {
		opStart := time.Now()
		
		// Get policy
		policy, err := manager.GetEncryptionPolicyWithLevel(phase, dataType, level)
		if err != nil {
			stats.FailedOps++
			continue
		}
		
		// Encrypt data
		encryptedData, metadata, err := manager.EncryptDataWithLevel(testData, phase, dataType, participants, level)
		if err != nil {
			stats.FailedOps++
			continue
		}
		
		// Decrypt data (use first participant, same security level)
		if len(participants) > 0 {
			_, err = manager.DecryptDataWithLevel(encryptedData, metadata, phase, dataType, participants[0], level)
			if err != nil {
				stats.FailedOps++
				continue
			}
		}
		
		// Verify policy type
		policyType := policy.GetPolicyType()
		if policyType == "" {
			stats.FailedOps++
			continue
		}
		
		opDuration := time.Since(opStart)
		stats.Durations = append(stats.Durations, opDuration)
		
		if opDuration < stats.MinDuration {
			stats.MinDuration = opDuration
		}
		if opDuration > stats.MaxDuration {
			stats.MaxDuration = opDuration
		}
		
		stats.SuccessOps++
	}
	
	stats.TotalDuration = time.Since(totalStartTime)
	
	return stats
}

// printPerformanceReport Print performance test report
func printPerformanceReport(testCaseName string, stats *PerformanceStats, payloadBytes int) {
	successRate := 0.0
	if stats.TotalOps > 0 {
		successRate = float64(stats.SuccessOps) / float64(stats.TotalOps) * 100
	}
	
	avgDuration := time.Duration(0)
	if len(stats.Durations) > 0 {
		var sum time.Duration
		for _, d := range stats.Durations {
			sum += d
		}
		avgDuration = sum / time.Duration(len(stats.Durations))
	}
	
	fmt.Printf("\n[%s]Performance Test Report\n", testCaseName)
	fmt.Println("=============================")
	fmt.Printf("Payload size:     %d bytes\n", payloadBytes)
	fmt.Printf("total operation count:   %d\n", stats.TotalOps)
	fmt.Printf("success count:     %d\n", stats.SuccessOps)
	fmt.Printf("failure count:     %d\n", stats.FailedOps)
	fmt.Printf("Success rate:       %.2f%%\n", successRate)
	fmt.Println("Response time statistics:")
	fmt.Printf("  total duration:     %v\n", stats.TotalDuration)
	fmt.Printf("  Average duration:   %v\n", avgDuration)
	fmt.Printf("  min duration:   %v\n", stats.MinDuration)
	fmt.Printf("  max duration:   %v\n", stats.MaxDuration)
	fmt.Printf("Total elapsed time:   %v\n", stats.TotalDuration)
	fmt.Println("=============================")
}

// policyRetrievalPerformanceTest Policy retrieval performance test (all policy combinations merged into one test case)
func policyRetrievalPerformanceTest(manager *data_policy.EnhancedDataPolicyManager) {
	// Test case configuration (consistent with encryption tests)
	testCases := []struct {
		name     string
		phase    types.PublishingPhase
		dataType string
		level    types.DataSecurityLevel
	}{
		{"Submission-Manuscript-Level1", types.PhaseSubmission, data_policy.DataTypeManuscript, types.DataSecLevel1},
		{"Submission-Manuscript-Level2", types.PhaseSubmission, data_policy.DataTypeManuscript, types.DataSecLevel2},
		{"Submission-Message-Level1", types.PhaseSubmission, data_policy.DataTypeMessage, types.DataSecLevel1},
		{"Submission-Message-Level2", types.PhaseSubmission, data_policy.DataTypeMessage, types.DataSecLevel2},
		{"Submission-Key-Level1", types.PhaseSubmission, data_policy.DataTypeEncryptionKey, types.DataSecLevel1},
		{"Review-Manuscript-Level1", types.PhaseReview, data_policy.DataTypeManuscript, types.DataSecLevel1},
		{"Review-Manuscript-Level2", types.PhaseReview, data_policy.DataTypeManuscript, types.DataSecLevel2},
		{"Review-SupplementaryData-Level1", types.PhaseReview, data_policy.DataTypeSupplementaryData, types.DataSecLevel1},
		{"Review-SupplementaryData-Level2", types.PhaseReview, data_policy.DataTypeSupplementaryData, types.DataSecLevel2},
		{"Review-Message-Level1", types.PhaseReview, data_policy.DataTypeMessage, types.DataSecLevel1},
		{"Review-Message-Level2", types.PhaseReview, data_policy.DataTypeMessage, types.DataSecLevel2},
		{"Review-FinalRecommendation-Level1", types.PhaseReview, data_policy.DataTypeFinalRecommendation, types.DataSecLevel1},
		{"Review-FinalRecommendation-Level2", types.PhaseReview, data_policy.DataTypeFinalRecommendation, types.DataSecLevel2},
		{"Review-FinalRecommendation-Level3", types.PhaseReview, data_policy.DataTypeFinalRecommendation, types.DataSecLevel3},
		{"Review-Key-Level1", types.PhaseReview, data_policy.DataTypeEncryptionKey, types.DataSecLevel1},
		{"Publication-Manuscript-Level1", types.PhasePublication, data_policy.DataTypeManuscript, types.DataSecLevel1},
		{"Publication-Manuscript-Level2", types.PhasePublication, data_policy.DataTypeManuscript, types.DataSecLevel2},
		{"Publication-Message-Level0", types.PhasePublication, data_policy.DataTypeMessage, types.DataSecLevel0},
		{"Publication-Key-Level1", types.PhasePublication, data_policy.DataTypeEncryptionKey, types.DataSecLevel1},
	}
	
	// Iterations per policy combination
	iterationsPerCase := 100
	
	// Initialize statistics
	stats := &PerformanceStats{
		TotalOps:    len(testCases) * iterationsPerCase,
		MinDuration: time.Hour, // Initialize to a large value
		MaxDuration: 0,
		Durations:   make([]time.Duration, 0, len(testCases)*iterationsPerCase),
	}
	
	totalStartTime := time.Now()
	
	fmt.Printf("Running policy retrieval performance test (%d policy combinations, %d iterations each)...\n", len(testCases), iterationsPerCase)
	
	// Iterate all test cases and perform policy retrieval
	for _, testCase := range testCases {
		for i := 0; i < iterationsPerCase; i++ {
			opStart := time.Now()
			
			// Get policy
			policy, err := manager.GetEncryptionPolicyWithLevel(testCase.phase, testCase.dataType, testCase.level)
			if err != nil {
				stats.FailedOps++
				continue
			}
			
			// Verify policy type
			policyType := policy.GetPolicyType()
			if policyType == "" {
				stats.FailedOps++
				continue
			}
			
			opDuration := time.Since(opStart)
			stats.Durations = append(stats.Durations, opDuration)
			
			if opDuration < stats.MinDuration {
				stats.MinDuration = opDuration
			}
			if opDuration > stats.MaxDuration {
				stats.MaxDuration = opDuration
			}
			
			stats.SuccessOps++
		}
	}
	
	stats.TotalDuration = time.Since(totalStartTime)
	
	// Print unified performance report
	printPerformanceReport("Policy Retrieval Performance Test (all policy combinations)", stats, 0)
}

// securityWorkflowStep One step in the 8-step security experiment profile (consistent with internal/data_policy/security_experiment_workflow.go).
type securityWorkflowStep struct {
	phase    types.PublishingPhase
	dataType string
	level    types.DataSecurityLevel
}

func securityExperimentWorkflowSteps() []securityWorkflowStep {
	return []securityWorkflowStep{
		{types.PhaseSubmission, data_policy.DataTypeManuscript, types.DataSecLevel2},
		{types.PhaseSubmission, data_policy.DataTypeMessage, types.DataSecLevel2},
		{types.PhaseReview, data_policy.DataTypeManuscript, types.DataSecLevel2},
		{types.PhaseReview, data_policy.DataTypeSupplementaryData, types.DataSecLevel2},
		{types.PhaseReview, data_policy.DataTypeMessage, types.DataSecLevel2},
		{types.PhaseReview, data_policy.DataTypeFinalRecommendation, types.DataSecLevel3},
		{types.PhasePublication, data_policy.DataTypeManuscript, types.DataSecLevel2},
		{types.PhasePublication, data_policy.DataTypeMessage, types.DataSecLevel0},
	}
}

// workflowPerfMode Workflow performance test mode (aligned with security_experiment_test baselines B1/B2).
type workflowPerfMode int

const (
	workflowModeAdaptive workflowPerfMode = iota
	workflowModeB1UniformECDH
	workflowModeB2PhaseStaticL1
)

func makeParticipants(n int) []string {
	participants := make([]string, n)
	for i := 0; i < n; i++ {
		participants[i] = fmt.Sprintf("participant%d", i+1)
	}
	return participants
}

func avgDuration(durations []time.Duration) time.Duration {
	if len(durations) == 0 {
		return 0
	}
	var sum time.Duration
	for _, d := range durations {
		sum += d
	}
	return sum / time.Duration(len(durations))
}

// resolveWorkflowEncParams Map one workflow step to the (phase, dataType, level) used for Enc+Dec.
func resolveWorkflowEncParams(step securityWorkflowStep, mode workflowPerfMode) (types.PublishingPhase, string, types.DataSecurityLevel) {
	switch mode {
	case workflowModeAdaptive:
		return step.phase, step.dataType, step.level
	case workflowModeB2PhaseStaticL1:
		return step.phase, step.dataType, types.DataSecLevel1
	case workflowModeB1UniformECDH:
		// Publication-phase Message only registers PUBLIC; uniform ECDH baseline uses Submission-phase Message L1 instead.
		if step.phase == types.PhasePublication && step.dataType == data_policy.DataTypeMessage {
			return types.PhaseSubmission, step.dataType, types.DataSecLevel1
		}
		return step.phase, step.dataType, types.DataSecLevel1
	default:
		return step.phase, step.dataType, step.level
	}
}

// runSingleEncDecRoundTrip Single Enc+Dec round-trip; return duration on success, error on failure.
func runSingleEncDecRoundTrip(manager *data_policy.EnhancedDataPolicyManager,
	phase types.PublishingPhase, dataType string, level types.DataSecurityLevel,
	testData []byte, participants []string) (time.Duration, error) {

	start := time.Now()

	policy, err := manager.GetEncryptionPolicyWithLevel(phase, dataType, level)
	if err != nil {
		return 0, err
	}

	encryptedData, metadata, err := manager.EncryptDataWithLevel(testData, phase, dataType, participants, level)
	if err != nil {
		return 0, err
	}

	if len(participants) == 0 {
		return 0, fmt.Errorf("no participants")
	}

	_, err = manager.DecryptDataWithLevel(encryptedData, metadata, phase, dataType, participants[0], level)
	if err != nil {
		return 0, err
	}

	if policy.GetPolicyType() == "" {
		return 0, fmt.Errorf("empty policy type")
	}

	return time.Since(start), nil
}

// runWorkflowOnce Run a full 8-step workflow once; return sum of step durations.
func runWorkflowOnce(manager *data_policy.EnhancedDataPolicyManager,
	steps []securityWorkflowStep, mode workflowPerfMode,
	testData []byte, participants []string) (time.Duration, error) {

	var total time.Duration
	for _, step := range steps {
		phase, dataType, level := resolveWorkflowEncParams(step, mode)
		d, err := runSingleEncDecRoundTrip(manager, phase, dataType, level, testData, participants)
		if err != nil {
			return 0, fmt.Errorf("step %s/%s level %d: %w", phase, dataType, level, err)
		}
		total += d
	}
	return total, nil
}

// runWorkflowBenchmark Repeat the workflow iterations times.
func runWorkflowBenchmark(manager *data_policy.EnhancedDataPolicyManager,
	steps []securityWorkflowStep, mode workflowPerfMode,
	iterations int, testData []byte, participants []string) *PerformanceStats {

	stats := &PerformanceStats{
		TotalOps:    iterations,
		MinDuration: time.Hour,
		Durations:   make([]time.Duration, 0, iterations),
	}

	for i := 0; i < iterations; i++ {
		d, err := runWorkflowOnce(manager, steps, mode, testData, participants)
		if err != nil {
			stats.FailedOps++
			fmt.Printf("  [FAIL] iteration %d: %v\n", i+1, err)
			continue
		}
		stats.Durations = append(stats.Durations, d)
		if d < stats.MinDuration {
			stats.MinDuration = d
		}
		if d > stats.MaxDuration {
			stats.MaxDuration = d
		}
		stats.SuccessOps++
	}

	return stats
}

// performanceTestWorkflow 8-step workflow cumulative Enc+Dec: Adaptive vs B1 vs B2.
func performanceTestWorkflow(manager *data_policy.EnhancedDataPolicyManager) {
	steps := securityExperimentWorkflowSteps()
	testData := makeTestPayload(0)
	participants := makeParticipants(3)
	const iterations = 100

	modes := []struct {
		name string
		mode workflowPerfMode
	}{
		{"Adaptive (adaptive 8-step profile)", workflowModeAdaptive},
		{"B1 (uniform ECDH, Level1 throughout)", workflowModeB1UniformECDH},
		{"B2 (phase-static Level1)", workflowModeB2PhaseStaticL1},
	}

	fmt.Printf("Payload: %d bytes | participants n=3 | %d full workflows per mode\n", len(testData), iterations)
	fmt.Println(strings.Repeat("-", 80))

	var adaptiveMean time.Duration
	for _, m := range modes {
		stats := runWorkflowBenchmark(manager, steps, m.mode, iterations, testData, participants)
		mean := avgDuration(stats.Durations)
		if m.mode == workflowModeAdaptive {
			adaptiveMean = mean
		}
		fmt.Printf("%-32s | OK %d/%d | T_wf mean: %v (%.3f ms) | min: %v | max: %v\n",
			m.name, stats.SuccessOps, stats.TotalOps, mean, float64(mean)/float64(time.Millisecond),
			stats.MinDuration, stats.MaxDuration)
	}

	fmt.Println(strings.Repeat("-", 80))
	fmt.Println("Paper Table integration-overhead-min (a): fill T_wf mean (ms) column")
	if adaptiveMean > 0 {
		fmt.Printf("Adaptive vs B1 delta ΔT_int = T_adap - T_B1 (negative means adaptive off-chain is cheaper)\n")
	}
}

// performanceTestScaleN 64KB manuscript Enc+Dec scaling with participant count n (ECDH L1 / SSS L2).
func performanceTestScaleN(manager *data_policy.EnhancedDataPolicyManager) {
	testData := makeTestPayload(manuscriptPayloadBytes)
	const iterations = 100

	cases := []struct {
		name     string
		phase    types.PublishingPhase
		dataType string
		level    types.DataSecurityLevel
	}{
		{"ECDH [64KB Manuscript L1]", types.PhaseSubmission, data_policy.DataTypeManuscript, types.DataSecLevel1},
		{"SSS [64KB Manuscript L2]", types.PhaseSubmission, data_policy.DataTypeManuscript, types.DataSecLevel2},
	}

	fmt.Printf("Payload: %d bytes (64 KB) | %d Enc+Dec per config\n", len(testData), iterations)
	fmt.Println(strings.Repeat("-", 80))
	fmt.Printf("%-28s | n=3 (ms) | n=5 (ms) | n=7 (ms)\n", "Primitive")

	for _, tc := range cases {
		var means []float64
		for _, n := range []int{3, 5, 7} {
			participants := makeParticipants(n)
			stats := runPerformanceTest(manager, tc.phase, tc.dataType, tc.level, iterations, testData, participants)
			mean := avgDuration(stats.Durations)
			means = append(means, float64(mean)/float64(time.Millisecond))
		}
		fmt.Printf("%-28s | %8.3f | %8.3f | %8.3f\n", tc.name, means[0], means[1], means[2])
	}

	fmt.Println(strings.Repeat("-", 80))
	fmt.Println("Paper Table integration-overhead-min (b): fill ECDH / SSS rows")
}
