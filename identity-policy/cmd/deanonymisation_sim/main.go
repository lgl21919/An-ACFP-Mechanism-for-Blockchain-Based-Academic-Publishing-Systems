package main

import (
	"github.com/tap-thesis/privacy-protection-identity/internal/db"
	"github.com/tap-thesis/privacy-protection-identity/internal/utils"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

func main() {
	fmt.Println("=== Simulated Deanonymisation Attacks ===")
	fmt.Println("Scenarios: metadata linkage (institution/email domain/combined leak), review-phase double-blind <-> single-blind cross-mode linkage (reviewers)")
	fmt.Println()

	dbPath, err := resolveDBPath()
	if err != nil {
		log.Fatalf("Failed to locate database: %v", err)
	}
	fmt.Printf("Using database: %s\n\n", dbPath)

	if _, err := db.InitDB(dbPath); err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}
	defer db.CloseDB()

	realResults, synthRows, err := utils.RunDeanonymisationSimulationFromDB(true)
	if err != nil {
		log.Fatalf("Simulation failed: %v", err)
	}

	fmt.Println("--- A. Real DB: double-blind reviewer cohort (REVIEW + DOUBLE_BLIND + REVIEWER) ---")
	cohortPrinted := false
	for _, r := range realResults {
		if isCrossPhaseScenario(r.Scenario) {
			continue
		}
		cohortPrinted = true
		printAttackResult(r)
	}
	if !cohortPrinted {
		fmt.Println("(No double-blind reviewer records: metadata attack stats are empty. Insert REVIEW/DOUBLE_BLIND/REVIEWER samples into the users table first.)")
	}

	fmt.Println("--- B. Real DB: review-phase cross-mode side channel (double-blind <-> single-blind, reviewers only; off-chain ID / on-chain identity / phase pseudonym) ---")
	for _, r := range realResults {
		if isCrossPhaseScenario(r.Scenario) {
			printAttackResult(r)
		}
	}

	fmt.Println("--- C. Synthetic simulation + real-DB baseline: metadata collision under institution x domain combinations ---")
	fmt.Println("Note: the first 3 rows are Monte Carlo (random institution_slot x domain_slot);")
	fmt.Println("row 4 is the real-DB double-blind reviewer cohort, with a one-shot statistic on the combined metadata key (same as METADATA_COMBINED_LEAK);")
	fmt.Println("\"Institution slots\" and \"Domain slots\" in the real-DB row are the counts of distinct non-empty institution keys / domain keys in that cohort.")
	fmt.Println()
	fmt.Println("Reviewers | Inst. slots | Domain slots | Avg deanonym % | Avg ambiguity % | Avg candidate set | Source")
	for _, row := range synthRows {
		src := "Monte Carlo"
		if row.Source == utils.SynthRowSourceRealDBCombined {
			src = "Real DB"
		}
		fmt.Printf("%9d | %11d | %11d | %13.2f | %11.2f | %17.3f | %s\n",
			row.NumReviewers, row.NumInstitutionSlots, row.NumDomainSlots,
			row.AvgDeanonymRate, row.AvgAmbiguousRate, row.AvgAvgCandidates, src)
	}

	fmt.Println()
	fmt.Println("Interpretation: fewer institution/domain slots raise the unique-identification rate after metadata collision, weakening anonymity;")
	fmt.Println("the cross-mode linkage rate reflects deanonymisation risk when the same reviewer identifier is observable and consistent under both double-blind and single-blind review modes.")
}

func printAttackResult(r utils.DeanonymisationAttackResult) {
	fmt.Printf("Scenario: %s\n", r.Scenario)
	fmt.Printf("  Cohort: %s | cohort size=%d\n", r.CohortDescription, r.CohortSize)
	fmt.Printf("  Evaluated targets=%d | unique reduction (candidates=1)=%d | ambiguous (candidates>1)=%d | no metadata signal=%d\n",
		r.EvaluatedTargets, r.UniqueMatchCount, r.AmbiguousCount, r.NoSignalCount)
	if r.EvaluatedTargets > 0 {
		fmt.Printf("  In-cohort deanonymisation success rate: %.2f%% | ambiguity rate: %.2f%% | avg candidate set size: %.3f\n",
			r.DeanonymisationRate, r.AmbiguousRate, r.AvgCandidateSetSize)
	} else if !isCrossPhaseScenario(r.Scenario) {
		fmt.Println("  (No evaluation targets with metadata)")
	}
	if isCrossPhaseScenario(r.Scenario) && r.CohortSize > 0 {
		fmt.Printf("  Fraction of distinct double-blind-side keys re-observable on the single-blind side: %.2f%% (%d/%d)\n",
			r.DeanonymisationRate, r.UniqueMatchCount, r.CohortSize)
	}
	fmt.Println()
}

func isCrossPhaseScenario(s utils.AttackScenarioName) bool {
	return s == utils.ScenarioCrossPhaseLinkage ||
		s == utils.ScenarioCrossPhaseOnChainIdentity ||
		s == utils.ScenarioCrossPhasePhasePseudonym
}

func resolveDBPath() (string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("failed to get current directory: %w", err)
	}
	candidates := []string{
		filepath.Join(wd, "cmd", "identity_manager", "academic_publishing.db"),
		filepath.Join(wd, "identity_manager", "academic_publishing.db"),
		filepath.Join(wd, "..", "identity_manager", "academic_publishing.db"),
		filepath.Join(wd, "academic_publishing.db"),
	}
	for _, p := range candidates {
		abs, absErr := filepath.Abs(p)
		if absErr != nil {
			continue
		}
		if stat, statErr := os.Stat(abs); statErr == nil && !stat.IsDir() {
			return abs, nil
		}
	}
	fallback := candidates[0]
	absFallback, absErr := filepath.Abs(fallback)
	if absErr != nil {
		return "", fmt.Errorf("failed to resolve database path: %w", absErr)
	}
	if mkErr := os.MkdirAll(filepath.Dir(absFallback), 0755); mkErr != nil {
		return "", fmt.Errorf("failed to create database directory: %w", mkErr)
	}
	return absFallback, nil
}
