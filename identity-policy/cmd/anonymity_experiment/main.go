package main

import (
	"github.com/tap-thesis/privacy-protection-identity/internal/db"
	"github.com/tap-thesis/privacy-protection-identity/internal/utils"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	fmt.Println("=== Anonymity Set Size Measurement Experiment (Quantifying Anonymity) ===")

	dbPath, err := resolveDBPath()
	if err != nil {
		log.Fatalf("Failed to locate database: %v", err)
	}
	fmt.Printf("Using database: %s\n", dbPath)

	_, err = db.InitDB(dbPath)
	if err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}
	defer db.CloseDB()

	const threshold = 50
	const collapsePseudonyms = true

	report, err := utils.MeasureAnonymitySetSizes(threshold, collapsePseudonyms)
	if err != nil {
		log.Fatalf("Failed to compute anonymity sets: %v", err)
	}

	if len(report.Scenarios) == 0 {
		fmt.Println("No submission/review-phase user data available for statistics.")
		fmt.Println("Please run the identity management flow first to generate users data, e.g.: go run ./cmd/identity_manager")
		return
	}

	fmt.Printf("\nThreshold: anonymity set size >= %d\n", threshold)
	fmt.Printf("Metric: treat users as indistinguishable under anonymous/pseudonymous visibility (collapsePseudonyms=%v)\n", collapsePseudonyms)
	fmt.Println("\nPer-scenario statistics:")
	fmt.Println("--------------------------------------------------------------------------------")
	fmt.Println("Phase | Review mode | Role | Samples | Equiv. classes | Min set | Avg set | Max set | Threshold pass rate | Overall pass")
	fmt.Println("--------------------------------------------------------------------------------")

	for _, s := range report.Scenarios {
		tc := s.ThresholdCheck
		fmt.Printf("%s | %s | %s | %d | %d | %d | %.2f | %d | %.2f%% | %v\n",
			s.Phase, s.ReviewMode, s.Role, s.Population, s.EquivalenceGroups,
			tc.MinSetSize, tc.AvgSetSize, tc.MaxSetSize, tc.PassRate, tc.Passed)
	}

	fmt.Println("\nFocus check (double-blind review - reviewers):")
	found := false
	for _, s := range report.Scenarios {
		phase := strings.ToUpper(strings.TrimSpace(s.Phase))
		mode := strings.ToUpper(strings.TrimSpace(s.ReviewMode))
		role := strings.ToUpper(strings.TrimSpace(s.Role))
		if phase == "REVIEW" && mode == "DOUBLE_BLIND" && role == "REVIEWER" {
			found = true
			if s.ThresholdCheck.Passed {
				fmt.Printf("PASS: min anonymity set=%d >= %d\n", s.ThresholdCheck.MinSetSize, threshold)
			} else {
				fmt.Printf("FAIL: min anonymity set=%d < %d (can improve by enlarging the candidate reviewer pool)\n", s.ThresholdCheck.MinSetSize, threshold)
			}
			break
		}
	}
	if !found {
		fmt.Println("No double-blind reviewer data detected. Prepare REVIEW + DOUBLE_BLIND + REVIEWER samples first.")
		fmt.Println("Debug: current REVIEW scenarios (phase | review_mode | role | population)")
		for _, s := range report.Scenarios {
			phase := strings.ToUpper(strings.TrimSpace(s.Phase))
			if phase == "REVIEW" {
				fmt.Printf("  %s | %s | %s | %d\n", s.Phase, s.ReviewMode, s.Role, s.Population)
			}
		}
	}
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

	// If no existing database is found, fall back to the most common location (cmd/identity_manager under project root)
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
