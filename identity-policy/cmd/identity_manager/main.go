package main

import (
	"github.com/tap-thesis/privacy-protection-identity/internal/blockchain"
	"github.com/tap-thesis/privacy-protection-identity/internal/db"
	"github.com/tap-thesis/privacy-protection-identity/internal/utils"
	"fmt"
	"log"
	"math/rand"
	"strings"
	"time"
)

func main() {
	fmt.Println("=== Academic Publishing System - User Identity On-Chain ===")

	// Initialize database
	_, err := db.InitDB("./academic_publishing.db")
	if err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}
	defer db.CloseDB()

	// Add batch reviewers:
	// Fixed pool of 40 reviewers; randomly sample 20 per mode (no duplicates within a mode; overlap across modes allowed)
	added, err := ensureAdditionalReviewersByPool(40, 20)
	if err != nil {
		log.Fatalf("Failed to add reviewers: %v", err)
	}
	fmt.Printf("Added reviewer records: %d (REVIEW phase, three modes)\n", added)

	// For current double-blind reviewers (REVIEW + DOUBLE_BLIND + REVIEWER), create up to 20 publication-phase mirrors for cross-phase deanonymisation simulation
	pubMirrors, err := ensurePublicationMirrorsForDoubleBlindReviewers(20)
	if err != nil {
		log.Fatalf("Failed to add publication-phase mirrors: %v", err)
	}
	fmt.Printf("Added publication-phase mirror records for double-blind reviewers: %d (off-chain/on-chain/pseudonym fields match review records)\n", pubMirrors)

	// Initialize identity policy blockchain client (using Org1 User identity)
	fmt.Println("\nInitializing identity policy blockchain client (Org1 User)...")
	identityPolicyClient, err := blockchain.NewIdentityPolicyClient("basic")
	if err != nil {
		log.Fatalf("Failed to initialize identity policy blockchain client: %v", err)
	}
	defer identityPolicyClient.Close()
	fmt.Println("Identity policy blockchain client initialized successfully")

	// Read all user information from the database
	fmt.Println("\nReading user information from database...")
	users, err := db.GetAllUsers()
	if err != nil {
		log.Fatalf("Failed to read user information from database: %v", err)
	}

	if len(users) == 0 {
		log.Fatalf("No user information in the database; please run the user registration program first")
	}

	fmt.Printf("Found %d user records\n", len(users))

	// Create performance statistics object
	perfStats := utils.NewPerformanceStats("User identity on-chain")

	// Upload user information to the chain
	fmt.Println("\nStarting to upload user information on-chain...")
	fmt.Println(strings.Repeat("=", 80))

	for i, userInfo := range users {
		fmt.Printf("\n[%d/%d] Processing user: %s (phase: %s, role: %s)\n",
			i+1, len(users), userInfo.OffChainID, userInfo.Phase, userInfo.Role)

		// Record start time
		startTime := time.Now()

		// Perform on-chain operation
		err := identityPolicyClient.SaveUserIdentity(userInfo)

		// Compute duration
		duration := time.Since(startTime)

		if err != nil {
			log.Printf("  On-chain failed: %v (duration: %v)", err, duration)
			perfStats.RecordFailure(duration)
		} else {
			fmt.Printf("  On-chain succeeded (duration: %v)\n", duration)
			perfStats.RecordSuccess(duration)
		}
	}

	// Print performance statistics report
	perfStats.PrintSummary()

	fmt.Println("\n=== On-chain upload complete ===")
}

func ensureAdditionalReviewersByPool(poolSize, perModeCount int) (int, error) {
	if poolSize <= 0 || perModeCount <= 0 {
		return 0, nil
	}
	if perModeCount > poolSize {
		return 0, fmt.Errorf("per-mode sample count (%d) cannot exceed reviewer pool size (%d)", perModeCount, poolSize)
	}

	modes := []string{
		"DOUBLE_BLIND",
		"SINGLE_BLIND",
		"OPEN",
	}

	// Fixed reviewer pool (total set of 40)
	pool := make([]db.UserIdentityInfo, 0, poolSize)
	for i := 1; i <= poolSize; i++ {
		username := fmt.Sprintf("reviewer_pool_%03d", i)
		offChainID := fmt.Sprintf("reviewer_pool_%03d@example.edu", i)
		pool = append(pool, db.UserIdentityInfo{
			Username:        username,
			OffChainID:      offChainID,
			OnChainIdentity: fmt.Sprintf("reviewer_pool_identity_%03d", i),
			PseudonymBase:   fmt.Sprintf("reviewer_pool_base_%03d", i),
			Role:            "REVIEWER",
			Phase:           "REVIEW",
			Attributes: map[string]string{
				"institution": "Reviewer Pool University",
				"email":       offChainID,
				"expertise":   "blockchain privacy",
				"source":      "random_pool_for_experiment",
			},
		})
	}

	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	added := 0
	for _, mode := range modes {
		perm := rng.Perm(poolSize)
		for i := 0; i < perModeCount; i++ {
			baseUser := pool[perm[i]]
			user := baseUser
			user.ReviewMode = mode
			user.PhasePseudonym = fmt.Sprintf("reviewer_pool_pseudo_%03d_%s", perm[i]+1, strings.ToLower(mode))
			if err := db.SavePhaseUser(user); err != nil {
				return added, err
			}
			added++
		}
	}

	return added, nil
}

// ensurePublicationMirrorsForDoubleBlindReviewers writes one PUBLICATION-phase record for each existing double-blind reviewer in the database.
// Primary key is (off_chain_id, phase, review_mode): review rows are REVIEW+DOUBLE_BLIND; mirror rows are PUBLICATION with empty review_mode.
// Identity fields match the review row to enable review<->publication cross-phase linkage detection in deanonymisation_sim.
func ensurePublicationMirrorsForDoubleBlindReviewers(limit int) (int, error) {
	all, err := db.GetAllUsers()
	if err != nil {
		return 0, err
	}
	var candidates []db.UserIdentityInfo
	for _, u := range all {
		ph := strings.ToUpper(strings.TrimSpace(u.Phase))
		mode := strings.ToUpper(strings.TrimSpace(u.ReviewMode))
		role := strings.ToUpper(strings.TrimSpace(u.Role))
		if ph == "REVIEW" && mode == "DOUBLE_BLIND" && role == "REVIEWER" {
			candidates = append(candidates, u)
		}
	}
	if limit > 0 && len(candidates) > limit {
		candidates = candidates[:limit]
	}
	added := 0
	for _, src := range candidates {
		pub := src
		pub.Phase = "PUBLICATION"
		pub.ReviewMode = ""
		if src.Attributes != nil {
			attrs := make(map[string]string, len(src.Attributes)+1)
			for k, v := range src.Attributes {
				attrs[k] = v
			}
			attrs["experiment_mirror"] = "double_blind_review_to_publication"
			pub.Attributes = attrs
		} else {
			pub.Attributes = map[string]string{
				"experiment_mirror": "double_blind_review_to_publication",
			}
		}
		if err := db.SavePhaseUser(pub); err != nil {
			return added, err
		}
		added++
	}
	return added, nil
}
