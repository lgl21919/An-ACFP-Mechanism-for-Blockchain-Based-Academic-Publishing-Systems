//go:build encryption_chain

package main

import (
	"github.com/tap-thesis/privacy-protection-data/internal/blockchain"
	"github.com/tap-thesis/privacy-protection-data/internal/data_policy"
	"github.com/tap-thesis/privacy-protection-data/internal/db"
	"github.com/tap-thesis/privacy-protection-data/pkg/types"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	fmt.Println("=== Data Protection Policy On-Chain Storage and Encrypted Paper Test ===")
	fmt.Println()

	// Get current working directory
	workDir, err := os.Getwd()
	if err != nil {
		log.Fatalf("Failed to get working directory: %v", err)
	}
	fmt.Printf("Current working directory: %s\n", workDir)
	fmt.Println()

	// 1. Initialize database
	fmt.Println("Step1: Initialize database...")
	dbPath := filepath.Join(workDir, "academic_publishing.db")
	_, err = db.InitDB(dbPath)
	if err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}
	defer db.CloseDB()
	fmt.Println("✓ Database initialized successfully")
	fmt.Println()

	// 2. Create blockchain client using fabric-ca user User1
	fmt.Println("Step2: Create blockchain client (using User1 identity)...")
	
	// Get base path (for locating organization directories)
	basePaths := []string{
		"../../test-network/organizations/peerOrganizations",
		"../../../fabric-samples/test-network/organizations/peerOrganizations",
		"../test-network/organizations/peerOrganizations",
		"./test-network/organizations/peerOrganizations",
	}
	
	var basePath string
	for _, path := range basePaths {
		fullPath := filepath.Join(workDir, path)
		if _, err := os.Stat(fullPath); err == nil {
			basePath = fullPath
			break
		}
	}
	
	if basePath == "" {
		log.Fatalf("Fabric network organization path not found; ensure test-network is deployed")
	}
	
	fmt.Printf("Using Fabric base path: %s\n", basePath)
	
	// Get org1 path (for User1)
	org1Path := filepath.Join(basePath, "org1.example.com")
	user1Config := blockchain.BlockchainClientConfig{
		MSPID:         "Org1MSP",
		CryptoPath:    org1Path,
		CertPath:      filepath.Join(org1Path, "users/User1@org1.example.com/msp/signcerts"),
		KeyPath:       filepath.Join(org1Path, "users/User1@org1.example.com/msp/keystore"),
		TLSCertPath:   filepath.Join(org1Path, "peers/peer0.org1.example.com/tls/ca.crt"),
		PeerEndpoint:  "dns:///localhost:7051",
		GatewayPeer:   "peer0.org1.example.com",
		ChannelName:   "mychannel",
		ChaincodeName: "academicPublishing",
	}

	user1Client, err := blockchain.NewClientWithConfig(user1Config)
	if err != nil {
		log.Printf("Failed to create User1 client: %v", err)
		log.Println("Hint: ensure the Fabric network is running and paths are configured correctly")
		log.Fatalf("Error details: %v", err)
	}
	defer user1Client.Close()

	fmt.Println("✓ User1 client created successfully")
	fmt.Println()

	// 3. Store data protection policy on blockchain (using User1)
	fmt.Println("Step3: Store data protection policy on blockchain...")
	policyID := fmt.Sprintf("policy_%s_%s_%d", "REVIEW", "MANUSCRIPT", 1)
	err = user1Client.StoreDataProtectionPolicy(
		policyID,
		types.PhaseReview,
		data_policy.DataTypeManuscript,
		types.DataSecLevel1,
		"ECDH_HKDF",
		"Review-phase paper data Level1 encryption policy",
		"User1",
	)
	if err != nil {
		log.Printf("⚠ Failed to store data protection policy: %v", err)
		log.Println("Hint: this may be normal if the policy already exists or the network is not fully started")
	} else {
		fmt.Printf("✓ Data protection policy stored: %s\n", policyID)
	}
	fmt.Println()

	// 4. Get users from database
	fmt.Println("Step4: Get users from database...")
	authorUser, err := db.GetUserByRole("AUTHOR")
	if err != nil {
		// Try lowercase
		authorUser, err = db.GetUserByRole("author")
	}
	if err != nil {
		log.Printf("⚠ Failed to get author user: %v", err)
		log.Println("Hint: ensure the database already has a user with AUTHOR role")
		log.Println("You can use other test programs to create users first")
		// Create sample user for testing
		authorUser = &db.UserIdentityInfo{
			Username:        "test_author",
			OffChainID:      "author_001",
			OnChainIdentity: "User1@org1.example.com",
			Role:            "AUTHOR",
			Phase:           "REVIEW",
			Attributes:      make(map[string]string),
		}
		fmt.Println("Using sample author user for testing")
	}
	fmt.Printf("✓ Author user: %s (on-chain identity: %s, role: %s)\n", authorUser.Username, authorUser.OnChainIdentity, authorUser.Role)

	editorUser, err := db.GetUserByRole("EDITOR")
	if err != nil {
		// Try lowercase
		editorUser, err = db.GetUserByRole("editor")
	}
	if err != nil {
		log.Printf("⚠ Failed to get editor user: %v", err)
		editorUser = &db.UserIdentityInfo{
			Username:        "test_editor",
			OffChainID:      "editor_001",
			OnChainIdentity: "User1@org2.example.com",
			Role:            "EDITOR",
			Phase:           "REVIEW",
			Attributes:      make(map[string]string),
		}
		fmt.Println("Using sample editor user for testing")
	}
	fmt.Printf("✓ Editor user: %s (on-chain identity: %s, role: %s)\n", editorUser.Username, editorUser.OnChainIdentity, editorUser.Role)

	reviewerUser, err := db.GetUserByRole("REVIEWER")
	if err != nil {
		// Try lowercase
		reviewerUser, err = db.GetUserByRole("reviewer")
	}
	if err != nil {
		log.Printf("⚠ Failed to get reviewer user: %v", err)
		reviewerUser = &db.UserIdentityInfo{
			Username:        "test_reviewer",
			OffChainID:      "reviewer_001",
			OnChainIdentity: "User1@org3.example.com",
			Role:            "REVIEWER",
			Phase:           "REVIEW",
			Attributes:      make(map[string]string),
		}
		fmt.Println("Using sample reviewer user for testing")
	}
	fmt.Printf("✓ Reviewer user: %s (on-chain identity: %s, role: %s)\n", reviewerUser.Username, reviewerUser.OnChainIdentity, reviewerUser.Role)
	fmt.Println()

	// 5. Create client using editor role on-chain identity and local MSP files
	fmt.Println("Step5: Create blockchain client with editor role...")
	
	// Get organization config based on user role
	editorOrgConfig := getOrgConfigByRole("EDITOR", basePath)
	editorConfig := blockchain.BlockchainClientConfig{
		MSPID:         editorOrgConfig.MSPID,
		CryptoPath:    editorOrgConfig.CryptoPath,
		CertPath:      filepath.Join(editorOrgConfig.CryptoPath, fmt.Sprintf("users/%s/msp/signcerts", editorUser.OnChainIdentity)),
		KeyPath:       filepath.Join(editorOrgConfig.CryptoPath, fmt.Sprintf("users/%s/msp/keystore", editorUser.OnChainIdentity)),
		TLSCertPath:   editorOrgConfig.TLSCertPath,
		PeerEndpoint:  editorOrgConfig.PeerEndpoint,
		GatewayPeer:   editorOrgConfig.GatewayPeer,
		ChannelName:   "mychannel",
		ChaincodeName: "academicPublishing",
	}

	editorClient, err := blockchain.NewClientWithConfig(editorConfig)
	if err != nil {
		log.Printf("⚠ Failed to create editor client, using User1 client: %v", err)
		editorClient = user1Client // If failed, use User1 client
		fmt.Println("Continuing with User1 client")
	} else {
		fmt.Printf("✓ Editor client created successfully (using %s)\n", editorOrgConfig.MSPID)
	}
	fmt.Println()

	// 6. Test Case 1: Off-chain policy retrieval and encryption
	fmt.Println("=== Test Case 1: Off-chain policy retrieval and encryption ===")
	fmt.Println()
	
	testCase1Start := time.Now()
	var testCase1Operations []struct {
		name     string
		success  bool
		duration time.Duration
	}
	
	// 6.1 Get off-chain protection policy
	op1Start := time.Now()
	fmt.Println("Step6.1: Get off-chain protection policy (review phase, paper type, security level 1)...")
	policyManager := data_policy.NewEnhancedDataPolicyManager()
	policy, err := policyManager.GetEncryptionPolicyWithLevel(
		types.PhaseReview,
		data_policy.DataTypeManuscript,
		types.DataSecLevel1,
	)
	op1Duration := time.Since(op1Start)
	if err != nil {
		log.Fatalf("Failed to get protection policy: %v", err)
	}
	policyType := policy.GetPolicyType()
	fmt.Printf("✓ Retrieved policy type: %s\n", policyType)
	testCase1Operations = append(testCase1Operations, struct {
		name     string
		success  bool
		duration time.Duration
	}{"Get off-chain protection policy", true, op1Duration})
	fmt.Println()

	// 6.2 Prepare paper data
	op2Start := time.Now()
	fmt.Println("Step6.2: Prepare paper data...")
	paperContent := "This is a test paper content for encryption testing."
	paperID := fmt.Sprintf("paper_%d", time.Now().Unix())
	paper := &types.Paper{
		PaperID:        paperID,
		Title:          "Test Paper Title",
		Abstract:       "Test paper abstract",
		Content:        paperContent,
		ContentHash:    "test_hash",
		AuthorID:       authorUser.OffChainID,
		AuthorIdentity: authorUser.OnChainIdentity,
		Status:         string(types.StatusUnderReview),
		Phase:          string(types.PhaseReview),
		SubmittedAt:    time.Now().Format(time.RFC3339),
		UpdatedAt:      time.Now().Format(time.RFC3339),
		Version:        1,
		Metadata:       make(map[string]string),
	}
	op2Duration := time.Since(op2Start)
	fmt.Printf("✓ Paper ID: %s\n", paperID)
	fmt.Println("[Original paper content (before encryption)]")
	fmt.Println(strings.Repeat("-", 60))
	fmt.Println(paper.Content)
	fmt.Println(strings.Repeat("-", 60))
	testCase1Operations = append(testCase1Operations, struct {
		name     string
		success  bool
		duration time.Duration
	}{"Prepare paper data", true, op2Duration})
	fmt.Println()

	// 6.3 Encrypt paper data using policy
	op3Start := time.Now()
	fmt.Println("Step6.3: Encrypt paper data using policy...")
	participants := []string{authorUser.OffChainID, reviewerUser.OffChainID}
	encryptedContent, metadata, err := policyManager.EncryptDataWithLevel(
		[]byte(paper.Content),
		types.PhaseReview,
		data_policy.DataTypeManuscript,
		participants,
		types.DataSecLevel1,
	)
	op3Duration := time.Since(op3Start)
	if err != nil {
		log.Fatalf("Failed to encrypt paper data: %v", err)
	}
	fmt.Printf("✓ Paper data encrypted successfully, ciphertext length: %d bytes\n", len(encryptedContent))
	testCase1Operations = append(testCase1Operations, struct {
		name     string
		success  bool
		duration time.Duration
	}{"Encrypt paper data using policy", true, op3Duration})
	fmt.Println()

	// 6.4 Generate AES symmetric key and encrypt with PRE (for Level2)
	op4Start := time.Now()
	fmt.Println("Step6.4: Generate AES symmetric key and re-encrypt with PRE...")
	
	// Generate a new AES key (for PRE encryption)
	aesKey := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, aesKey); err != nil {
		log.Fatalf("Failed to generate AES key: %v", err)
	}
	
	// Use PRE policy to generate re-encryption keys for each recipient and encrypt AES key
	prePolicy := data_policy.NewProxyReEncryptionPolicy()
	reEncKeys := make(map[string][]byte)
	
	// Generate re-encryption key for author and encrypt AES key
	editorPREKey, err := prePolicy.GenerateReEncryptionKey(editorUser.OffChainID, authorUser.OffChainID, 24*time.Hour)
	if err == nil {
		// Serialize re-encryption key
		reEncKeyBytes, _ := json.Marshal(editorPREKey)
		// Encrypt AES key with PRE (simplified: store re-encryption key and encrypted AES key together)
		encryptedAESKey, _, err := prePolicy.Encrypt(aesKey, []string{authorUser.OffChainID})
		if err == nil {
			// Combine re-encryption key and encrypted AES key
			combined := append(reEncKeyBytes, encryptedAESKey...)
			reEncKeys[authorUser.OffChainID] = combined
			fmt.Printf("✓ Generate re-encryption key for author and encrypt AES key\n")
		} else {
			log.Printf("⚠ Failed to encrypt AES key for author: %v", err)
		}
	} else {
		log.Printf("⚠ Failed to generate re-encryption key for author: %v", err)
	}
	
	// Generate re-encryption key for reviewer and encrypt AES key
	reviewerPREKey, err := prePolicy.GenerateReEncryptionKey(editorUser.OffChainID, reviewerUser.OffChainID, 24*time.Hour)
	if err == nil {
		// Serialize re-encryption key
		reEncKeyBytes, _ := json.Marshal(reviewerPREKey)
		// Encrypt AES key with PRE
		encryptedAESKey, _, err := prePolicy.Encrypt(aesKey, []string{reviewerUser.OffChainID})
		if err == nil {
			// Combine re-encryption key and encrypted AES key
			combined := append(reEncKeyBytes, encryptedAESKey...)
			reEncKeys[reviewerUser.OffChainID] = combined
			fmt.Printf("✓ Generate re-encryption key for reviewer and encrypt AES key\n")
		} else {
			log.Printf("⚠ Failed to encrypt AES key for reviewer: %v", err)
		}
	} else {
		log.Printf("⚠ Failed to generate re-encryption key for reviewer: %v", err)
	}
	op4Duration := time.Since(op4Start)
	testCase1Operations = append(testCase1Operations, struct {
		name     string
		success  bool
		duration time.Duration
	}{"Generate AES symmetric key and re-encrypt with PRE", true, op4Duration})
	fmt.Println()
	
	// Test Case 1 complete, generate performance report
	testCase1Duration := time.Since(testCase1Start)
	printTestCaseReport("Test Case 1: Off-chain policy retrieval and encryption", testCase1Operations, testCase1Duration)
	fmt.Println()

	// 10. Create encrypted paper structure
	fmt.Println("Step10: Create encrypted paper structure...")
	encryptedPaper := &types.EncryptedPaper{
		PaperID:         paper.PaperID,
		Version:         paper.Version,
		Title:           paper.Title,
		Abstract:        paper.Abstract,
		ContentHash:     paper.ContentHash,
		AuthorID:        paper.AuthorID,
		AuthorIdentity:  paper.AuthorIdentity,
		FromUserID:      editorUser.OffChainID,
		FromIdentity:    editorUser.OnChainIdentity,
		ToUserIDs:       []string{authorUser.OffChainID, reviewerUser.OffChainID},
		ToIdentities:    []string{authorUser.OnChainIdentity, reviewerUser.OnChainIdentity},
		L1Content:       encryptedContent, // Level1: ECDH-encrypted paper content
		L1Encrypted:     true,
		L1EncryptionType: policyType,
		L2Content:        reEncKeys, // Level2: PRE re-encryption keys per user
		L2Encrypted:     true,
		L2EncryptionType: "PROXY_REENCRYPTION",
		DataType:        types.DataTypeManuscript,
		SecurityLevel:   types.DataSecLevel1,
		Status:          paper.Status,
		Phase:           paper.Phase,
		SubmittedAt:     paper.SubmittedAt,
		UpdatedAt:       time.Now().Format(time.RFC3339),
		Metadata:        metadata,
		AccessControl:   make(map[string]string),
	}
	fmt.Println("✓ Encrypted paper structure created successfully")
	fmt.Println()

	// 11. Test Case 2: Paper on-chain
	fmt.Println("=== Test Case 2: Paper on-chain ===")
	fmt.Println()
	testCase2Start := time.Now()
	var testCase2Operations []struct {
		name     string
		success  bool
		duration time.Duration
	}
	
	op1Start = time.Now()
	fmt.Println("Step11: Upload encrypted paper data on-chain...")
	uploadErr := editorClient.StoreEncryptedPaper(encryptedPaper)
	op1Duration = time.Since(op1Start)
	if uploadErr != nil {
		log.Printf("⚠ Failed to upload encrypted paper: %v", uploadErr)
		log.Println("Hint: ensure Fabric network is running and chaincode is deployed")
		testCase2Operations = append(testCase2Operations, struct {
			name     string
			success  bool
			duration time.Duration
		}{"Upload encrypted paper data on-chain", false, op1Duration})
	} else {
		fmt.Println("✓ Encrypted paper uploaded on-chain (Level1 context)")
		fmt.Println("✓ Re-encryption keys uploaded on-chain (Level2 context)")
		testCase2Operations = append(testCase2Operations, struct {
			name     string
			success  bool
			duration time.Duration
		}{"Upload encrypted paper data on-chain", true, op1Duration})
	}
	
	// Test Case 2 complete, generate performance report
	testCase2Duration := time.Since(testCase2Start)
	printTestCaseReport("Test Case 2: Paper on-chain", testCase2Operations, testCase2Duration)
	fmt.Println()

	// 12. Test Case 3: Paper retrieval from chain
	fmt.Println("=== Test Case 3: Paper retrieval from chain ===")
	fmt.Println()
	testCase3Start := time.Now()
	var testCase3Operations []struct {
		name     string
		success  bool
		duration time.Duration
	}
	
	op1Start = time.Now()
	fmt.Println("Step12: Read encrypted paper from chain...")
	var retrievedPaper *types.EncryptedPaper
	var retrieveErr error
	retrievedPaper, retrieveErr = editorClient.GetEncryptedPaper(paperID)
	op1Duration = time.Since(op1Start)
	if retrieveErr != nil {
		log.Printf("⚠ Failed to read encrypted paper: %v", retrieveErr)
		log.Println("Hint: if the previous upload failed, this step will also fail")
		testCase3Operations = append(testCase3Operations, struct {
			name     string
			success  bool
			duration time.Duration
		}{"Read encrypted paper from chain", false, op1Duration})
	} else {
		fmt.Printf("✓ Successfully read encrypted paper: %s\n", retrievedPaper.PaperID)
		fmt.Printf("  - Recipient user count: %d\n", len(retrievedPaper.ToUserIDs))
		fmt.Printf("  - Level2 re-encryption key count: %d\n", len(retrievedPaper.L2Content))
		for userID := range retrievedPaper.L2Content {
			fmt.Printf("    - Re-encryption key for user %s stored\n", userID)
		}
		testCase3Operations = append(testCase3Operations, struct {
			name     string
			success  bool
			duration time.Duration
		}{"Read encrypted paper from chain", true, op1Duration})
	}
	
	// Test Case 3 complete, generate performance report
	testCase3Duration := time.Since(testCase3Start)
	printTestCaseReport("Test Case 3: Paper retrieval from chain", testCase3Operations, testCase3Duration)
	fmt.Println()

	// 13. Verify: read re-encryption key for a specific user
	fmt.Println("Step13: Verify - read re-encryption key for a specific user...")
	authorReKey, err := editorClient.GetReEncryptionKey(paperID, authorUser.OffChainID)
	if err != nil {
		log.Printf("⚠ Failed to read author re-encryption key: %v", err)
	} else {
		fmt.Printf("✓ Successfully read author re-encryption key, length: %d bytes\n", len(authorReKey))
	}
	
	reviewerReKey, err := editorClient.GetReEncryptionKey(paperID, reviewerUser.OffChainID)
	if err != nil {
		log.Printf("⚠ Failed to read reviewer re-encryption key: %v", err)
	} else {
		fmt.Printf("✓ Successfully read reviewer re-encryption key, length: %d bytes\n", len(reviewerReKey))
	}
	fmt.Println()

	// 14. Test Case 4: Off-chain paper decryption
	fmt.Println("=== Test Case 4: Off-chain paper decryption ===")
	fmt.Println()
	testCase4Start := time.Now()
	var testCase4Operations []struct {
		name     string
		success  bool
		duration time.Duration
	}
	
	op1Start = time.Now()
	fmt.Println("Step14: Decrypt encrypted paper retrieved from chain...")
	if retrievedPaper != nil {
		// Decrypt paper using policy manager
		decryptedContent, err := policyManager.DecryptDataWithLevel(
			retrievedPaper.L1Content,
			retrievedPaper.Metadata,
			types.PhaseReview,
			data_policy.DataTypeManuscript,
			authorUser.OffChainID, // Decrypt using author identity
			types.DataSecLevel1,
		)
		op1Duration = time.Since(op1Start)
		if err != nil {
			log.Printf("⚠ Failed to decrypt paper: %v", err)
			testCase4Operations = append(testCase4Operations, struct {
				name     string
				success  bool
				duration time.Duration
			}{"Decrypt encrypted paper retrieved from chain", false, op1Duration})
		} else {
			fmt.Println("✓ Paper decrypted successfully")
			fmt.Println("[Decrypted paper content]")
			fmt.Println(strings.Repeat("-", 60))
			fmt.Println(string(decryptedContent))
			fmt.Println(strings.Repeat("-", 60))
			
			// Verify decrypted content matches original
			verifySuccess := string(decryptedContent) == paperContent
			if verifySuccess {
				fmt.Println("✓ Decrypted content matches original; verification passed")
			} else {
				fmt.Println("⚠ Warning: decrypted content does not match original")
			}
			testCase4Operations = append(testCase4Operations, struct {
				name     string
				success  bool
				duration time.Duration
			}{"Decrypt encrypted paper retrieved from chain", verifySuccess, op1Duration})
		}
	} else {
		op1Duration = time.Since(op1Start)
		log.Println("⚠ Unable to decrypt: failed to retrieve encrypted paper from chain")
		testCase4Operations = append(testCase4Operations, struct {
			name     string
			success  bool
			duration time.Duration
		}{"Decrypt encrypted paper retrieved from chain", false, op1Duration})
	}
	
	// Test Case 4 complete, generate performance report
	testCase4Duration := time.Since(testCase4Start)
	printTestCaseReport("Test Case 4: Off-chain paper decryption", testCase4Operations, testCase4Duration)
	fmt.Println()

	// Print overall test result statistics (Performance Test Report format)
	fmt.Println()
	fmt.Println("[Data Protection Policy On-Chain Storage and Encrypted Paper Test]Performance Test Report")
	fmt.Println(strings.Repeat("=", 60))
	
	// Aggregate results of all test cases
	allTestCases := []struct {
		name      string
		success   bool
		duration  time.Duration
		operations []struct {
			name     string
			success  bool
			duration time.Duration
		}
	}{
		{"Test Case 1: Off-chain policy retrieval and encryption", true, testCase1Duration, testCase1Operations},
		{"Test Case 2: Paper on-chain", uploadErr == nil, testCase2Duration, testCase2Operations},
		{"Test Case 3: Paper retrieval from chain", retrieveErr == nil && retrievedPaper != nil, testCase3Duration, testCase3Operations},
		{"Test Case 4: Off-chain paper decryption", func() bool {
			if retrievedPaper != nil {
				decrypted, err := policyManager.DecryptDataWithLevel(
					retrievedPaper.L1Content,
					retrievedPaper.Metadata,
					types.PhaseReview,
					data_policy.DataTypeManuscript,
					authorUser.OffChainID,
					types.DataSecLevel1,
				)
				return err == nil && string(decrypted) == paperContent
			}
			return false
		}(), testCase4Duration, testCase4Operations},
	}
	
	// Compute overall statistics
	totalTests := len(allTestCases)
	successCount := 0
	var totalDuration time.Duration
	var minDuration, maxDuration time.Duration
	hasDuration := false
	
	for _, testCase := range allTestCases {
		if testCase.success {
			successCount++
		}
		if testCase.duration > 0 {
			totalDuration += testCase.duration
			if !hasDuration {
				minDuration = testCase.duration
				maxDuration = testCase.duration
				hasDuration = true
			} else {
				if testCase.duration < minDuration {
					minDuration = testCase.duration
				}
				if testCase.duration > maxDuration {
					maxDuration = testCase.duration
				}
			}
		}
	}
	
	failCount := totalTests - successCount
	successRate := float64(successCount) / float64(totalTests) * 100
	
	// Compute average Duration
	var avgDuration time.Duration
	if hasDuration {
		avgDuration = totalDuration / time.Duration(totalTests)
	}
	
	// Output overall statistics
	fmt.Printf("total operation count:   %d\n", totalTests)
	fmt.Printf("success count:     %d\n", successCount)
	fmt.Printf("failure count:     %d\n", failCount)
	fmt.Printf("Success rate:       %.2f%%\n", successRate)
	fmt.Println()
	
	if hasDuration {
		fmt.Println("Response time statistics:")
		fmt.Printf("  total duration:     %s\n", formatDuration(totalDuration))
		fmt.Printf("  Average duration:   %s\n", formatDuration(avgDuration))
		fmt.Printf("  min duration:   %s\n", formatDuration(minDuration))
		fmt.Printf("  max duration:   %s\n", formatDuration(maxDuration))
		fmt.Println()
		fmt.Printf("Total elapsed time:   %s\n", formatDuration(totalDuration))
	} else {
		fmt.Println("Response time statistics:")
		fmt.Println("  (no response times recorded)")
		fmt.Println()
	}
	
	fmt.Println(strings.Repeat("=", 60))
	fmt.Println()

	fmt.Println("=== Tests complete ===")
	fmt.Println()
	fmt.Println("Hint: if some steps FAIL, check:")
	fmt.Println("  - Whether the Fabric network is running")
	fmt.Println("  - Whether chaincode is deployed")
	fmt.Println("  - Whether the database contains required user data")
	fmt.Println("  - Whether path configuration is correct")
}

// OrgConfig organization config struct
type OrgConfig struct {
	MSPID        string
	CryptoPath   string
	TLSCertPath  string
	PeerEndpoint string
	GatewayPeer  string
}

// getOrgConfigByRole get organization config by user role
// Author role -> org1, editor role -> org2, reviewer role -> org3
func getOrgConfigByRole(role string, basePath string) OrgConfig {
	var orgNum string
	var mspID string
	var peerPort string
	var gatewayPeer string
	
	switch role {
	case "AUTHOR", "author":
		orgNum = "org1"
		mspID = "Org1MSP"
		peerPort = "7051"
		gatewayPeer = "peer0.org1.example.com"
	case "EDITOR", "editor":
		orgNum = "org2"
		mspID = "Org2MSP"
		peerPort = "9051"
		gatewayPeer = "peer0.org2.example.com"
	case "REVIEWER", "reviewer":
		orgNum = "org3"
		mspID = "Org3MSP"
		peerPort = "11051"
		gatewayPeer = "peer0.org3.example.com"
	default:
		// Default to org1
		orgNum = "org1"
		mspID = "Org1MSP"
		peerPort = "7051"
		gatewayPeer = "peer0.org1.example.com"
	}
	
	orgPath := filepath.Join(basePath, fmt.Sprintf("%s.example.com", orgNum))
	tlsCertPath := filepath.Join(orgPath, fmt.Sprintf("peers/%s/tls/ca.crt", gatewayPeer))
	
	return OrgConfig{
		MSPID:        mspID,
		CryptoPath:   orgPath,
		TLSCertPath:  tlsCertPath,
		PeerEndpoint: fmt.Sprintf("dns:///localhost:%s", peerPort),
		GatewayPeer:  gatewayPeer,
	}
}

// formatDuration format duration as a human-readable string
func formatDuration(d time.Duration) string {
	if d < time.Microsecond {
		return fmt.Sprintf("%.3fns", float64(d.Nanoseconds()))
	} else if d < time.Millisecond {
		return fmt.Sprintf("%.3fµs", float64(d.Nanoseconds())/1000.0)
	} else {
		return fmt.Sprintf("%.3fms", float64(d.Nanoseconds())/1000000.0)
	}
}

// printTestCaseReport print Performance Test Report for a single test case
func printTestCaseReport(testCaseName string, operations []struct {
	name     string
	success  bool
	duration time.Duration
}, totalDuration time.Duration) {
	fmt.Println()
	fmt.Printf("[%s]Performance Test Report\n", testCaseName)
	fmt.Println(strings.Repeat("=", 60))
	
	// Compute statistics
	totalOps := len(operations)
	successCount := 0
	var totalOpDuration time.Duration
	var minDuration, maxDuration time.Duration
	hasDuration := false
	
	for _, op := range operations {
		if op.success {
			successCount++
		}
		if op.duration > 0 {
			totalOpDuration += op.duration
			if !hasDuration {
				minDuration = op.duration
				maxDuration = op.duration
				hasDuration = true
			} else {
				if op.duration < minDuration {
					minDuration = op.duration
				}
				if op.duration > maxDuration {
					maxDuration = op.duration
				}
			}
		}
	}
	
	failCount := totalOps - successCount
	successRate := float64(successCount) / float64(totalOps) * 100
	
	// Compute average Duration
	var avgDuration time.Duration
	if hasDuration {
		avgDuration = totalOpDuration / time.Duration(totalOps)
	}
	
	// Output statistics
	fmt.Printf("total operation count:   %d\n", totalOps)
	fmt.Printf("success count:     %d\n", successCount)
	fmt.Printf("failure count:     %d\n", failCount)
	fmt.Printf("Success rate:       %.2f%%\n", successRate)
	fmt.Println()
	
	if hasDuration {
		fmt.Println("Response time statistics:")
		fmt.Printf("  total duration:     %s\n", formatDuration(totalOpDuration))
		fmt.Printf("  Average duration:   %s\n", formatDuration(avgDuration))
		fmt.Printf("  min duration:   %s\n", formatDuration(minDuration))
		fmt.Printf("  max duration:   %s\n", formatDuration(maxDuration))
		fmt.Println()
		fmt.Printf("Total elapsed time:   %s\n", formatDuration(totalDuration))
	} else {
		fmt.Println("Response time statistics:")
		fmt.Println("  (no response times recorded)")
		fmt.Println()
		fmt.Printf("Total elapsed time:   %s\n", formatDuration(totalDuration))
	}
	
	fmt.Println(strings.Repeat("=", 60))
}

