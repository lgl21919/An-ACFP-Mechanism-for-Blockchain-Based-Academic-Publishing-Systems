//go:build pre_demo

package main

import (
	"crypto/rand"
	"fmt"
	"log"
	"time"

	"github.com/tap-thesis/privacy-protection-data/pkg/crypto"
	"os"
)

// BasicUsageExample basic usage example
func BasicUsageExample() {
	fmt.Println("=== Proxy Re-Encryption Basic Usage Example ===")

	// 1. Create proxy re-encryption system
	pre := crypto.NewProxyReEncryption(nil)
	fmt.Println("✓ Proxy re-encryption system created successfully")

	// 2. Import User1@org1.example.com key pair
	fmt.Println("\n--- Import user key pairs ---")
	
	// User1@org1.example.com (data owner)
	certPEM, err := os.ReadFile("../fabric-samples/test-network/organizations/peerOrganizations/org1.example.com/users/User1@org1.example.com/msp/signcerts/cert.pem")
	if err != nil {
		log.Fatalf("Failed to read User1 certificate: %v", err)
	}
	
	keyPEM, err := os.ReadFile("../fabric-samples/test-network/organizations/peerOrganizations/org1.example.com/users/User1@org1.example.com/msp/keystore/50a64a07697b2576ad8be28b307921995b82c93f84ed2f14ffd89461fe33eaeb_sk")
	if err != nil {
		log.Fatalf("Failed to read User1 private key: %v", err)
	}
	
	err = pre.ImportKeyPairFromPEM("User1@org1.example.com", certPEM, keyPEM)
	if err != nil {
		log.Fatalf("Failed to import User1 key pair: %v", err)
	}
	
	// Get imported public key
	alicePub, err := pre.GetPublicKey("User1@org1.example.com")
	if err != nil {
		log.Fatalf("Failed to get User1 public key: %v", err)
	}
	
	fmt.Printf("✓ User1 key pair imported successfully\n")
	fmt.Printf("  Public key X: %s\n", alicePub.X.String()[:20]+"...")
	fmt.Printf("  Public key Y: %s\n", alicePub.Y.String()[:20]+"...")

	// Bob (data recipient)
	_, _, err = pre.GenerateKeyPair("bob")
	if err != nil {
		log.Fatalf("Failed to generate Bob key pair: %v", err)
	}
	fmt.Printf("✓ Bob key pair generated successfully\n")

	// 3. Alice encrypts data
	fmt.Println("\n--- Data encryption ---")
	//originalData := []byte("This is Alice's confidential academic paper: Research on Elliptic-Curve-Based Proxy Re-Encryption Algorithms")
	//fmt.Printf("Original data: %s\n", string(originalData))
	// Generate a random AES-256 key (32 bytes)
	originalData := make([]byte, 32)
	_, err = rand.Read(originalData)
	if err != nil {
		log.Fatalf("Failed to generate random AES key: %v", err)
	}
	fmt.Printf("Original AES key: %x\n", originalData)

	ciphertext, err := pre.Encrypt(originalData, "User1@org1.example.com")
	if err != nil {
		log.Fatalf("Encryption failed: %v", err)
	}
	fmt.Printf("✓ Data encrypted successfully, ciphertext level: %d\n", ciphertext.Level)
	fmt.Printf("  Ciphertext size: %d bytes\n", len(ciphertext.C2))

	// 4. Alice verifies she can decrypt
	fmt.Println("\n--- Data owner decryption verification ---")
	decryptedData, err := pre.Decrypt(ciphertext, "User1@org1.example.com")
	if err != nil {
		log.Fatalf("Alice decryption failed: %v", err)
	}
	fmt.Printf("✓ Alice decryption succeeded: %s\n", string(decryptedData))

	// 5. Generate re-encryption key from Alice to Bob
	fmt.Println("\n--- Generate re-encryption key ---")
	reKey, err := pre.GenerateReEncryptionKey("User1@org1.example.com", "bob", 24*time.Hour)
	if err != nil {
		log.Fatalf("Failed to generate re-encryption key: %v", err)
	}
	fmt.Printf("✓ Re-encryption key generated successfully (Alice -> Bob)\n")
	fmt.Printf("  Key ID: %s -> %s\n", reKey.FromID, reKey.ToID)
	fmt.Printf("  Created at: %s\n", reKey.CreatedAt.Format("2006-01-02 15:04:05"))
	fmt.Printf("  Expires at: %s\n", reKey.ExpiresAt.Format("2006-01-02 15:04:05"))

	// 6. Proxy server performs re-encryption
	fmt.Println("\n--- Proxy re-encryption ---")
	reEncryptedCt, err := pre.ReEncrypt(ciphertext, reKey)
	if err != nil {
		log.Fatalf("Re-encryption failed: %v", err)
	}
	fmt.Printf("✓ Re-encryption succeeded, new ciphertext level: %d\n", reEncryptedCt.Level)
	fmt.Printf("  Original sender: %s\n", reEncryptedCt.OriginalFromID)
	fmt.Printf("  Re-encrypted by: %s\n", reEncryptedCt.ReEncryptedBy)

	// 7. Bob decrypts the re-encrypted ciphertext
	fmt.Println("\n--- Target user decryption ---")
	bobDecryptedData, err := pre.Decrypt(reEncryptedCt, "bob")
	if err != nil {
		log.Fatalf("Bob decryption failed: %v", err)
	}
	fmt.Printf("✓ Bob decryption succeeded: %s\n", string(bobDecryptedData))

	// 8. Verify data integrity
	if string(originalData) == string(bobDecryptedData) {
		fmt.Println("✓ Data integrity verification passed")
	} else {
		fmt.Println("✗ Data integrity verification failed")
	}

	fmt.Println("\n=== Basic usage example complete ===")
}

// MultiUserExample multi-user usage example
func MultiUserExample() {
	fmt.Println("\n=== Multi-User Proxy Re-Encryption Example ===")

	pre := crypto.NewProxyReEncryption(nil)

	// Create multiple users
	users := []string{"author", "editor", "reviewer1", "reviewer2", "publisher"}
	fmt.Printf("Creating users: %v\n", users)

	for _, user := range users {
		_, _, err := pre.GenerateKeyPair(user)
		if err != nil {
			log.Fatalf("Failed to generate %s key pair: %v", user, err)
		}
		fmt.Printf("✓ %s key pair generated successfully\n", user)
	}

	// Author encrypts paper
	paperContent := []byte("Research on Privacy-Preserving Proxy Re-Encryption in Blockchain Environments - an academic paper on applying proxy re-encryption in blockchain.")
	fmt.Printf("\nPaper content: %s\n", string(paperContent))

	authorCiphertext, err := pre.Encrypt(paperContent, "author")
	if err != nil {
		log.Fatalf("Author encryption failed: %v", err)
	}
	fmt.Println("✓ Author encrypted paper successfully")

	// Generate re-encryption keys for different roles
	recipients := map[string]time.Duration{
		"editor":    7 * 24 * time.Hour,  // Editor 7-day access
		"reviewer1": 14 * 24 * time.Hour, // Reviewer 14-day access
		"reviewer2": 14 * 24 * time.Hour, // Reviewer 14-day access
		"publisher": 365 * 24 * time.Hour, // Publisher 1-year access
	}

	fmt.Println("\n--- Generate multiple re-encryption keys ---")
	reKeys := make(map[string]*crypto.ReEncryptionKey)
	for recipient, expiration := range recipients {
		reKey, err := pre.GenerateReEncryptionKey("author", recipient, expiration)
		if err != nil {
			log.Fatalf("Failed to generate re-encryption key (author -> %s): %v", recipient, err)
		}
		reKeys[recipient] = reKey
		fmt.Printf("✓ Re-encryption key generated successfully (author -> %s), validity: %v\n", recipient, expiration)
	}

	// Perform re-encryption and decryption for each recipient
	fmt.Println("\n--- Multi-user access test ---")
	for recipient := range recipients {
		// Re-encrypt
		reEncryptedCt, err := pre.ReEncrypt(authorCiphertext, reKeys[recipient])
		if err != nil {
			log.Fatalf("%s re-encryption failed: %v", recipient, err)
		}

		// Decrypt
		decryptedData, err := pre.Decrypt(reEncryptedCt, recipient)
		if err != nil {
			log.Fatalf("%s decryption failed: %v", recipient, err)
		}

		fmt.Printf("✓ %s successfully accessed paper content\n", recipient)
		
		// Verify content
		if string(paperContent) == string(decryptedData) {
			fmt.Printf("  - Content verification passed\n")
		} else {
			fmt.Printf("  - Content verification failed\n")
		}
	}

	fmt.Println("\n=== Multi-user example complete ===")
}

// SecurityExample security features example
func SecurityExample() {
	fmt.Println("\n=== Security Features Demo ===")

	pre := crypto.NewProxyReEncryption(nil)

	// Generate user key pairs
	pre.GenerateKeyPair("User1@org1.example.com")
	pre.GenerateKeyPair("bob")
	pre.GenerateKeyPair("charlie")

	testData := []byte("confidential data")

	// 1. Ciphertext integrity protection
	fmt.Println("\n--- Ciphertext integrity protection test ---")
	ciphertext, _ := pre.Encrypt(testData, "User1@org1.example.com")
	
	// Save original MAC
	originalMAC := make([]byte, len(ciphertext.MAC))
	copy(originalMAC, ciphertext.MAC)
	
	// Tamper with MAC
	ciphertext.MAC[0] ^= 0xFF
	
	// Try decrypting tampered ciphertext
	_, err := pre.Decrypt(ciphertext, "User1@org1.example.com")
	if err != nil {
		fmt.Printf("✓ Ciphertext integrity check OK, tampering detected: %v\n", err)
	} else {
		fmt.Printf("✗ Ciphertext integrity check FAIL, tampering not detected\n")
	}
	
	// Restore correct MAC
	copy(ciphertext.MAC, originalMAC)

	// 2. Re-encryption key integrity protection test
	fmt.Println("\n--- Re-encryption key integrity protection test ---")
	reKey, _ := pre.GenerateReEncryptionKey("User1@org1.example.com", "bob", time.Hour)
	
	// Tamper with re-encryption key MAC
	originalReKeyMAC := make([]byte, len(reKey.MAC))
	copy(originalReKeyMAC, reKey.MAC)
	reKey.MAC[0] ^= 0xFF
	
	// Try using tampered re-encryption key
	_, err = pre.ReEncrypt(ciphertext, reKey)
	if err != nil {
		fmt.Printf("✓ Re-encryption key integrity check OK, tampering detected: %v\n", err)
	} else {
		fmt.Printf("✗ Re-encryption key integrity check FAIL, tampering not detected\n")
	}

	// 3. Access control test
	fmt.Println("\n--- Access control test ---")
	
	// Charlie tries to decrypt Alice ciphertext (no re-encryption key)
	_, err = pre.Decrypt(ciphertext, "charlie")
	if err != nil {
		fmt.Printf("✓ Access control OK, Charlie cannot decrypt Alice ciphertext: %v\n", err)
	} else {
		fmt.Printf("✗ Access control FAIL, Charlie can decrypt Alice ciphertext\n")
	}

	// 4. Key expiration test
	fmt.Println("\n--- Key expiration test ---")
	
	// Generate a re-encryption key with very short expiration
	shortReKey, _ := pre.GenerateReEncryptionKey("User1@org1.example.com", "bob", 100*time.Millisecond)
	
	// Wait for key expiration
	time.Sleep(200 * time.Millisecond)
	
	// Try using expired re-encryption key
	_, err = pre.ReEncrypt(ciphertext, shortReKey)
	if err != nil {
		fmt.Printf("✓ Key expiration check OK, expired key rejected: %v\n", err)
	} else {
		fmt.Printf("✗ Key expiration check FAIL, expired key still usable\n")
	}

	fmt.Println("\n=== Security features demo complete ===")
}

// PerformanceExample Performance test example
func PerformanceExample() {
	fmt.Println("\n=== Performance test example ===")

	pre := crypto.NewProxyReEncryption(nil)
	pre.GenerateKeyPair("alice")
	pre.GenerateKeyPair("bob")

	testData := []byte("performance test data - a data block for encryption/decryption performance testing")
	testCount := 100

	// Encryption performance test
	fmt.Printf("\n--- Encryption performance test (%d times) ---\n", testCount)
	start := time.Now()
	var lastCiphertext *crypto.Ciphertext
	
	for i := 0; i < testCount; i++ {
		ct, err := pre.Encrypt(testData, "alice")
		if err != nil {
			log.Fatalf("Encryption failed: %v", err)
		}
		lastCiphertext = ct
	}
	
	encryptDuration := time.Since(start)
	fmt.Printf("✓ Encryption performance: %dencryptions took %v\n", testCount, encryptDuration)
	fmt.Printf("  average per encryption: %v\n", encryptDuration/time.Duration(testCount))
	fmt.Printf("  Encryption throughput: %.2f ops/sec\n", float64(testCount)/encryptDuration.Seconds())

	// Decryption performance test
	fmt.Printf("\n--- Decryption performance test (%d times) ---\n", testCount)
	start = time.Now()
	
	for i := 0; i < testCount; i++ {
		_, err := pre.Decrypt(lastCiphertext, "alice")
		if err != nil {
			log.Fatalf("Decryption failed: %v", err)
		}
	}
	
	decryptDuration := time.Since(start)
	fmt.Printf("✓ Decryption performance: %ddecryptions took %v\n", testCount, decryptDuration)
	fmt.Printf("  average per decryption: %v\n", decryptDuration/time.Duration(testCount))
	fmt.Printf("  Decryption throughput: %.2f ops/sec\n", float64(testCount)/decryptDuration.Seconds())

	// Re-encryption performance test
	reKey, _ := pre.GenerateReEncryptionKey("alice", "bob", time.Hour)
	
	fmt.Printf("\n--- Re-encryption performance test (%d times) ---\n", testCount)
	start = time.Now()
	
	for i := 0; i < testCount; i++ {
		_, err := pre.ReEncrypt(lastCiphertext, reKey)
		if err != nil {
			log.Fatalf("Re-encryption failed: %v", err)
		}
	}
	
	reEncryptDuration := time.Since(start)
	fmt.Printf("✓ Re-encryption performance: %dre-encryptions took %v\n", testCount, reEncryptDuration)
	fmt.Printf("  average per re-encryption: %v\n", reEncryptDuration/time.Duration(testCount))
	fmt.Printf("  Re-encryption throughput: %.2f ops/sec\n", float64(testCount)/reEncryptDuration.Seconds())

	fmt.Println("\n=== Performance test complete ===")
}

func main() {
	pre := crypto.NewProxyReEncryption(nil)

	// Optional: import Fabric CA user private key (private key only)
	keyPEM, err := os.ReadFile(`../fabric-samples/test-network/organizations/peerOrganizations/org1.example.com/users/User1@org1.example.com/msp/keystore/50a64a07697b2576ad8be28b307921995b82c93f84ed2f14ffd89461fe33eaeb_sk`)
	if err == nil {
		if err := pre.ImportPrivateKeyPEM("User1@org1.example.com", keyPEM); err != nil {
			log.Printf("Failed to import Fabric key: %v (continuing with generated key)", err)
		} else {
			fmt.Println("✓ Fabric user key imported OK")
		}
	} else {
		log.Printf("Unable to read Fabric key file: %v (will use generated key)", err)
	}

	fmt.Println("\n🚀 Proxy re-encryption system usage examples")
	fmt.Println("========================================")

	// Demonstrate key storage and printing
	KeyStorageExample(pre)

	// Run various examples
	BasicUsageExample()
	MultiUserExample()
	SecurityExample()
	PerformanceExample()

	fmt.Println("\n🎉 All examples completed！")
	fmt.Println("========================================")
}

// KeyStorageExample key storage and printing example
func KeyStorageExample(pre *crypto.ProxyReEncryption) {
	fmt.Println("\n=== Key Storage and Printing Example ===")
	
	// 1. Generate some test user key pairs
	fmt.Println("\n--- Generate user key pairs ---")
	users := []string{"alice", "bob", "charlie"}
	for _, user := range users {
		_, _, err := pre.GenerateKeyPair(user)
		if err != nil {
			log.Printf("Failed to generate %s key pair: %v", user, err)
			continue
		}
		fmt.Printf("✓ %s key pair generated successfully\n", user)
	}
	
	// 2. List all users
	fmt.Println("\n--- Registered user list ---")
	allUsers := pre.ListAllUsers()
	fmt.Printf("Registered user count: %d\n", len(allUsers))
	for _, userID := range allUsers {
		fmt.Printf("  - %s\n", userID)
	}
	
	// 3. Print key info for each user
	fmt.Println("\n--- User key details ---")
	for _, userID := range allUsers {
		if err := pre.PrintKeyInfo(userID); err != nil {
			log.Printf("Failed to print %s key info: %v", userID, err)
		}
	}
	
	// 4. Demonstrate how to get and use keys
	fmt.Println("\n--- Key usage example ---")
	
	// Get public key for encryption
	alicePubKey, err := pre.GetPublicKey("alice")
	if err != nil {
		log.Printf("Failed to get alice public key: %v", err)
	} else {
		fmt.Printf("✓ Got alice public key OK\n")
		fmt.Printf("  Public key X (first 20 chars): %s...\n", alicePubKey.X.String()[:20])
		fmt.Printf("  Public key Y (first 20 chars): %s...\n", alicePubKey.Y.String()[:20])
	}
	
	// Get private key for decryption (note: should not expose private keys in production)
	alicePrivKey, err := pre.GetPrivateKey("alice")
	if err != nil {
		log.Printf("Failed to get alice private key: %v", err)
	} else {
		fmt.Printf("✓ Got alice private key OK\n")
		fmt.Printf("  Private key D (first 20 chars): %s...\n", alicePrivKey.D.String()[:20])
		fmt.Printf("  Warning: do not directly access or print private keys in production!\n")
	}
	
	// 5. Demonstrate key use in encryption/decryption
	fmt.Println("\n--- Key usage flow in encryption/decryption ---")
	testData := []byte("test data")
	
	// Encrypt: use alice public key
	fmt.Println("1. Encryption process:")
	fmt.Println("   - System gets alice public key from publicKeys[\"alice\"]")
	fmt.Println("   - Compute shared key with public key: sharedKey = pubKey^k")
	fmt.Println("   - Derive AES key and encrypt data")
	ciphertext, err := pre.Encrypt(testData, "alice")
	if err != nil {
		log.Printf("Encryption failed: %v", err)
	} else {
		fmt.Printf("   ✓ Encryption OK, used alice public key\n")
	}
	
	// Decrypt: use alice private key
	fmt.Println("\n2. Decryption process:")
	fmt.Println("   - System gets alice private key from privateKeys[\"alice\"]")
	fmt.Println("   - Compute shared key with private key: sharedKey = C1^privateKey")
	fmt.Println("   - Derive AES key and decrypt data")
	decryptedData, err := pre.Decrypt(ciphertext, "alice")
	if err != nil {
		log.Printf("Decryption failed: %v", err)
	} else {
		fmt.Printf("   ✓ Decryption OK, used alice private key\n")
		fmt.Printf("   Original data: %s\n", string(testData))
		fmt.Printf("   Decrypted data: %s\n", string(decryptedData))
	}
	
	// 6. Demonstrate key use in re-encryption
	fmt.Println("\n3. Re-encryption process:")
	fmt.Println("   - System gets alice private key from privateKeys[\"alice\"]")
	fmt.Println("   - System gets bob private key from privateKeys[\"bob\"]")
	fmt.Println("   - Compute re-encryption key: alpha = d_alice * d_bob^(-1) mod n")
	reKey, err := pre.GenerateReEncryptionKey("alice", "bob", time.Hour)
	if err != nil {
		log.Printf("Failed to generate re-encryption key: %v", err)
	} else {
		fmt.Printf("   ✓ Re-encryption key generated successfully, used alice and bob private keys\n")
		fmt.Printf("   Alpha value (first 20 chars): %s...\n", reKey.Alpha.String()[:20])
	}
	
	fmt.Println("\n=== Key storage and printing example complete ===")
}