package main

import (
	"bytes"
	"fmt"
	"log"
	"testing"
	"time"

	"github.com/tap-thesis/privacy-protection-data/pkg/crypto"
)

// TestBasicProxyReEncryption basic proxy re-encryption test
func TestBasicProxyReEncryption(t *testing.T) {
	fmt.Println("=== Basic Proxy Re-Encryption Test ===")

	// Create proxy re-encryption system
	pre := crypto.NewProxyReEncryption(nil)

	// Generate user key pairs
	_, _, err := pre.GenerateKeyPair("alice")
	if err != nil {
		t.Fatalf("Failed to generate Alice key pair: %v", err)
	}
	fmt.Printf("✓ Alice key pair generated successfully\n")

	_, _, err = pre.GenerateKeyPair("bob")
	if err != nil {
		t.Fatalf("Failed to generate Bob key pair: %v", err)
	}
	fmt.Printf("✓ Bob key pair generated successfully\n")

	// Test data
	originalData := []byte("This is confidential academic paper content that needs secure transmission via proxy re-encryption.")
	fmt.Printf("Original data: %s\n", string(originalData))

	// Alice encrypts data
	ciphertext, err := pre.Encrypt(originalData, "alice")
	if err != nil {
		t.Fatalf("Alice encryption failed: %v", err)
	}
	fmt.Printf("✓ Alice encryption succeeded, ciphertext level: %d\n", ciphertext.Level)

	// Alice direct decryption verification
	decryptedData, err := pre.Decrypt(ciphertext, "alice")
	if err != nil {
		t.Fatalf("Alice decryption failed: %v", err)
	}
	if !bytes.Equal(originalData, decryptedData) {
		t.Fatalf("Alice decryption result mismatch")
	}
	fmt.Printf("✓ Alice direct decryption verified successfully\n")

	// Generate re-encryption key from Alice to Bob
	reKey, err := pre.GenerateReEncryptionKey("alice", "bob", 24*time.Hour)
	if err != nil {
		t.Fatalf("Failed to generate re-encryption key: %v", err)
	}
	fmt.Printf("✓ Re-encryption key generated successfully (Alice -> Bob)\n")

	// Perform re-encryption
	reEncryptedCt, err := pre.ReEncrypt(ciphertext, reKey)
	if err != nil {
		t.Fatalf("Re-encryption failed: %v", err)
	}
	fmt.Printf("✓ Re-encryption succeeded, new ciphertext level: %d\n", reEncryptedCt.Level)

	// Bob decrypts the re-encrypted ciphertext
	bobDecryptedData, err := pre.Decrypt(reEncryptedCt, "bob")
	if err != nil {
		t.Fatalf("Bob failed to decrypt re-encrypted ciphertext: %v", err)
	}
	if !bytes.Equal(originalData, bobDecryptedData) {
		t.Fatalf("Bob decryption result mismatch")
	}
	fmt.Printf("✓ Bob successfully decrypted re-encrypted ciphertext\n")
    fmt.Printf("Decryption result: %s\n", string(bobDecryptedData))

    fmt.Println("=== Basic proxy re-encryption test complete ===")
}

// TestMultiUserProxyReEncryption multi-user proxy re-encryption test
func TestMultiUserProxyReEncryption(t *testing.T) {
	fmt.Println("=== Multi-User Proxy Re-Encryption Test ===")

	pre := crypto.NewProxyReEncryption(nil)

	// Generate key pairs for multiple users
	users := []string{"author", "editor", "reviewer1", "reviewer2", "publisher"}
	for _, user := range users {
		_, _, err := pre.GenerateKeyPair(user)
		if err != nil {
			t.Fatalf("Failed to generate %s key pair: %v", user, err)
		}
		fmt.Printf("✓ %s key pair generated successfully\n", user)
	}

	// Author encrypts paper
	paperContent := []byte("This is an academic paper on blockchain privacy protection featuring an innovative proxy re-encryption algorithm.")
	authorCiphertext, err := pre.Encrypt(paperContent, "author")
	if err != nil {
		t.Fatalf("Author encryption failed: %v", err)
	}
	fmt.Printf("✓ Author encrypted paper successfully\n")

	// Generate multiple re-encryption keys
	recipients := []string{"editor", "reviewer1", "reviewer2"}
	reKeys := make(map[string]*crypto.ReEncryptionKey)

	for _, recipient := range recipients {
		reKey, err := pre.GenerateReEncryptionKey("author", recipient, 7*24*time.Hour)
		if err != nil {
			t.Fatalf("Failed to generate re-encryption key (author -> %s): %v", recipient, err)
		}
		reKeys[recipient] = reKey
		fmt.Printf("✓ Re-encryption key generated successfully (author -> %s)\n", recipient)
	}

	// Perform re-encryption and decryption for each recipient
	for _, recipient := range recipients {
		// Re-encrypt
		reEncryptedCt, err := pre.ReEncrypt(authorCiphertext, reKeys[recipient])
		if err != nil {
			t.Fatalf("%s re-encryption failed: %v", recipient, err)
		}

		// Decrypt
		decryptedData, err := pre.Decrypt(reEncryptedCt, recipient)
		if err != nil {
			t.Fatalf("%s decryption failed: %v", recipient, err)
		}

		if !bytes.Equal(paperContent, decryptedData) {
			t.Fatalf("%s decryption result mismatch", recipient)
		}
		fmt.Printf("✓ %s successfully decrypted paper\n", recipient)
	}

	fmt.Println("=== Multi-user proxy re-encryption test complete ===")
}

// TestKeyExpiration key expiration test
func TestKeyExpiration(t *testing.T) {
	fmt.Println("=== Key Expiration Test ===")

	// Create config with key expiration enabled
	config := &crypto.Config{
		DefaultKeyExpiration:   365 * 24 * time.Hour,
		DefaultReKeyExpiration: 30 * 24 * time.Hour,
		HMACSecret:            []byte("TEST_HMAC_SECRET"),
		EnableKeyExpiration:   true,
	}
	pre := crypto.NewProxyReEncryption(config)

	// Generate user key pairs
	_, _, err := pre.GenerateKeyPair("alice")
	if err != nil {
		t.Fatalf("Failed to generate Alice key pair: %v", err)
	}

	_, _, err = pre.GenerateKeyPair("bob")
	if err != nil {
		t.Fatalf("Failed to generate Bob key pair: %v", err)
	}

	// Generate a re-encryption key with a very short expiration
	shortExpiration := 100 * time.Millisecond
	reKey, err := pre.GenerateReEncryptionKey("alice", "bob", shortExpiration)
	if err != nil {
		t.Fatalf("Failed to generate re-encryption key: %v", err)
	}
	fmt.Printf("✓ Short-lived re-encryption key generated successfully, expiration: %v\n", shortExpiration)

	// Wait for key to expire
	time.Sleep(200 * time.Millisecond)

	// Try using the expired re-encryption key
	testData := []byte("test data")
	ciphertext, err := pre.Encrypt(testData, "alice")
	if err != nil {
		t.Fatalf("Encryption failed: %v", err)
	}

	_, err = pre.ReEncrypt(ciphertext, reKey)
	if err == nil {
		t.Fatalf("Expected re-encryption to fail (key expired), but it succeeded")
	}
	fmt.Printf("✓ Expired key re-encryption correctly failed: %v\n", err)

	// Test key cleanup
	cleaned := pre.CleanupExpiredKeys()
	fmt.Printf("✓ Number of expired keys cleaned: %d\n", cleaned)

	fmt.Println("=== Key expiration test complete ===")
}

// TestSecurityFeatures security features test
func TestSecurityFeatures(t *testing.T) {
	fmt.Println("=== Security Features Test ===")

	pre := crypto.NewProxyReEncryption(nil)

	// Generate user key pairs
	_, _, err := pre.GenerateKeyPair("alice")
	if err != nil {
		t.Fatalf("Failed to generate Alice key pair: %v", err)
	}

	_, _, err = pre.GenerateKeyPair("bob")
	if err != nil {
		t.Fatalf("Failed to generate Bob key pair: %v", err)
	}

	// Test data
	testData := []byte("confidential data")
	
	// Encrypt
	ciphertext, err := pre.Encrypt(testData, "alice")
	if err != nil {
		t.Fatalf("Encryption failed: %v", err)
	}

	// Test ciphertext integrity verification
	originalMAC := make([]byte, len(ciphertext.MAC))
	copy(originalMAC, ciphertext.MAC)
	
	// Tamper with ciphertext MAC
	ciphertext.MAC[0] ^= 0xFF
	
	// Try decrypting tampered ciphertext
	_, err = pre.Decrypt(ciphertext, "alice")
	if err == nil {
		t.Fatalf("Expected decryption to fail (MAC tampered), but it succeeded")
	}
	fmt.Printf("✓ Ciphertext integrity check correctly failed: %v\n", err)

	// Restore correct MAC
	copy(ciphertext.MAC, originalMAC)

	// Verify normal decryption
	decryptedData, err := pre.Decrypt(ciphertext, "alice")
	if err != nil {
		t.Fatalf("Normal decryption failed: %v", err)
	}
	if !bytes.Equal(testData, decryptedData) {
		t.Fatalf("Decryption result mismatch")
	}
	fmt.Printf("✓ Decryption succeeded after restoring MAC\n")

	fmt.Println("=== Security features test complete ===")
}

// TestErrorHandling error handling test
func TestErrorHandling(t *testing.T) {
	fmt.Println("=== Error Handling Test ===")

	pre := crypto.NewProxyReEncryption(nil)

	// Test encryption for nonexistent user
	_, err := pre.Encrypt([]byte("test"), "nonexistent")
	if err == nil {
		t.Fatalf("Expected encryption to fail (user nonexistent), but it succeeded")
	}
	fmt.Printf("✓ Nonexistent user encryption correctly failed: %v\n", err)

	// Test decryption for nonexistent user
	pre.GenerateKeyPair("alice")
	ciphertext, _ := pre.Encrypt([]byte("test"), "alice")
	
	_, err = pre.Decrypt(ciphertext, "nonexistent")
	if err == nil {
		t.Fatalf("Expected decryption to fail (user nonexistent), but it succeeded")
	}
	fmt.Printf("✓ Nonexistent user decryption correctly failed: %v\n", err)

	// Test generating re-encryption key when user does not exist
	_, err = pre.GenerateReEncryptionKey("nonexistent", "alice", time.Hour)
	if err == nil {
		t.Fatalf("Expected re-encryption key generation to fail (source user nonexistent), but it succeeded")
	}
	fmt.Printf("✓ Re-encryption key generation correctly failed when source user nonexistent: %v\n", err)

	_, err = pre.GenerateReEncryptionKey("alice", "nonexistent", time.Hour)
	if err == nil {
		t.Fatalf("Expected re-encryption key generation to fail (target user nonexistent), but it succeeded")
	}
	fmt.Printf("✓ Re-encryption key generation correctly failed when target user nonexistent: %v\n", err)

	fmt.Println("=== Error handling test complete ===")
}

// TestPerformance performance test
func TestPerformance(t *testing.T) {
	fmt.Println("=== Performance Test ===")

	pre := crypto.NewProxyReEncryption(nil)

	// Generate user key pairs
	pre.GenerateKeyPair("alice")
	pre.GenerateKeyPair("bob")

	// Test data
	testData := []byte("This is a data block for performance testing, containing some text content for encryption/decryption performance testing.")

	// Test encryption performance
	encryptCount := 100
	start := time.Now()
	var ciphertext *crypto.Ciphertext
	var err error

	for i := 0; i < encryptCount; i++ {
		ciphertext, err = pre.Encrypt(testData, "alice")
		if err != nil {
			t.Fatalf("Encryption failed: %v", err)
		}
	}
	encryptDuration := time.Since(start)
	fmt.Printf("✓ Encryption performance: %d encryptions took %v, average %v each\n", 
		encryptCount, encryptDuration, encryptDuration/time.Duration(encryptCount))

	// Test decryption performance
	decryptCount := 100
	start = time.Now()

	for i := 0; i < decryptCount; i++ {
		_, err = pre.Decrypt(ciphertext, "alice")
		if err != nil {
			t.Fatalf("Decryption failed: %v", err)
		}
	}
	decryptDuration := time.Since(start)
	fmt.Printf("✓ Decryption performance: %d decryptions took %v, average %v each\n", 
		decryptCount, decryptDuration, decryptDuration/time.Duration(decryptCount))

	// Test re-encryption performance
	reKey, err := pre.GenerateReEncryptionKey("alice", "bob", time.Hour)
	if err != nil {
		t.Fatalf("Failed to generate re-encryption key: %v", err)
	}

	reEncryptCount := 100
	start = time.Now()

	for i := 0; i < reEncryptCount; i++ {
		_, err = pre.ReEncrypt(ciphertext, reKey)
		if err != nil {
			t.Fatalf("Re-encryption failed: %v", err)
		}
	}
	reEncryptDuration := time.Since(start)
	fmt.Printf("✓ Re-encryption performance: %d re-encryptions took %v, average %v each\n", 
		reEncryptCount, reEncryptDuration, reEncryptDuration/time.Duration(reEncryptCount))

	fmt.Println("=== Performance test complete ===")
}

// TestConcurrency concurrency test
func TestConcurrency(t *testing.T) {
	fmt.Println("=== Concurrency Test ===")

	pre := crypto.NewProxyReEncryption(nil)

	// Generate user key pairs
	userCount := 10
	for i := 0; i < userCount; i++ {
		userID := fmt.Sprintf("user%d", i)
		_, _, err := pre.GenerateKeyPair(userID)
		if err != nil {
			t.Fatalf("Failed to generate %s key pair: %v", userID, err)
		}
	}

	// Concurrent encryption test
	concurrency := 50
	done := make(chan bool, concurrency)
	errors := make(chan error, concurrency)

	testData := []byte("concurrency test data")

	start := time.Now()
	for i := 0; i < concurrency; i++ {
		go func(id int) {
			userID := fmt.Sprintf("user%d", id%userCount)
			
			// Encrypt
			ciphertext, err := pre.Encrypt(testData, userID)
			if err != nil {
				errors <- fmt.Errorf("goroutine %d encryption failed: %v", id, err)
				return
			}

			// Decrypt
			decryptedData, err := pre.Decrypt(ciphertext, userID)
			if err != nil {
				errors <- fmt.Errorf("goroutine %d decryption failed: %v", id, err)
				return
			}

			if !bytes.Equal(testData, decryptedData) {
				errors <- fmt.Errorf("goroutine %d decryption result mismatch", id)
				return
			}

			done <- true
		}(i)
	}

	// Wait for all goroutines to complete
	completed := 0
	for completed < concurrency {
		select {
		case <-done:
			completed++
		case err := <-errors:
			t.Fatalf("Concurrency test failed: %v", err)
		case <-time.After(30 * time.Second):
			t.Fatalf("Concurrency test timed out")
		}
	}

	duration := time.Since(start)
	fmt.Printf("✓ Concurrency test complete: %d goroutines, took %v\n", concurrency, duration)

	fmt.Println("=== Concurrency test complete ===")
}

// BenchmarkEncryption encryption benchmark
func BenchmarkEncryption(b *testing.B) {
	pre := crypto.NewProxyReEncryption(nil)
	pre.GenerateKeyPair("alice")
	
	testData := []byte("benchmark test data")
	
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := pre.Encrypt(testData, "alice")
		if err != nil {
			b.Fatalf("Encryption failed: %v", err)
		}
	}
}

// BenchmarkDecryption decryption benchmark
func BenchmarkDecryption(b *testing.B) {
	pre := crypto.NewProxyReEncryption(nil)
	pre.GenerateKeyPair("alice")
	
	testData := []byte("benchmark test data")
	ciphertext, _ := pre.Encrypt(testData, "alice")
	
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := pre.Decrypt(ciphertext, "alice")
		if err != nil {
			b.Fatalf("Decryption failed: %v", err)
		}
	}
}

// BenchmarkReEncryption re-encryption benchmark
func BenchmarkReEncryption(b *testing.B) {
	pre := crypto.NewProxyReEncryption(nil)
	pre.GenerateKeyPair("alice")
	pre.GenerateKeyPair("bob")
	
	testData := []byte("benchmark test data")
	ciphertext, _ := pre.Encrypt(testData, "alice")
	reKey, _ := pre.GenerateReEncryptionKey("alice", "bob", time.Hour)
	
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := pre.ReEncrypt(ciphertext, reKey)
		if err != nil {
			b.Fatalf("Re-encryption failed: %v", err)
		}
	}
}

// Main function to run all tests
func RunAllTests() {
	log.Println("Starting full proxy re-encryption system test suite...")
	
	// Test runner logic can be added here
	// In practice, run via the go test command
}
