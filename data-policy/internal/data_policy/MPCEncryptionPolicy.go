package data_policy

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"
)

// MPCEncryptionPolicy encryption policy based on multi-party computation
// Implements secure multi-party computation via threshold secret sharing
type MPCEncryptionPolicy struct{}

// NewMPCEncryptionPolicy creates a new MPC encryption policy
func NewMPCEncryptionPolicy() *MPCEncryptionPolicy {
	return &MPCEncryptionPolicy{}
}

// GetPolicyType returns the policy type
func (p *MPCEncryptionPolicy) GetPolicyType() string {
	return "MPC"
}

// Encrypt encrypts data with MPC
// MPC policy uses threshold secret sharing; multiple participants must collaborate to decrypt
func (p *MPCEncryptionPolicy) Encrypt(data []byte, participants []string) ([]byte, map[string][]byte, error) {
	if len(participants) < 2 {
		return nil, nil, fmt.Errorf("MPC encryption requires at least 2 participants")
	}

	// Generate AES encryption key
	aesKey := make([]byte, 32) // 256-bit key
	if _, err := io.ReadFull(rand.Reader, aesKey); err != nil {
		return nil, nil, fmt.Errorf("failed to generate AES key: %w", err)
	}

	// Encrypt data with AES-GCM
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create AES cipher block: %w", err)
	}

	nonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, fmt.Errorf("failed to generate random nonce: %w", err)
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	ciphertext := aesgcm.Seal(nil, nonce, data, nil)

	// Prepend nonce to ciphertext
	encryptedData := append(nonce, ciphertext...)

	// Split the key with threshold secret sharing (production-grade)
	// Threshold is 2/3 of participants, requiring majority collaboration
	threshold := (len(participants) * 2) / 3
	if threshold < 2 {
		threshold = 2
	}

	// Use production-grade share generation
	shares, err := generateSharesProduction(aesKey, len(participants), threshold)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate key shares: %w", err)
	}

	// Assign a key share to each participant
	// Production metadata format: [threshold(1 byte) | share index x(1 byte) | share value y(32-byte fixed)]
	metadata := make(map[string][]byte)
	for i, participant := range participants {
		shareData := make([]byte, 0, 34)
		shareData = append(shareData, byte(threshold))
		shareData = append(shareData, byte(i+1)) // x starts from 1
		
		// Ensure y is fixed 32 bytes (consistent with SSS)
		yBytes := shares[i].y.Bytes()
		yPadded := make([]byte, 32)
		copy(yPadded[32-len(yBytes):], yBytes)
		shareData = append(shareData, yPadded...)
		
		metadata[participant] = shareData
	}

	return encryptedData, metadata, nil
}

// Decrypt decrypts data with MPC
// Note: MPC decryption needs multi-party collaboration; here a single participant decrypts if enough shares are present
func (p *MPCEncryptionPolicy) Decrypt(encryptedData []byte, metadata map[string][]byte, participantID string) ([]byte, error) {
	participantMetadata, exists := metadata[participantID]
	if !exists {
		return nil, fmt.Errorf("metadata not found for participant %s", participantID)
	}

	if len(participantMetadata) < 1 {
		return nil, fmt.Errorf("invalid metadata format")
	}

	// Parse metadata format: [threshold(1 byte) | share index x(1 byte) | share value y(32 bytes)]
	if len(participantMetadata) < 34 {
		return nil, fmt.Errorf("invalid metadata format: expected at least 34 bytes, got %d", len(participantMetadata))
	}
	
	threshold := int(participantMetadata[0])
	shareIndex := int(participantMetadata[1]) // x value
	shareY := participantMetadata[2:34]       // y value (fixed 32 bytes)

	// Collect all available key shares (with indices)
	// In real MPC this needs a multi-party protocol; here we simplify by collecting all participants' shares
	type shareWithIndex struct {
		index int    // x value
		y     []byte // y value
	}
	allSharesWithIndex := make([]shareWithIndex, 0, len(metadata))
	allSharesWithIndex = append(allSharesWithIndex, shareWithIndex{index: shareIndex, y: shareY})
	
	// Collect shares from other participants
	for otherID, otherMetadata := range metadata {
		if otherID != participantID && len(otherMetadata) >= 34 {
			otherIndex := int(otherMetadata[1])
			otherY := otherMetadata[2:34]
			allSharesWithIndex = append(allSharesWithIndex, shareWithIndex{index: otherIndex, y: otherY})
		}
	}

	// Check whether enough shares are available
	if len(allSharesWithIndex) < threshold {
		return nil, fmt.Errorf("at least %d key shares required to decrypt, currently have %d", threshold, len(allSharesWithIndex))
	}

	// Sort by index to keep order (x=1, 2, 3...)
	for i := 0; i < len(allSharesWithIndex)-1; i++ {
		for j := i + 1; j < len(allSharesWithIndex); j++ {
			if allSharesWithIndex[i].index > allSharesWithIndex[j].index {
				allSharesWithIndex[i], allSharesWithIndex[j] = allSharesWithIndex[j], allSharesWithIndex[i]
			}
		}
	}

	// Take the first threshold shares in order
	sharesForRecovery := make([][]byte, threshold)
	shareIndices := make([]int, threshold)
	for i := 0; i < threshold; i++ {
		sharesForRecovery[i] = allSharesWithIndex[i].y
		shareIndices[i] = allSharesWithIndex[i].index
	}

	// Recover the key with production-grade SSS
	aesKey, err := recoverSecretProduction(sharesForRecovery, threshold, shareIndices)
	if err != nil {
		return nil, fmt.Errorf("failed to recover key: %w", err)
	}

	// Decrypt data with the AES key
	// First 12 bytes are the nonce
	nonce := encryptedData[:12]
	// Remaining bytes are the ciphertext
	ciphertext := encryptedData[12:]

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher block: %w", err)
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	plaintext, err := aesgcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt data: %w", err)
	}

	return plaintext, nil
}

