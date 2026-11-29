package data_policy

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"golang.org/x/crypto/hkdf"
	"io"
	"math/big"
)

// ECDHEncryptionPolicy encryption policy based on ECDH and HKDF
type ECDHEncryptionPolicy struct{
	// Stores participant key pairs for simulation/testing
	participantKeys map[string]*ecdsa.PrivateKey
}

// NewECDHEncryptionPolicy creates a new ECDH encryption policy
func NewECDHEncryptionPolicy() *ECDHEncryptionPolicy {
	return &ECDHEncryptionPolicy{
		participantKeys: make(map[string]*ecdsa.PrivateKey),
	}
}

// GetPolicyType returns the policy type
func (p *ECDHEncryptionPolicy) GetPolicyType() string {
	return "ECDH_HKDF"
}

// Encrypt encrypts data with ECDH and HKDF
func (p *ECDHEncryptionPolicy) Encrypt(data []byte, participants []string) ([]byte, map[string][]byte, error) {
	// Generate ephemeral key pair
	ephemeralKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate ephemeral key pair: %w", err)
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
	
	// Generate key metadata for each participant
	metadata := make(map[string][]byte)
	
	// Ephemeral public key bytes
	ephemeralPubKeyBytes := elliptic.Marshal(elliptic.P256(), ephemeralKey.PublicKey.X, ephemeralKey.PublicKey.Y)
	
	for _, participant := range participants {
		// Generate or fetch a key pair for each participant
		recipientKey, exists := p.participantKeys[participant]
		if !exists {
			// If absent, generate a new key pair for the participant
			recipientKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return nil, nil, fmt.Errorf("failed to generate key for participant: %w", err)
			}
			p.participantKeys[participant] = recipientKey
		}
		
		// Compute shared secret
		x, _ := elliptic.P256().ScalarMult(recipientKey.PublicKey.X, recipientKey.PublicKey.Y, 
			ephemeralKey.D.Bytes())
		
		// Derive encryption key from shared secret via HKDF
		sharedSecret := x.Bytes()
		kdf := hkdf.New(sha256.New, sharedSecret, nil, []byte("ECDH key derivation"))
		
		derivedKey := make([]byte, 32)
		if _, err := io.ReadFull(kdf, derivedKey); err != nil {
			return nil, nil, fmt.Errorf("failed to derive key: %w", err)
		}
		
		// Encrypt the AES key with the derived key
		block, err := aes.NewCipher(derivedKey)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to create AES cipher block: %w", err)
		}
		
		nonceKey := make([]byte, 12)
		if _, err := io.ReadFull(rand.Reader, nonceKey); err != nil {
			return nil, nil, fmt.Errorf("failed to generate random nonce: %w", err)
		}
		
		aesgcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to create GCM: %w", err)
		}
		
		encryptedKey := aesgcm.Seal(nil, nonceKey, aesKey, nil)
		
		// Metadata layout: ephemeral public key + nonce + encrypted AES key
		participantMetadata := append(ephemeralPubKeyBytes, nonceKey...)
		participantMetadata = append(participantMetadata, encryptedKey...)
		
		metadata[participant] = participantMetadata
	}
	
	return encryptedData, metadata, nil
}

// Decrypt decrypts data with ECDH and HKDF
func (p *ECDHEncryptionPolicy) Decrypt(encryptedData []byte, metadata map[string][]byte, participantID string) ([]byte, error) {
	participantMetadata, exists := metadata[participantID]
	if !exists {
		return nil, fmt.Errorf("metadata not found for participant %s", participantID)
	}
	
	// Check metadata length (at least public key + 12-byte nonce)
	if len(participantMetadata) < 45 {
		return nil, fmt.Errorf("insufficient metadata length: expected at least 45 bytes, got %d", len(participantMetadata))
	}
	
	// Parse metadata
	// Ephemeral public key may be 65 bytes (uncompressed), 33 (compressed), or 64 (special cases)
	// For P-256, uncompressed form is typically 65 bytes (0x04 + 32-byte X + 32-byte Y)
	// Detect public key length dynamically: try from longest to shortest
	
	var x, y *big.Int
	var nonceKey, encryptedKey []byte
	
	// Try different public key lengths (longest first)
	for _, keyLen := range []int{65, 64, 33} {
		if len(participantMetadata) < keyLen+12 {
			continue // insufficient metadata length
		}
		
		ephemeralPubKeyBytes := participantMetadata[:keyLen]
		
		// If 64 bytes, try prepending 0x04
		if keyLen == 64 {
			// Check whether the first byte is already 0x04
			if len(participantMetadata) > 0 && participantMetadata[0] != 0x04 {
				// Manually prepend 0x04 (uncompressed format)
				ephemeralPubKeyBytesWithPrefix := make([]byte, 65)
				ephemeralPubKeyBytesWithPrefix[0] = 0x04
				copy(ephemeralPubKeyBytesWithPrefix[1:], ephemeralPubKeyBytes)
				x, y = elliptic.Unmarshal(elliptic.P256(), ephemeralPubKeyBytesWithPrefix)
			} else {
				// If the first byte is already 0x04, the real length is 65 but was truncated
				x, y = nil, nil
			}
		} else {
			x, y = elliptic.Unmarshal(elliptic.P256(), ephemeralPubKeyBytes)
		}
		
		if x != nil {
			nonceKey = participantMetadata[keyLen : keyLen+12]
			encryptedKey = participantMetadata[keyLen+12:]
			break
		}
	}
	
	if x == nil {
		return nil, fmt.Errorf("failed to parse public key, metadata length: %d bytes, leading bytes: %v", 
			len(participantMetadata), participantMetadata[:min(20, len(participantMetadata))])
	}
	
	return p.decryptWithMetadata(encryptedData, x, y, nonceKey, encryptedKey, participantID)
}

// min returns the smaller of two integers
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// decryptWithMetadata decrypts data using parsed metadata
func (p *ECDHEncryptionPolicy) decryptWithMetadata(encryptedData []byte, x, y *big.Int, nonceKey, encryptedKey []byte, participantID string) ([]byte, error) {
	// Get the participant's private key
	recipientKey, exists := p.participantKeys[participantID]
	if !exists {
		return nil, fmt.Errorf("private key not found for participant %s", participantID)
	}
	
	// Compute shared secret
	sharedX, _ := elliptic.P256().ScalarMult(x, y, recipientKey.D.Bytes())
	
	// Derive encryption key from shared secret via HKDF
	sharedSecret := sharedX.Bytes()
	kdf := hkdf.New(sha256.New, sharedSecret, nil, []byte("ECDH key derivation"))
	
	derivedKey := make([]byte, 32)
	if _, err := io.ReadFull(kdf, derivedKey); err != nil {
		return nil, fmt.Errorf("failed to derive key: %w", err)
	}
	
	// Decrypt the AES key with the derived key
	block, err := aes.NewCipher(derivedKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher block: %w", err)
	}
	
	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}
	
	aesKey, err := aesgcm.Open(nil, nonceKey, encryptedKey, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt AES key: %w", err)
	}
	
	// Decrypt data with the AES key
	// Check encrypted data length
	if len(encryptedData) < 12 {
		return nil, fmt.Errorf("insufficient encrypted data length: expected at least 12 bytes, got %d", len(encryptedData))
	}
	
	// First 12 bytes are the nonce
	nonce := encryptedData[:12]
	// Remaining bytes are the ciphertext
	ciphertext := encryptedData[12:]
	
	block, err = aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher block: %w", err)
	}
	
	aesgcm, err = cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}
	
	plaintext, err := aesgcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt data: %w", err)
	}
	
	return plaintext, nil
}