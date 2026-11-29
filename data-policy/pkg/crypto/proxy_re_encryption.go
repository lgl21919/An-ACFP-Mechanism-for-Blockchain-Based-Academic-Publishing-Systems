package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"golang.org/x/crypto/hkdf"
	"io"
	"math/big"
	"sync"
	"time"
	"encoding/pem"
	"crypto/x509"
)

// ProxyReEncryption production-grade proxy re-encryption system
type ProxyReEncryption struct {
	curve elliptic.Curve
	// Key storage (production should use a secure KMS)
	privateKeys map[string]*ecdsa.PrivateKey
	publicKeys  map[string]*ecdsa.PublicKey
	reKeys      map[string]map[string]*ReEncryptionKey
	// Concurrency safety
	mu sync.RWMutex
	// Configuration
	config *Config
}

// Config system configuration
type Config struct {
	// Default key expiration
	DefaultKeyExpiration time.Duration
	// Default re-encryption key expiration
	DefaultReKeyExpiration time.Duration
	// HMAC secret
	HMACSecret []byte
	// Whether to enforce key expiration
	EnableKeyExpiration bool
}

// ECPoint elliptic curve point
type ECPoint struct {
	X, Y *big.Int
}

// ReEncryptionKey re-encryption key
type ReEncryptionKey struct {
	// Core re-encryption parameters
	Alpha *big.Int  // Core part of the re-encryption key
	Beta  *ECPoint  // Public verification component
	// Metadata
	FromID    string    // Source user ID
	ToID      string    // Target user ID
	CreatedAt time.Time // Creation time
	ExpiresAt time.Time // Expiration time
	// Integrity protection
	MAC []byte // message authentication code
}

// Ciphertext ciphertext structure
type Ciphertext struct {
	// Elliptic curve component
	C1 *ECPoint // g^r
	// Symmetric encryption component
	C2 []byte // encrypted data
	IV []byte // initialization vector
	// Metadata
	Level     int       // ciphertext level (1: original, 2: re-encrypted)
	Timestamp time.Time // encryption timestamp
	// Integrity protection
	MAC []byte // message authentication code
}

// ReEncryptedCiphertext re-encrypted ciphertext
type ReEncryptedCiphertext struct {
	*Ciphertext
	// Re-encryption-specific fields
	OriginalC1     *ECPoint // original C1, kept for AAD consistency
	OriginalFromID string   // original sender ID
	ReEncryptedBy  string   // re-encryption executor ID
	Proof          []byte   // re-encryption correctness proof
}

// NewProxyReEncryption creates a new proxy re-encryption system
func NewProxyReEncryption(config *Config) *ProxyReEncryption {
	if config == nil {
		config = &Config{
			DefaultKeyExpiration:   365 * 24 * time.Hour, // 1 year
			DefaultReKeyExpiration: 30 * 24 * time.Hour,  // 30 days
			HMACSecret:            []byte("PRE_HMAC_SECRET_KEY_2024"),
			EnableKeyExpiration:   true,
		}
	}

	return &ProxyReEncryption{
		curve:       elliptic.P256(),
		privateKeys: make(map[string]*ecdsa.PrivateKey),
		publicKeys:  make(map[string]*ecdsa.PublicKey),
		reKeys:      make(map[string]map[string]*ReEncryptionKey),
		config:      config,
	}
}

// GenerateKeyPair generates a user key pair
func (pre *ProxyReEncryption) GenerateKeyPair(userID string) (*ecdsa.PrivateKey, *ecdsa.PublicKey, error) {
	pre.mu.Lock()
	defer pre.mu.Unlock()

	// Generate an ECDSA key pair
	privateKey, err := ecdsa.GenerateKey(pre.curve, rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate key pair: %w", err)
	}

	publicKey := &privateKey.PublicKey

	// Store keys
	pre.privateKeys[userID] = privateKey
	pre.publicKeys[userID] = publicKey

	return privateKey, publicKey, nil
}

// GetPublicKey gets a user's public key
func (pre *ProxyReEncryption) GetPublicKey(userID string) (*ecdsa.PublicKey, error) {
	pre.mu.RLock()
	defer pre.mu.RUnlock()

	publicKey, exists := pre.publicKeys[userID]
	if !exists {
		return nil, fmt.Errorf("public key for user %s does not exist", userID)
	}

	return publicKey, nil
}

// GetPrivateKey gets a user's private key (use carefully; debugging only)
func (pre *ProxyReEncryption) GetPrivateKey(userID string) (*ecdsa.PrivateKey, error) {
	pre.mu.RLock()
	defer pre.mu.RUnlock()

	privateKey, exists := pre.privateKeys[userID]
	if !exists {
		return nil, fmt.Errorf("private key for user %s does not exist", userID)
	}

	return privateKey, nil
}

// ListAllUsers lists all registered user IDs
func (pre *ProxyReEncryption) ListAllUsers() []string {
	pre.mu.RLock()
	defer pre.mu.RUnlock()

	users := make([]string, 0, len(pre.publicKeys))
	for userID := range pre.publicKeys {
		users = append(users, userID)
	}
	return users
}

// PrintKeyInfo prints user key info (for debugging and demos)
func (pre *ProxyReEncryption) PrintKeyInfo(userID string) error {
	pre.mu.RLock()
	defer pre.mu.RUnlock()

	privateKey, privExists := pre.privateKeys[userID]
	publicKey, pubExists := pre.publicKeys[userID]

	if !privExists && !pubExists {
		return fmt.Errorf("keys for user %s do not exist", userID)
	}

	fmt.Printf("\n=== User Key Info: %s ===\n", userID)
	
	if pubExists {
		fmt.Printf("Public key:\n")
		fmt.Printf("  X coordinate: %s\n", publicKey.X.String())
		fmt.Printf("  Y coordinate: %s\n", publicKey.Y.String())
		fmt.Printf("  Curve: %s\n", publicKey.Curve.Params().Name)
	}
	
	if privExists {
		fmt.Printf("Private key:\n")
		fmt.Printf("  D value: %s\n", privateKey.D.String())
		fmt.Printf("  Curve: %s\n", privateKey.Curve.Params().Name)
		// Note: never print private keys in production; demo only
	}
	
	fmt.Printf("Storage: in-memory map\n")
	fmt.Printf("  - privateKeys[\"%s\"]\n", userID)
	fmt.Printf("  - publicKeys[\"%s\"]\n", userID)
	fmt.Printf("================================\n\n")
	
	return nil
}

// GenerateReEncryptionKey generates a re-encryption key
func (pre *ProxyReEncryption) GenerateReEncryptionKey(fromID, toID string, expiration time.Duration) (*ReEncryptionKey, error) {
	pre.mu.Lock()
	defer pre.mu.Unlock()

	// Check source user private key
	fromPrivateKey, exists := pre.privateKeys[fromID]
	if !exists {
		return nil, fmt.Errorf("source private key for user %s does not exist", fromID)
	}

	// Check target user private key (needed for inverse of d_b)
	toPrivateKey, exists := pre.privateKeys[toID]
	if !exists {
		return nil, fmt.Errorf("target private key for user %s does not exist", toID)
	}
	toPublicKey := &toPrivateKey.PublicKey

	// Elliptic curve order
	n := pre.curve.Params().N

	// Compute alpha = d_a * d_b^(-1) mod n
	dBInv := new(big.Int).ModInverse(toPrivateKey.D, n)
	if dBInv == nil {
		return nil, fmt.Errorf("failed to compute inverse of target private key")
	}
	alpha := new(big.Int).Mul(fromPrivateKey.D, dBInv)
	alpha.Mod(alpha, n)

	// Compute public verification component (using random r as an auxiliary public parameter)
	r, err := rand.Int(rand.Reader, n)
	if err != nil {
		return nil, fmt.Errorf("failed to generate random nonce: %w", err)
	}
	betaX, betaY := pre.curve.ScalarMult(toPublicKey.X, toPublicKey.Y, r.Bytes())
	beta := &ECPoint{X: betaX, Y: betaY}

	// Create the re-encryption key
	now := time.Now()
	reKey := &ReEncryptionKey{
		Alpha:     alpha,
		Beta:      beta,
		FromID:    fromID,
		ToID:      toID,
		CreatedAt: now,
		ExpiresAt: now.Add(expiration),
	}

	// Compute MAC
	reKey.MAC = pre.computeReKeyMAC(reKey)

	// Store the re-encryption key
	if pre.reKeys[fromID] == nil {
		pre.reKeys[fromID] = make(map[string]*ReEncryptionKey)
	}
	pre.reKeys[fromID][toID] = reKey

	return reKey, nil
}

// computeReKeyMAC computes the MAC of a re-encryption key
func (pre *ProxyReEncryption) computeReKeyMAC(reKey *ReEncryptionKey) []byte {
	h := hmac.New(sha256.New, pre.config.HMACSecret)
	h.Write(reKey.Alpha.Bytes())
	h.Write(reKey.Beta.X.Bytes())
	h.Write(reKey.Beta.Y.Bytes())
	h.Write([]byte(reKey.FromID))
	h.Write([]byte(reKey.ToID))

	// Append timestamps
	timeBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(timeBytes, uint64(reKey.CreatedAt.Unix()))
	h.Write(timeBytes)

	return h.Sum(nil)
}

// verifyReKeyMAC verifies the MAC of a re-encryption key
func (pre *ProxyReEncryption) verifyReKeyMAC(reKey *ReEncryptionKey) bool {
	expectedMAC := pre.computeReKeyMAC(reKey)
	return hmac.Equal(reKey.MAC, expectedMAC)
}

// Encrypt encrypts data
func (pre *ProxyReEncryption) Encrypt(data []byte, recipientID string) (*Ciphertext, error) {
	pre.mu.RLock()
	recipientPublicKey, exists := pre.publicKeys[recipientID]
	pre.mu.RUnlock()

	if !exists {
		return nil, fmt.Errorf("public key for recipient %s does not exist", recipientID)
	}

	// Generate random value k
	n := pre.curve.Params().N
	k, err := rand.Int(rand.Reader, n)
	if err != nil {
		return nil, fmt.Errorf("failed to generate random nonce: %w", err)
	}

	// Compute C1 = g^k
	c1X, c1Y := pre.curve.ScalarBaseMult(k.Bytes())
	c1 := &ECPoint{X: c1X, Y: c1Y}

	// Compute shared secret = recipientPublicKey^k
	sharedX, sharedY := pre.curve.ScalarMult(recipientPublicKey.X, recipientPublicKey.Y, k.Bytes())

	// Derive AES key from shared secret
	sharedSecret := append(sharedX.Bytes(), sharedY.Bytes()...)
	kdf := hkdf.New(sha256.New, sharedSecret, nil, []byte("PRE_AES_KEY_DERIVATION"))

	aesKey := make([]byte, 32)
	if _, err := io.ReadFull(kdf, aesKey); err != nil {
		return nil, fmt.Errorf("failed to derive AES key: %w", err)
	}

	// Generate random IV
	iv := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, fmt.Errorf("failed to generate IV: %w", err)
	}

	// Encrypt data with AES-GCM
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher block: %w", err)
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	// Use C1 as additional authenticated data
	aad := append(c1.X.Bytes(), c1.Y.Bytes()...)
	c2 := aesgcm.Seal(nil, iv, data, aad)

	// Build ciphertext
	ciphertext := &Ciphertext{
		C1:        c1,
		C2:        c2,
		IV:        iv,
		Level:     1,
		Timestamp: time.Now(),
	}

	// computes ciphertext MAC
	ciphertext.MAC = pre.computeCiphertextMAC(ciphertext)

	return ciphertext, nil
}

// computeCiphertextMAC computes ciphertext MAC
func (pre *ProxyReEncryption) computeCiphertextMAC(ct *Ciphertext) []byte {
	h := hmac.New(sha256.New, pre.config.HMACSecret)
	h.Write(ct.C1.X.Bytes())
	h.Write(ct.C1.Y.Bytes())
	h.Write(ct.C2)
	h.Write(ct.IV)
	h.Write([]byte{byte(ct.Level)})

	timeBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(timeBytes, uint64(ct.Timestamp.Unix()))
	h.Write(timeBytes)

	return h.Sum(nil)
}

// verifyCiphertextMAC verifies ciphertext MAC
func (pre *ProxyReEncryption) verifyCiphertextMAC(ct *Ciphertext) bool {
	expectedMAC := pre.computeCiphertextMAC(ct)
	return hmac.Equal(ct.MAC, expectedMAC)
}

// ReEncrypt re-encrypts
func (pre *ProxyReEncryption) ReEncrypt(ct *Ciphertext, reKey *ReEncryptionKey) (*ReEncryptedCiphertext, error) {
	// Validate inputs
	if ct.Level != 1 {
		return nil, fmt.Errorf("only level-1 ciphertext can be re-encrypted")
	}

	if !pre.verifyCiphertextMAC(ct) {
		return nil, fmt.Errorf("ciphertext integrity verification failed")
	}

	if !pre.verifyReKeyMAC(reKey) {
		return nil, fmt.Errorf("re-encryption key integrity verification failed")
	}

	// Check whether the re-encryption key has expired
	if pre.config.EnableKeyExpiration && time.Now().After(reKey.ExpiresAt) {
		return nil, fmt.Errorf("re-encryption key has expired")
	}

	// Perform re-encryption transform
	c1PrimeX, c1PrimeY := pre.curve.ScalarMult(ct.C1.X, ct.C1.Y, reKey.Alpha.Bytes())
	c1Prime := &ECPoint{X: c1PrimeX, Y: c1PrimeY}

	// Create re-encrypted ciphertext (preserve original C1 for AAD consistency)
	reEncryptedCt := &ReEncryptedCiphertext{
		Ciphertext: &Ciphertext{
			C1:        c1Prime,
			C2:        ct.C2, // data portion unchanged
			IV:        ct.IV,
			Level:     2,
			Timestamp: time.Now(),
		},
		OriginalC1:     ct.C1,
		OriginalFromID: reKey.FromID,
		ReEncryptedBy:  "proxy",
	}

	// Generate re-encryption proof
	reEncryptedCt.Proof = pre.generateReEncryptionProof(ct, reKey, reEncryptedCt.Ciphertext)

	// Compute new MAC
	reEncryptedCt.Ciphertext.MAC = pre.computeCiphertextMAC(reEncryptedCt.Ciphertext)

	return reEncryptedCt, nil
}

// generateReEncryptionProof Generate re-encryption proof
func (pre *ProxyReEncryption) generateReEncryptionProof(originalCt *Ciphertext, reKey *ReEncryptionKey, newCt *Ciphertext) []byte {
	h := sha256.New()
	h.Write(originalCt.C1.X.Bytes())
	h.Write(originalCt.C1.Y.Bytes())
	h.Write(newCt.C1.X.Bytes())
	h.Write(newCt.C1.Y.Bytes())
	h.Write(reKey.Alpha.Bytes())
	h.Write(reKey.Beta.X.Bytes())
	h.Write(reKey.Beta.Y.Bytes())
	return h.Sum(nil)
}

// Decrypt decrypts
func (pre *ProxyReEncryption) Decrypt(ct interface{}, recipientID string) ([]byte, error) {
	var ciphertext *Ciphertext
	var aadC1 *ECPoint

	switch v := ct.(type) {
	case *Ciphertext:
		ciphertext = v
		aadC1 = v.C1
	case *ReEncryptedCiphertext:
		ciphertext = v.Ciphertext
		// Level-2 ciphertext uses original C1 as AAD for encryption consistency
		if v.OriginalC1 == nil {
			return nil, fmt.Errorf("re-encrypted ciphertext missing original C1")
		}
		aadC1 = v.OriginalC1
	default:
		return nil, fmt.Errorf("unsupported ciphertext type")
	}

	// Verify ciphertext integrity
	if !pre.verifyCiphertextMAC(ciphertext) {
		return nil, fmt.Errorf("ciphertext integrity verification failed")
	}

	// Compute shared secret = C1^privateKey
	pre.mu.RLock()
	recipientPrivateKey, exists := pre.privateKeys[recipientID]
	pre.mu.RUnlock()
	if !exists {
		return nil, fmt.Errorf("private key for recipient %s does not exist", recipientID)
	}

	sharedX, sharedY := pre.curve.ScalarMult(ciphertext.C1.X, ciphertext.C1.Y, recipientPrivateKey.D.Bytes())

	// Derive AES key from shared secret
	sharedSecret := append(sharedX.Bytes(), sharedY.Bytes()...)
	kdf := hkdf.New(sha256.New, sharedSecret, nil, []byte("PRE_AES_KEY_DERIVATION"))

	aesKey := make([]byte, 32)
	if _, err := io.ReadFull(kdf, aesKey); err != nil {
		return nil, fmt.Errorf("failed to derive AES key: %w", err)
	}

	// Decrypt data (using the same AAD as encryption)
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher block: %w", err)
	}
	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}
	aad := append(aadC1.X.Bytes(), aadC1.Y.Bytes()...)
	plaintext, err := aesgcm.Open(nil, ciphertext.IV, ciphertext.C2, aad)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt data: %w", err)
	}

	return plaintext, nil
}

// GetReEncryptionKey Get re-encryption key
func (pre *ProxyReEncryption) GetReEncryptionKey(fromID, toID string) (*ReEncryptionKey, error) {
	pre.mu.RLock()
	defer pre.mu.RUnlock()

	if fromKeys, exists := pre.reKeys[fromID]; exists {
		if reKey, exists := fromKeys[toID]; exists {
			// Check expiration
			if pre.config.EnableKeyExpiration && time.Now().After(reKey.ExpiresAt) {
				return nil, fmt.Errorf("re-encryption key has expired")
			}
			return reKey, nil
		}
	}

	return nil, fmt.Errorf("re-encryption key does not exist")
}

// RevokeReEncryptionKey revokes a re-encryption key
func (pre *ProxyReEncryption) RevokeReEncryptionKey(fromID, toID string) error {
	pre.mu.Lock()
	defer pre.mu.Unlock()

	if fromKeys, exists := pre.reKeys[fromID]; exists {
		delete(fromKeys, toID)
		if len(fromKeys) == 0 {
			delete(pre.reKeys, fromID)
		}
		return nil
	}

	return fmt.Errorf("re-encryption key does not exist")
}

// CleanupExpiredKeys cleans up expired keys
func (pre *ProxyReEncryption) CleanupExpiredKeys() int {
	if !pre.config.EnableKeyExpiration {
		return 0
	}

	pre.mu.Lock()
	defer pre.mu.Unlock()

	now := time.Now()
	cleaned := 0

	for fromID, fromKeys := range pre.reKeys {
		for toID, reKey := range fromKeys {
			if now.After(reKey.ExpiresAt) {
				delete(fromKeys, toID)
				cleaned++
			}
		}
		if len(fromKeys) == 0 {
			delete(pre.reKeys, fromID)
		}
	}

	return cleaned
}
// File-level helpers: import PEM key pairs and parsing utilities

// ImportKeyPairFromPEM imports a user key pair from certificate PEM and private key PEM
func (pre *ProxyReEncryption) ImportKeyPairFromPEM(userID string, certPEM []byte, keyPEM []byte) error {
    priv, err := parseECDSAPrivateKeyFromPEM(keyPEM)
    if err != nil {
        return fmt.Errorf("failed to parse private key: %w", err)
    }
    pub, err := parseECDSAPublicKeyFromCertPEM(certPEM)
    if err != nil {
        return fmt.Errorf("failed to parse certificate public key: %w", err)
    }
    // Curve check: must match the system curve
    if priv.Curve != pre.curve || pub.Curve != pre.curve {
        return fmt.Errorf("key curve mismatch, expected: %s", pre.curve.Params().Name)
    }

    pre.mu.Lock()
    pre.privateKeys[userID] = priv
    pre.publicKeys[userID] = pub
    pre.mu.Unlock()
    return nil
}

// ImportPrivateKeyPEM imports from private key PEM only (public key derived)
func (pre *ProxyReEncryption) ImportPrivateKeyPEM(userID string, keyPEM []byte) error {
    priv, err := parseECDSAPrivateKeyFromPEM(keyPEM)
    if err != nil {
        return fmt.Errorf("failed to parse private key: %w", err)
    }
    if priv.Curve != pre.curve {
        return fmt.Errorf("private key curve mismatch, expected: %s", pre.curve.Params().Name)
    }
    pub := &priv.PublicKey

    pre.mu.Lock()
    pre.privateKeys[userID] = priv
    pre.publicKeys[userID] = pub
    pre.mu.Unlock()
    return nil
}

// parses an ECDSA private key from PEM (ECPrivateKey or PKCS#8)
func parseECDSAPrivateKeyFromPEM(keyPEM []byte) (*ecdsa.PrivateKey, error) {
    block, _ := pem.Decode(keyPEM)
    if block == nil {
        return nil, fmt.Errorf("PEM private key parse failed: empty data or bad format")
    }
    // Try EC private key
    if priv, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
        return priv, nil
    }
    // Try PKCS#8
    v, err := x509.ParsePKCS8PrivateKey(block.Bytes)
    if err != nil {
        return nil, fmt.Errorf("PKCS#8 private key parse failed: %w", err)
    }
    priv, ok := v.(*ecdsa.PrivateKey)
    if !ok {
        return nil, fmt.Errorf("private key type is not ECDSA")
    }
    return priv, nil
}

// parses an ECDSA public key from certificate PEM
func parseECDSAPublicKeyFromCertPEM(certPEM []byte) (*ecdsa.PublicKey, error) {
    block, _ := pem.Decode(certPEM)
    if block == nil {
        return nil, fmt.Errorf("PEM certificate parse failed: empty data or bad format")
    }
    cert, err := x509.ParseCertificate(block.Bytes)
    if err != nil {
        return nil, fmt.Errorf("X.509 certificate parse failed: %w", err)
    }
    pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
    if !ok {
        return nil, fmt.Errorf("certificate public key type is not ECDSA")
    }
    return pub, nil
}

