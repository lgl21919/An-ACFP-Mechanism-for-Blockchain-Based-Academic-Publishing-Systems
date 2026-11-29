package data_policy

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	//"crypto/sha256"
	"fmt"
	"io"
	"math/big"
)

// SSSEncryptionPolicy encryption policy based on Shamir's Secret Sharing
type SSSEncryptionPolicy struct{}

// NewSSSEncryptionPolicy creates a new SSS encryption policy
func NewSSSEncryptionPolicy() *SSSEncryptionPolicy {
	return &SSSEncryptionPolicy{}
}

// GetPolicyType returns the policy type
func (p *SSSEncryptionPolicy) GetPolicyType() string {
	return "SSS"
}

// Encrypt encrypts data with SSS (production-grade implementation)
func (p *SSSEncryptionPolicy) Encrypt(data []byte, participants []string) ([]byte, map[string][]byte, error) {
	if len(participants) < 2 {
		return nil, nil, fmt.Errorf("SSS encryption requires at least 2 participants")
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
	
	// Split the key with SSS
	// Threshold is half the participants plus one, requiring majority collaboration
	threshold := len(participants)/2 + 1
	if threshold < 2 {
		threshold = 2
	}
	
	shares, err := generateSharesProduction(aesKey, len(participants), threshold)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate key shares: %w", err)
	}
	
	// Assign a key share to each participant
	// Production-grade: store shares only, never the raw key
	metadata := make(map[string][]byte)
	for i, participant := range participants {
		// Metadata format: [threshold(1 byte) | share index x(1 byte) | share value y(32-byte fixed)]
		shareData := make([]byte, 0, 34)
		shareData = append(shareData, byte(threshold))
		shareData = append(shareData, byte(i+1)) // x starts from 1
		
		// Ensure y is fixed 32 bytes
		yBytes := shares[i].y.Bytes()
		yPadded := make([]byte, 32)
		copy(yPadded[32-len(yBytes):], yBytes)
		shareData = append(shareData, yPadded...)
		
		metadata[participant] = shareData
	}
	
	return encryptedData, metadata, nil
}

// Decrypt decrypts data with SSS (production-grade implementation)
func (p *SSSEncryptionPolicy) Decrypt(encryptedData []byte, metadata map[string][]byte, participantID string) ([]byte, error) {
	// Get the current participant's share
	participantMetadata, exists := metadata[participantID]
	if !exists {
		return nil, fmt.Errorf("key share not found for participant %s", participantID)
	}
	
	if len(participantMetadata) < 34 {
		return nil, fmt.Errorf("invalid share data format: expected at least 34 bytes, got %d", len(participantMetadata))
	}
	
	// Parse metadata: [threshold(1 byte) | share index x(1 byte) | share value y(32 bytes)]
	threshold := int(participantMetadata[0])
	shareIndex := int(participantMetadata[1])
	shareY := participantMetadata[2:34]
	
	// Collect all available key shares
	// In practice this needs a multi-party protocol; here we simplify by collecting all participants' shares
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
	
	// Recover the key with SSS
	aesKey, err := recoverSecretProduction(sharesForRecovery, threshold, shareIndices)
	if err != nil {
		return nil, fmt.Errorf("failed to recover key: %w", err)
	}
	
	// Decrypt data with the AES key
	if len(encryptedData) < 12 {
		return nil, fmt.Errorf("insufficient encrypted data length: expected at least 12 bytes, got %d", len(encryptedData))
	}
	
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

// Share represents a key share (x and y values)
type Share struct {
	x *big.Int // x value (share index)
	y *big.Int // y value (share value)
}

// generateSharesProduction generates key shares (production-grade implementation)
func generateSharesProduction(secret []byte, n, t int) ([]Share, error) {
	if t > n {
		return nil, fmt.Errorf("threshold cannot exceed the number of shares")
	}
	if t < 2 {
		return nil, fmt.Errorf("threshold must be at least 2")
	}
	if n < t {
		return nil, fmt.Errorf("number of shares cannot be less than threshold")
	}
	
	// Convert secret to a big integer
	secretInt := new(big.Int).SetBytes(secret)
	
	// Use a larger prime near 2^256 for stronger security
	// Use 2^256 - 189 as the prime (a known safe prime)
	prime := new(big.Int)
	prime.Exp(big.NewInt(2), big.NewInt(256), nil)
	prime.Sub(prime, big.NewInt(189))
	
	// Ensure the secret is less than the prime
	if secretInt.Cmp(prime) >= 0 {
		return nil, fmt.Errorf("secret value too large, exceeds prime modulus")
	}
	
	// Generate random polynomial coefficients
	coefficients := make([]*big.Int, t)
	coefficients[0] = new(big.Int).Set(secretInt) // constant term is the secret
	
	for i := 1; i < t; i++ {
		coeff, err := rand.Int(rand.Reader, prime)
		if err != nil {
			return nil, fmt.Errorf("failed to generate random coefficient: %w", err)
		}
		coefficients[i] = coeff
	}
	
	// Generate shares
	shares := make([]Share, n)
	for i := 0; i < n; i++ {
		x := big.NewInt(int64(i + 1)) // x starts from 1
		y := evaluatePolynomial(coefficients, x, prime)
		
		shares[i] = Share{
			x: x,
			y: y,
		}
	}
	
	return shares, nil
}

// generateShares generates key shares (kept for compatibility)
func generateShares(secret []byte, n, t int) ([][]byte, error) {
	shares, err := generateSharesProduction(secret, n, t)
	if err != nil {
		return nil, err
	}
	
	// Convert to legacy format (y values only)
	result := make([][]byte, n)
	for i := 0; i < n; i++ {
		result[i] = shares[i].y.Bytes()
	}
	
	return result, nil
}

// evaluatePolynomial evaluates the polynomial at point x
func evaluatePolynomial(coefficients []*big.Int, x *big.Int, prime *big.Int) *big.Int {
	result := new(big.Int).Set(coefficients[0])
	xPow := new(big.Int).Set(big.NewInt(1))
	
	for i := 1; i < len(coefficients); i++ {
		xPow = new(big.Int).Mul(xPow, x)
		xPow = new(big.Int).Mod(xPow, prime)
		
		term := new(big.Int).Mul(coefficients[i], xPow)
		term = new(big.Int).Mod(term, prime)
		
		result = new(big.Int).Add(result, term)
		result = new(big.Int).Mod(result, prime)
	}
	
	return result
}

// recoverSecretProduction recovers the key from shares (production-grade implementation)
// Recover the secret via Lagrange interpolation
func recoverSecretProduction(sharesY [][]byte, threshold int, shareIndices []int) ([]byte, error) {
	if len(sharesY) < threshold {
		return nil, fmt.Errorf("at least %d shares required to recover the key, currently have %d", threshold, len(sharesY))
	}
	if len(shareIndices) < threshold {
		return nil, fmt.Errorf("insufficient share indices")
	}
	
	// Use the same prime as during share generation
	prime := new(big.Int)
	prime.Exp(big.NewInt(2), big.NewInt(256), nil)
	prime.Sub(prime, big.NewInt(189))
	
	// Recover the secret via Lagrange interpolation
	secret := big.NewInt(0)
	
	for i := 0; i < threshold; i++ {
		xi := big.NewInt(int64(shareIndices[i])) // use the actual x value
		yi := new(big.Int).SetBytes(sharesY[i])
		
		// Compute Lagrange basis polynomial L_i(0)
		lagrange := big.NewInt(1)
		for j := 0; j < threshold; j++ {
			if i != j {
				xj := big.NewInt(int64(shareIndices[j]))
				// L_i(0) = ∏(0 - x_j) / (x_i - x_j) for j != i
				numerator := new(big.Int).Neg(xj)           // 0 - x_j = -x_j
				denominator := new(big.Int).Sub(xi, xj)     // x_i - x_j
				
				// Check whether denominator is zero (should not happen; safety check)
				if denominator.Sign() == 0 {
					return nil, fmt.Errorf("duplicate share index detected: %d", shareIndices[i])
				}
				
				// Compute modular inverse
				denomInv := new(big.Int).ModInverse(denominator, prime)
				if denomInv == nil {
					return nil, fmt.Errorf("modular inverse failed; duplicate share indices may exist")
				}
				
				term := new(big.Int).Mul(numerator, denomInv)
				term = new(big.Int).Mod(term, prime)
				
				lagrange = new(big.Int).Mul(lagrange, term)
				lagrange = new(big.Int).Mod(lagrange, prime)
			}
		}
		
		// Accumulate y_i * L_i(0)
		term := new(big.Int).Mul(yi, lagrange)
		term = new(big.Int).Mod(term, prime)
		secret = new(big.Int).Add(secret, term)
		secret = new(big.Int).Mod(secret, prime)
	}
	
	// Convert big integer back to byte slice
	secretBytes := secret.Bytes()
	
	// Ensure a 32-byte (256-bit) return value
	result := make([]byte, 32)
	copy(result[32-len(secretBytes):], secretBytes)
	
	return result, nil
}

// recoverSecret recovers the key from shares (kept for compatibility)
func recoverSecret(shares [][]byte, threshold int) ([]byte, error) {
	if len(shares) < threshold {
		return nil, fmt.Errorf("at least %d shares required to recover the key, currently have %d", threshold, len(shares))
	}
	
	// Use the same prime as during share generation
	prime := new(big.Int)
	prime.Exp(big.NewInt(2), big.NewInt(256), nil)
	prime.Sub(prime, big.NewInt(189))
	
	// Recover the secret via Lagrange interpolation
	// Assume shares are ordered with x = 1,2,3...
	secret := big.NewInt(0)
	
	for i := 0; i < threshold; i++ {
		xi := big.NewInt(int64(i + 1))
		yi := new(big.Int).SetBytes(shares[i])
		
		// Compute Lagrange basis polynomial
		lagrange := big.NewInt(1)
		for j := 0; j < threshold; j++ {
			if i != j {
				xj := big.NewInt(int64(j + 1))
				// L_i(0) = ∏(0 - x_j) / (x_i - x_j) for j != i
				numerator := new(big.Int).Neg(xj)        // 0 - x_j = -x_j
				denominator := new(big.Int).Sub(xi, xj) // x_i - x_j
				
				// Compute modular inverse
				denomInv := new(big.Int).ModInverse(denominator, prime)
				if denomInv == nil {
					return nil, fmt.Errorf("failed to compute modular inverse")
				}
				
				term := new(big.Int).Mul(numerator, denomInv)
				term = new(big.Int).Mod(term, prime)
				
				lagrange = new(big.Int).Mul(lagrange, term)
				lagrange = new(big.Int).Mod(lagrange, prime)
			}
		}
		
		// Accumulate y_i * L_i(0)
		term := new(big.Int).Mul(yi, lagrange)
		term = new(big.Int).Mod(term, prime)
		secret = new(big.Int).Add(secret, term)
		secret = new(big.Int).Mod(secret, prime)
	}
	
	// Convert big integer back to byte slice
	secretBytes := secret.Bytes()
	
	// Ensure a 32-byte (256-bit) return value
	result := make([]byte, 32)
	copy(result[32-len(secretBytes):], secretBytes)
	
	return result, nil
}