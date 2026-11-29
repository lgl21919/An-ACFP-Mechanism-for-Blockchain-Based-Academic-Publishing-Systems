package data_policy

import (
	//"fmt"
)

// PublicEncryptionPolicy public data policy (no encryption)
type PublicEncryptionPolicy struct{}

// NewPublicEncryptionPolicy creates a new public data policy
func NewPublicEncryptionPolicy() *PublicEncryptionPolicy {
	return &PublicEncryptionPolicy{}
}

// GetPolicyType returns the policy type
func (p *PublicEncryptionPolicy) GetPolicyType() string {
	return "PUBLIC"
}

// Encrypt does not encrypt public data
func (p *PublicEncryptionPolicy) Encrypt(data []byte, participants []string) ([]byte, map[string][]byte, error) {
	// Publication-phase data is public; no encryption
	metadata := make(map[string][]byte)
	for _, participant := range participants {
		metadata[participant] = []byte("PUBLIC")
	}
	
	return data, metadata, nil
}

// Decrypt does not need to decrypt public data
func (p *PublicEncryptionPolicy) Decrypt(encryptedData []byte, metadata map[string][]byte, participantID string) ([]byte, error) {
	// Publication-phase data is public; return as-is
	return encryptedData, nil
}