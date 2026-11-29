package crypto

import (
	"encoding/json"
	"fmt"
	"math/big"
	"time"
)

// SerializableECPoint serializable elliptic curve point
type SerializableECPoint struct {
	X string `json:"x"`
	Y string `json:"y"`
}

// SerializableReEncryptionKey serializable re-encryption key
type SerializableReEncryptionKey struct {
	Alpha     string              `json:"alpha"`
	Beta      SerializableECPoint `json:"beta"`
	FromID    string              `json:"from_id"`
	ToID      string              `json:"to_id"`
	CreatedAt time.Time           `json:"created_at"`
	ExpiresAt time.Time           `json:"expires_at"`
	MAC       []byte              `json:"mac"`
}

// SerializableCiphertext serializable ciphertext
type SerializableCiphertext struct {
	C1        SerializableECPoint `json:"c1"`
	C2        []byte              `json:"c2"`
	IV        []byte              `json:"iv"`
	Level     int                 `json:"level"`
	Timestamp time.Time           `json:"timestamp"`
	MAC       []byte              `json:"mac"`
}

// SerializableReEncryptedCiphertext serializable re-encrypted ciphertext
type SerializableReEncryptedCiphertext struct {
	Ciphertext     SerializableCiphertext `json:"ciphertext"`
	OriginalC1     SerializableECPoint    `json:"original_c1"`        // newly added
	OriginalFromID string                 `json:"original_from_id"`
	ReEncryptedBy  string                 `json:"re_encrypted_by"`
	Proof          []byte                 `json:"proof"`
}

// ToSerializable converts an ECPoint to serializable form
func (p *ECPoint) ToSerializable() SerializableECPoint {
	return SerializableECPoint{
		X: p.X.String(),
		Y: p.Y.String(),
	}
}

// FromSerializable creates an ECPoint from serializable form
func (p *SerializableECPoint) FromSerializable() (*ECPoint, error) {
	x, ok := new(big.Int).SetString(p.X, 10)
	if !ok {
		return nil, fmt.Errorf("invalid X coordinate: %s", p.X)
	}

	y, ok := new(big.Int).SetString(p.Y, 10)
	if !ok {
		return nil, fmt.Errorf("invalid Y coordinate: %s", p.Y)
	}

	return &ECPoint{X: x, Y: y}, nil
}

// ToSerializable converts a re-encryption key to serializable form
func (rk *ReEncryptionKey) ToSerializable() SerializableReEncryptionKey {
	return SerializableReEncryptionKey{
		Alpha:     rk.Alpha.String(),
		Beta:      rk.Beta.ToSerializable(),
		FromID:    rk.FromID,
		ToID:      rk.ToID,
		CreatedAt: rk.CreatedAt,
		ExpiresAt: rk.ExpiresAt,
		MAC:       rk.MAC,
	}
}

// FromSerializable creates a re-encryption key from serializable form
func (srk *SerializableReEncryptionKey) FromSerializable() (*ReEncryptionKey, error) {
	alpha, ok := new(big.Int).SetString(srk.Alpha, 10)
	if !ok {
		return nil, fmt.Errorf("invalid Alpha value: %s", srk.Alpha)
	}

	beta, err := srk.Beta.FromSerializable()
	if err != nil {
		return nil, fmt.Errorf("failed to parse Beta: %w", err)
	}

	return &ReEncryptionKey{
		Alpha:     alpha,
		Beta:      beta,
		FromID:    srk.FromID,
		ToID:      srk.ToID,
		CreatedAt: srk.CreatedAt,
		ExpiresAt: srk.ExpiresAt,
		MAC:       srk.MAC,
	}, nil
}

// ToSerializable converts a ciphertext to serializable form
func (ct *Ciphertext) ToSerializable() SerializableCiphertext {
	return SerializableCiphertext{
		C1:        ct.C1.ToSerializable(),
		C2:        ct.C2,
		IV:        ct.IV,
		Level:     ct.Level,
		Timestamp: ct.Timestamp,
		MAC:       ct.MAC,
	}
}

// FromSerializable creates a ciphertext from serializable form
func (sct *SerializableCiphertext) FromSerializable() (*Ciphertext, error) {
	c1, err := sct.C1.FromSerializable()
	if err != nil {
		return nil, fmt.Errorf("failed to parse C1: %w", err)
	}

	return &Ciphertext{
		C1:        c1,
		C2:        sct.C2,
		IV:        sct.IV,
		Level:     sct.Level,
		Timestamp: sct.Timestamp,
		MAC:       sct.MAC,
	}, nil
}

// ToSerializable converts a re-encrypted ciphertext to serializable form
func (rect *ReEncryptedCiphertext) ToSerializable() SerializableReEncryptedCiphertext {
    return SerializableReEncryptedCiphertext{
        Ciphertext:     rect.Ciphertext.ToSerializable(),
        OriginalC1:     rect.OriginalC1.ToSerializable(),
        OriginalFromID: rect.OriginalFromID,
        ReEncryptedBy:  rect.ReEncryptedBy,
        Proof:          rect.Proof,
    }
}

// FromSerializable creates a re-encrypted ciphertext from serializable form
func (srect *SerializableReEncryptedCiphertext) FromSerializable() (*ReEncryptedCiphertext, error) {
    // ... existing code ...
    ct, err := srect.Ciphertext.FromSerializable()
    if err != nil {
        return nil, err
    }
    origC1, err := srect.OriginalC1.FromSerializable()
    if err != nil {
        return nil, err
    }

    return &ReEncryptedCiphertext{
        Ciphertext:      ct,
        OriginalC1:      origC1,
        OriginalFromID:  srect.OriginalFromID,
        ReEncryptedBy:   srect.ReEncryptedBy,
        Proof:           srect.Proof,
    }, nil
    // ... existing code ...
}

// MarshalJSON implements JSON marshaling
func (rk *ReEncryptionKey) MarshalJSON() ([]byte, error) {
	return json.Marshal(rk.ToSerializable())
}

// UnmarshalJSON implements JSON unmarshaling
func (rk *ReEncryptionKey) UnmarshalJSON(data []byte) error {
	var srk SerializableReEncryptionKey
	if err := json.Unmarshal(data, &srk); err != nil {
		return err
	}

	parsed, err := srk.FromSerializable()
	if err != nil {
		return err
	}

	*rk = *parsed
	return nil
}

// MarshalJSON implements JSON marshaling
func (ct *Ciphertext) MarshalJSON() ([]byte, error) {
	return json.Marshal(ct.ToSerializable())
}

// UnmarshalJSON implements JSON unmarshaling
func (ct *Ciphertext) UnmarshalJSON(data []byte) error {
	var sct SerializableCiphertext
	if err := json.Unmarshal(data, &sct); err != nil {
		return err
	}

	parsed, err := sct.FromSerializable()
	if err != nil {
		return err
	}

	*ct = *parsed
	return nil
}

// MarshalJSON implements JSON marshaling
func (rect *ReEncryptedCiphertext) MarshalJSON() ([]byte, error) {
	return json.Marshal(rect.ToSerializable())
}

// UnmarshalJSON implements JSON unmarshaling
func (rect *ReEncryptedCiphertext) UnmarshalJSON(data []byte) error {
	var srect SerializableReEncryptedCiphertext
	if err := json.Unmarshal(data, &srect); err != nil {
		return err
	}

	parsed, err := srect.FromSerializable()
	if err != nil {
		return err
	}

	*rect = *parsed
	return nil
}

// SerializeCiphertext serializes a ciphertext to bytes
func SerializeCiphertext(ct *Ciphertext) ([]byte, error) {
	return json.Marshal(ct)
}

// DeserializeCiphertext deserializes a ciphertext from bytes
func DeserializeCiphertext(data []byte) (*Ciphertext, error) {
	var ct Ciphertext
	if err := json.Unmarshal(data, &ct); err != nil {
		return nil, fmt.Errorf("failed to deserialize ciphertext: %w", err)
	}
	return &ct, nil
}

// SerializeReEncryptionKey serializes a re-encryption key to bytes
func SerializeReEncryptionKey(rk *ReEncryptionKey) ([]byte, error) {
	return json.Marshal(rk)
}

// DeserializeReEncryptionKey deserializes a re-encryption key from bytes
func DeserializeReEncryptionKey(data []byte) (*ReEncryptionKey, error) {
	var rk ReEncryptionKey
	if err := json.Unmarshal(data, &rk); err != nil {
		return nil, fmt.Errorf("failed to deserialize re-encryption key: %w", err)
	}
	return &rk, nil
}

// SerializeReEncryptedCiphertext serializes a re-encrypted ciphertext to bytes
func SerializeReEncryptedCiphertext(rect *ReEncryptedCiphertext) ([]byte, error) {
	return json.Marshal(rect)
}

// DeserializeReEncryptedCiphertext deserializes a re-encrypted ciphertext from bytes
func DeserializeReEncryptedCiphertext(data []byte) (*ReEncryptedCiphertext, error) {
	var rect ReEncryptedCiphertext
	if err := json.Unmarshal(data, &rect); err != nil {
		return nil, fmt.Errorf("failed to deserialize re-encrypted ciphertext: %w", err)
	}
	return &rect, nil
}

// ValidateCiphertext validates ciphertext structural integrity
func ValidateCiphertext(ct *Ciphertext) error {
	if ct.C1 == nil {
		return fmt.Errorf("ciphertext C1 must not be nil")
	}
	if ct.C1.X == nil || ct.C1.Y == nil {
		return fmt.Errorf("elliptic curve point coordinates must not be nil")
	}
	if len(ct.C2) == 0 {
		return fmt.Errorf("ciphertext C2 must not be empty")
	}
	if len(ct.IV) == 0 {
		return fmt.Errorf("initialization vector must not be empty")
	}
	if len(ct.MAC) == 0 {
		return fmt.Errorf("message authentication code must not be empty")
	}
	if ct.Level < 1 || ct.Level > 2 {
		return fmt.Errorf("ciphertext level must be 1 or 2")
	}
	return nil
}

// ValidateReEncryptionKey validates re-encryption key structural integrity
func ValidateReEncryptionKey(rk *ReEncryptionKey) error {
	if rk.Alpha == nil {
		return fmt.Errorf("re-encryption key Alpha must not be nil")
	}
	if rk.Beta == nil {
		return fmt.Errorf("re-encryption key Beta must not be nil")
	}
	if rk.Beta.X == nil || rk.Beta.Y == nil {
		return fmt.Errorf("Beta elliptic curve point coordinates must not be nil")
	}
	if rk.FromID == "" || rk.ToID == "" {
		return fmt.Errorf("user ID must not be empty")
	}
	if len(rk.MAC) == 0 {
		return fmt.Errorf("message authentication code must not be empty")
	}
	if rk.ExpiresAt.Before(rk.CreatedAt) {
		return fmt.Errorf("expiration time must not be before creation time")
	}
	return nil
}

// CopyECPoint copies an elliptic curve point
func CopyECPoint(point *ECPoint) *ECPoint {
	if point == nil {
		return nil
	}
	return &ECPoint{
		X: new(big.Int).Set(point.X),
		Y: new(big.Int).Set(point.Y),
	}
}

// CopyCiphertext deep-copies a ciphertext
func CopyCiphertext(ct *Ciphertext) *Ciphertext {
	if ct == nil {
		return nil
	}

	newCt := &Ciphertext{
		C1:        CopyECPoint(ct.C1),
		Level:     ct.Level,
		Timestamp: ct.Timestamp,
	}

	// Copy byte slices
	if ct.C2 != nil {
		newCt.C2 = make([]byte, len(ct.C2))
		copy(newCt.C2, ct.C2)
	}

	if ct.IV != nil {
		newCt.IV = make([]byte, len(ct.IV))
		copy(newCt.IV, ct.IV)
	}

	if ct.MAC != nil {
		newCt.MAC = make([]byte, len(ct.MAC))
		copy(newCt.MAC, ct.MAC)
	}

	return newCt
}

// CopyReEncryptionKey deep-copies a re-encryption key
func CopyReEncryptionKey(rk *ReEncryptionKey) *ReEncryptionKey {
	if rk == nil {
		return nil
	}

	newRk := &ReEncryptionKey{
		Alpha:     new(big.Int).Set(rk.Alpha),
		Beta:      CopyECPoint(rk.Beta),
		FromID:    rk.FromID,
		ToID:      rk.ToID,
		CreatedAt: rk.CreatedAt,
		ExpiresAt: rk.ExpiresAt,
	}

	if rk.MAC != nil {
		newRk.MAC = make([]byte, len(rk.MAC))
		copy(newRk.MAC, rk.MAC)
	}

	return newRk
}