package datapolicy

import (
	"privacy-protection/adaptive/pkg/context"
	"privacy-protection/adaptive/pkg/reasoning"
	"github.com/tap-thesis/privacy-protection-data/pkg/types"
	"fmt"
)

// DataPolicyManager data protection policy manager interface
type DataPolicyManager interface {
	// GetEncryptionPolicy returns the encryption policy for a phase and data type
	GetEncryptionPolicy(phase types.PublishingPhase, dataType string) (EncryptionPolicy, error)
	
	// EncryptData encrypts data for a phase, data type, and participants
	EncryptData(data []byte, phase types.PublishingPhase, dataType string, participants []string) ([]byte, map[string][]byte, error)
	
	// DecryptData decrypts data for a phase, data type, and participant
	DecryptData(encryptedData []byte, metadata map[string][]byte, phase types.PublishingPhase, dataType string, participantID string) ([]byte, error)
}

// EncryptionPolicy encryption policy interface
type EncryptionPolicy interface {
	// Encrypt encrypts data
	Encrypt(data []byte, participants []string) ([]byte, map[string][]byte, error)
	
	// Decrypt decrypts data
	Decrypt(encryptedData []byte, metadata map[string][]byte, participantID string) ([]byte, error)
	
	// GetPolicyType returns the policy type
	GetPolicyType() string
}

// Data type constants (legacy compatibility)
const (
	DataTypePaper   = "PAPER"
	DataTypeMessage = "MESSAGE"
)

// Use data types defined in the types package
var (
	DataTypeManuscript          = string(types.DataTypeManuscript)
	DataTypeEncryptionKey       = string(types.DataTypeEncryptionKey)
	DataTypeSupplementaryData   = string(types.DataTypeSupplementaryData)
	DataTypeFinalRecommendation = string(types.DataTypeFinalRecommendation)
)

// EnhancedDataPolicyManager enhanced data protection policy manager implementation
type EnhancedDataPolicyManager struct {
	policies map[string]EncryptionPolicy // policy map
	// Supports multi-policy selection by security level
	policySelectors map[string]func(level types.DataSecurityLevel) EncryptionPolicy
	dappPolicies    map[string]EncryptionPolicy // DAPP policy name → encryption policy instance
	adaptive        *reasoning.AdaptiveCoordinator
}

// NewEnhancedDataPolicyManager creates a new enhanced data protection policy manager
func NewEnhancedDataPolicyManager() *EnhancedDataPolicyManager {
	ecdhPolicy := NewECDHEncryptionPolicy()
	sssPolicy := NewSSSEncryptionPolicy()
	prePolicy := NewProxyReEncryptionPolicy()
	publicPolicy := NewPublicEncryptionPolicy()
	mpcPolicy := NewMPCEncryptionPolicy()

	manager := &EnhancedDataPolicyManager{
		policies:        make(map[string]EncryptionPolicy),
		policySelectors: make(map[string]func(level types.DataSecurityLevel) EncryptionPolicy),
		dappPolicies: map[string]EncryptionPolicy{
			reasoning.DAPPECDH:   ecdhPolicy,
			reasoning.DAPPSSS:    sssPolicy,
			reasoning.DAPPPRE:    prePolicy,
			reasoning.DAPPMPC:    mpcPolicy,
			reasoning.DAPPPublic: publicPolicy,
		},
		adaptive: loadAdaptiveCoordinator(),
	}

	// ========== Submission phase (SUBMISSION) ==========
	// Manuscript: Level 1/2, ECDH/SSS
	// Level 1 uses ECDH; Level 2 uses SSS
	manager.policySelectors[getPolicyKey(types.PhaseSubmission, DataTypeManuscript)] = func(level types.DataSecurityLevel) EncryptionPolicy {
		if level == types.DataSecLevel1 {
			return ecdhPolicy
		}
		return sssPolicy // Level 2 defaults to SSS
	}
	manager.policies[getPolicyKey(types.PhaseSubmission, DataTypeManuscript)] = ecdhPolicy // default policy
	
	// Interactive Messages: Level 1/2, PRE/ECDH
	// Level 1 uses ECDH; Level 2 uses PRE
	manager.policySelectors[getPolicyKey(types.PhaseSubmission, DataTypeMessage)] = func(level types.DataSecurityLevel) EncryptionPolicy {
		if level == types.DataSecLevel1 {
			return ecdhPolicy
		}
		return prePolicy // Level 2 uses PRE
	}
	manager.policies[getPolicyKey(types.PhaseSubmission, DataTypeMessage)] = ecdhPolicy // default policy
	
	// encryption key: Level 1, PRE
	manager.policies[getPolicyKey(types.PhaseSubmission, DataTypeEncryptionKey)] = prePolicy
	
	// ========== Review phase (REVIEW) ==========
	// Review Manuscript: Level 1/2, ECDH/SSS
	manager.policySelectors[getPolicyKey(types.PhaseReview, DataTypeManuscript)] = func(level types.DataSecurityLevel) EncryptionPolicy {
		if level == types.DataSecLevel1 {
			return ecdhPolicy
		}
		return sssPolicy // Level 2 uses SSS
	}
	manager.policies[getPolicyKey(types.PhaseReview, DataTypeManuscript)] = ecdhPolicy // default policy
	
	// Supplementary Data: Level 1/2, PRE/ECDH
	manager.policySelectors[getPolicyKey(types.PhaseReview, DataTypeSupplementaryData)] = func(level types.DataSecurityLevel) EncryptionPolicy {
		if level == types.DataSecLevel1 {
			return ecdhPolicy
		}
		return prePolicy // Level 2 uses PRE
	}
	manager.policies[getPolicyKey(types.PhaseReview, DataTypeSupplementaryData)] = ecdhPolicy // default policy
	
	// Interactive Messages: Level 1/2, PRE/ECDH
	manager.policySelectors[getPolicyKey(types.PhaseReview, DataTypeMessage)] = func(level types.DataSecurityLevel) EncryptionPolicy {
		if level == types.DataSecLevel1 {
			return ecdhPolicy
		}
		return prePolicy // Level 2 uses PRE
	}
	manager.policies[getPolicyKey(types.PhaseReview, DataTypeMessage)] = ecdhPolicy // default policy
	
	// Final Recommendations/Votes: Level 1/2/3, PRE/ECDH/MPC
	manager.policySelectors[getPolicyKey(types.PhaseReview, DataTypeFinalRecommendation)] = func(level types.DataSecurityLevel) EncryptionPolicy {
		switch level {
		case types.DataSecLevel1:
			return ecdhPolicy
		case types.DataSecLevel2:
			return prePolicy
		case types.DataSecLevel3:
			return mpcPolicy
		default:
			return ecdhPolicy
		}
	}
	manager.policies[getPolicyKey(types.PhaseReview, DataTypeFinalRecommendation)] = ecdhPolicy // default policy
	
	// encryption key: Level 1, PRE
	manager.policies[getPolicyKey(types.PhaseReview, DataTypeEncryptionKey)] = prePolicy
	
	// ========== Publication phase (PUBLICATION) ==========
	// Published Manuscript: Level 1/2, ECDH/SSS
	manager.policySelectors[getPolicyKey(types.PhasePublication, DataTypeManuscript)] = func(level types.DataSecurityLevel) EncryptionPolicy {
		if level == types.DataSecLevel1 {
			return ecdhPolicy
		}
		return sssPolicy // Level 2 uses SSS
	}
	manager.policies[getPolicyKey(types.PhasePublication, DataTypeManuscript)] = ecdhPolicy // default policy
	
	// Interactive Messages: Level 0, Public
	manager.policies[getPolicyKey(types.PhasePublication, DataTypeMessage)] = publicPolicy
	
	// encryption key: Level 1, PRE
	manager.policies[getPolicyKey(types.PhasePublication, DataTypeEncryptionKey)] = prePolicy
	
	// ========== Legacy compatibility ==========
	// Keep support for legacy data types
	manager.policies[getPolicyKey(types.PhaseSubmission, DataTypePaper)] = ecdhPolicy
	manager.policies[getPolicyKey(types.PhaseReview, DataTypePaper)] = sssPolicy
	manager.policies[getPolicyKey(types.PhasePublication, DataTypePaper)] = publicPolicy
	
	return manager
}

// builds the policy map key
func getPolicyKey(phase types.PublishingPhase, dataType string) string {
	return string(phase) + "_" + dataType
}

// GetEncryptionPolicy returns the encryption policy for a phase and data type
// If no security level is specified, returns the default policy
func (m *EnhancedDataPolicyManager) GetEncryptionPolicy(phase types.PublishingPhase, dataType string) (EncryptionPolicy, error) {
	return m.GetEncryptionPolicyWithLevel(phase, dataType, types.DataSecLevel1)
}

// GetEncryptionPolicyWithLevel returns encryption policy by phase, data type, and security level (adaptive DAPP)
func (m *EnhancedDataPolicyManager) GetEncryptionPolicyWithLevel(phase types.PublishingPhase, dataType string, level types.DataSecurityLevel) (EncryptionPolicy, error) {
	if m.adaptive != nil {
		dec, err := m.adaptive.EvaluateDataPolicy(context.ContextInput{
			Phase:         string(phase),
			DataType:      dataType,
			SecurityLevel: int(level),
		})
		if err == nil && dec.DAPPStrategy != "" {
			if policy := m.policyFromDAPP(dec.DAPPStrategy); policy != nil {
				return policy, nil
			}
		}
	}

	key := getPolicyKey(phase, dataType)
	
	// Fallback: policy selector (multi-policy)
	if selector, exists := m.policySelectors[key]; exists {
		return selector(level), nil
	}
	
	policy, exists := m.policies[key]
	if !exists {
		return nil, fmt.Errorf("encryption policy not found for phase %s and data type %s", phase, dataType)
	}
	return policy, nil
}

// EvaluateAdaptivePolicy exposes DAPP adaptive decisions (for audit / API)
func (m *EnhancedDataPolicyManager) EvaluateAdaptivePolicy(phase types.PublishingPhase, dataType string, level types.DataSecurityLevel) (*reasoning.PolicyDecision, error) {
	if m.adaptive == nil {
		return nil, fmt.Errorf("adaptive coordinator not initialized")
	}
	return m.adaptive.EvaluateDataPolicy(context.ContextInput{
		Phase:         string(phase),
		DataType:      dataType,
		SecurityLevel: int(level),
	})
}

// EncryptData encrypts data for a phase, data type, and participants
func (m *EnhancedDataPolicyManager) EncryptData(data []byte, phase types.PublishingPhase, dataType string, participants []string) ([]byte, map[string][]byte, error) {
	return m.EncryptDataWithLevel(data, phase, dataType, participants, types.DataSecLevel1)
}

// EncryptDataWithLevel encrypts data by phase, data type, participants, and security level
func (m *EnhancedDataPolicyManager) EncryptDataWithLevel(data []byte, phase types.PublishingPhase, dataType string, participants []string, level types.DataSecurityLevel) ([]byte, map[string][]byte, error) {
	policy, err := m.GetEncryptionPolicyWithLevel(phase, dataType, level)
	if err != nil {
		return nil, nil, err
	}
	
	return policy.Encrypt(data, participants)
}

// DecryptData decrypts data for a phase, data type, and participant
func (m *EnhancedDataPolicyManager) DecryptData(encryptedData []byte, metadata map[string][]byte, phase types.PublishingPhase, dataType string, participantID string) ([]byte, error) {
	return m.DecryptDataWithLevel(encryptedData, metadata, phase, dataType, participantID, types.DataSecLevel1)
}

// DecryptDataWithLevel decrypts data by phase, data type, participant, and security level
func (m *EnhancedDataPolicyManager) DecryptDataWithLevel(encryptedData []byte, metadata map[string][]byte, phase types.PublishingPhase, dataType string, participantID string, level types.DataSecurityLevel) ([]byte, error) {
	policy, err := m.GetEncryptionPolicyWithLevel(phase, dataType, level)
	if err != nil {
		return nil, err
	}
	
	return policy.Decrypt(encryptedData, metadata, participantID)
}

// EncryptPaper encrypts a paper
func (m *EnhancedDataPolicyManager) EncryptPaper(data []byte, phase types.PublishingPhase, participants []string) ([]byte, map[string][]byte, error) {
	return m.EncryptData(data, phase, DataTypePaper, participants)
}

// DecryptPaper decrypts a paper
func (m *EnhancedDataPolicyManager) DecryptPaper(encryptedData []byte, metadata map[string][]byte, phase types.PublishingPhase, participantID string) ([]byte, error) {
	return m.DecryptData(encryptedData, metadata, phase, DataTypePaper, participantID)
}

// EncryptMessage encrypts a message
func (m *EnhancedDataPolicyManager) EncryptMessage(data []byte, phase types.PublishingPhase, participants []string) ([]byte, map[string][]byte, error) {
	return m.EncryptData(data, phase, DataTypeMessage, participants)
}

// DecryptMessage decrypts a message
func (m *EnhancedDataPolicyManager) DecryptMessage(encryptedData []byte, metadata map[string][]byte, phase types.PublishingPhase, participantID string) ([]byte, error) {
	return m.DecryptData(encryptedData, metadata, phase, DataTypeMessage, participantID)
}