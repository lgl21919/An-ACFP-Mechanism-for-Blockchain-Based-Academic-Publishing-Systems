package identitypolicy

import (
    "crypto/sha256"
    "encoding/hex"
    //"encoding/json"
    "privacy-protection/adaptive/pkg/context"
    "privacy-protection/adaptive/pkg/reasoning"
    "github.com/tap-thesis/privacy-protection-identity/pkg/types"
    "fmt"
    "sync"
    "time"
)

// UserIdentityMapping off-chain to on-chain identity mapping
type UserIdentityMapping struct {
    OffChainUserID string    `json:"offChainUserID"` // off-chain real identity ID
    OnChainIdentity string   `json:"onChainIdentity"` // fixed on-chain identity
    PseudonymBase   string   `json:"pseudonymBase"`   // pseudonym generation base
    CreatedAt       time.Time `json:"createdAt"`
    LastAccessed    time.Time `json:"lastAccessed"`
}

// PhaseSpecificIdentity phase-specific identity
type PhaseSpecificIdentity struct {
    Phase           types.PublishingPhase `json:"phase"`
    PaperID         string          `json:"paperID"`
    Pseudonym       string          `json:"pseudonym"`
    Visibility      types.IdentityVisibility `json:"visibility"`
    ContextHash     string          `json:"contextHash"` // context hash for consistency
}

// EnhancedIdentityPolicyManager enhanced identity policy manager
type EnhancedIdentityPolicyManager struct {
    policies []types.IdentityPolicy
    // identity mapping storage
    userMappings      map[string]*UserIdentityMapping    // offChainUserID -> UserIdentityMapping
    phaseIdentities   map[string]*PhaseSpecificIdentity  // contextHash -> PhaseSpecificIdentity
    pseudonymRegistry map[string]string                  // pseudonym -> offChainUserID (editor-accessible only)
    adaptive          *reasoning.AdaptiveCoordinator     // context-awareness + logical reasoning engine
    mutex             sync.RWMutex
}

func NewEnhancedIdentityPolicyManager() *EnhancedIdentityPolicyManager {
    return &EnhancedIdentityPolicyManager{
        policies: []types.IdentityPolicy{
            // Submission-phase policies
            {Phase: types.PhaseSubmission, Role: types.RoleAuthor, RequiredVisibility: types.VisibilityReal, 
             Description: "Authors must use real identity at submission"},
            {Phase: types.PhaseSubmission, Role: types.RoleEditor, RequiredVisibility: types.VisibilityReal, 
             Description: "Editors use real identity when handling submissions"},
            
            // Review-phase policies - double-blind mode
            {Phase: types.PhaseReview, Role: types.RoleAuthor, RequiredVisibility: types.VisibilityPseudonym, 
             Description: "Authors use pseudonyms in double-blind review", ReviewMode: types.ReviewModeDoubleBlind},
            {Phase: types.PhaseReview, Role: types.RoleReviewer, RequiredVisibility: types.VisibilityPseudonym, 
             Description: "Reviewers use pseudonyms in double-blind review", ReviewMode: types.ReviewModeDoubleBlind},
            {Phase: types.PhaseReview, Role: types.RoleEditor, RequiredVisibility: types.VisibilityReal, 
             Description: "Editors use real identity in double-blind review management", ReviewMode: types.ReviewModeDoubleBlind},
            
            // Review-phase policies - single-blind mode
            {Phase: types.PhaseReview, Role: types.RoleAuthor, RequiredVisibility: types.VisibilityReal, 
             Description: "Authors use real identity in single-blind review", ReviewMode: types.ReviewModeSingleBlind},
            {Phase: types.PhaseReview, Role: types.RoleReviewer, RequiredVisibility: types.VisibilityPseudonym, 
             Description: "Reviewers use pseudonyms in single-blind review", ReviewMode: types.ReviewModeSingleBlind},
            {Phase: types.PhaseReview, Role: types.RoleEditor, RequiredVisibility: types.VisibilityReal, 
             Description: "Editors use real identity in single-blind review management", ReviewMode: types.ReviewModeSingleBlind},
            
            // Review-phase policies - open mode
            {Phase: types.PhaseReview, Role: types.RoleAuthor, RequiredVisibility: types.VisibilityReal, 
             Description: "Authors use real identity in open review", ReviewMode: types.ReviewModeOpen},
            {Phase: types.PhaseReview, Role: types.RoleReviewer, RequiredVisibility: types.VisibilityReal, 
             Description: "Reviewers use real identity in open review", ReviewMode: types.ReviewModeOpen},
            {Phase: types.PhaseReview, Role: types.RoleEditor, RequiredVisibility: types.VisibilityReal, 
             Description: "Editors use real identity in open review management", ReviewMode: types.ReviewModeOpen},
            
            // Publication-phase policies
            {Phase: types.PhasePublication, Role: types.RoleAuthor, RequiredVisibility: types.VisibilityReal, 
             Description: "Disclose author real identity at publication"},
            {Phase: types.PhasePublication, Role: types.RoleReviewer, RequiredVisibility: types.VisibilityReal, 
             Description: "Optionally acknowledge reviewers publicly"},
            {Phase: types.PhasePublication, Role: types.RoleEditor, RequiredVisibility: types.VisibilityReal, 
             Description: "Disclose editor real identity at publication"},
        },
        userMappings:      make(map[string]*UserIdentityMapping),
        phaseIdentities:   make(map[string]*PhaseSpecificIdentity),
        pseudonymRegistry: make(map[string]string),
        adaptive:          loadAdaptiveCoordinator(),
    }
}

// RegisterUser registers a user and creates an on-chain identity mapping
func (ipm *EnhancedIdentityPolicyManager) RegisterUser(offChainUserID string, userAttributes map[string]string) (*UserIdentityMapping, error) {
    ipm.mutex.Lock()
    defer ipm.mutex.Unlock()

    // Check whether the user is already registered
    if existing, exists := ipm.userMappings[offChainUserID]; exists {
        existing.LastAccessed = time.Now()
        return existing, nil
    }

    // Generate fixed on-chain identity
    onChainIdentity := ipm.generateOnChainIdentity(offChainUserID, userAttributes)
    
    // Generate pseudonym base
    pseudonymBase := ipm.generatePseudonymBase(offChainUserID)

    // Create mapping
    mapping := &UserIdentityMapping{
        OffChainUserID: offChainUserID,
        OnChainIdentity: onChainIdentity,
        PseudonymBase:   pseudonymBase,
        CreatedAt:       time.Now(),
        LastAccessed:    time.Now(),
    }

    // Store mapping
    ipm.userMappings[offChainUserID] = mapping
    ipm.pseudonymRegistry[onChainIdentity] = offChainUserID

    return mapping, nil
}

// GetOrCreatePhaseIdentity gets or creates a phase-specific identity
// reviewMode: required for the review phase; may be empty for other phases
func (ipm *EnhancedIdentityPolicyManager) GetOrCreatePhaseIdentity(
    offChainUserID string,
    userRole types.UserRole,
    phase types.PublishingPhase,
    paperID string,
    contextAttributes map[string]string,
    reviewMode types.ReviewMode,
) (*PhaseSpecificIdentity, error) {
    ipm.mutex.Lock()
    defer ipm.mutex.Unlock()

    // Verify the user is registered
    userMapping, exists := ipm.userMappings[offChainUserID]
    if !exists {
        return nil, fmt.Errorf("user not registered: %s", offChainUserID)
    }

    // If review phase, verify reviewMode is provided
    if phase == types.PhaseReview && reviewMode == "" {
        return nil, fmt.Errorf("review mode is required for review phase")
    }

    // Generate context hash (include review mode if review phase)
    contextHash := ipm.generateContextHash(offChainUserID, phase, paperID, userRole, reviewMode)
    
    // Check whether a phase identity already exists
    if phaseIdentity, exists := ipm.phaseIdentities[contextHash]; exists {
        phaseIdentity.Visibility = ipm.GetVisibilityPolicy(phase, userRole, reviewMode)
        return phaseIdentity, nil
    }

    // Get visibility policy
    visibility := ipm.GetVisibilityPolicy(phase, userRole, reviewMode)

    // Generate the corresponding identity identifier per policy
    var pseudonym string
    switch visibility {
    case types.VisibilityReal:
        pseudonym = userMapping.OnChainIdentity // use fixed on-chain identity
        
    case types.VisibilityPseudonym:
        pseudonym = ipm.generateDeterministicPseudonym(userMapping.PseudonymBase, phase, paperID, userRole)
        // Register pseudonym mapping (resolvable by editors only)
        ipm.pseudonymRegistry[pseudonym] = offChainUserID
        
    case types.VisibilityAnonymous:
        pseudonym = ipm.generateAnonymousIdentity(phase, paperID, userRole)
        // Anonymous identities are not registered in the mapping
    }

    // Create phase identity
    phaseIdentity := &PhaseSpecificIdentity{
        Phase:       phase,
        PaperID:     paperID,
        Pseudonym:   pseudonym,
        Visibility:  visibility,
        ContextHash: contextHash,
    }

    // Store phase identity
    ipm.phaseIdentities[contextHash] = phaseIdentity
    userMapping.LastAccessed = time.Now()

    return phaseIdentity, nil
}

// generateOnChainIdentity Generate fixed on-chain identity
func (ipm *EnhancedIdentityPolicyManager) generateOnChainIdentity(offChainUserID string, attributes map[string]string) string {
    // Generate a deterministic on-chain identity from the off-chain ID and related attributes
    data := offChainUserID
    if institution, exists := attributes["institution"]; exists {
        data += "|" + institution
    }
    if email, exists := attributes["email"]; exists {
        data += "|" + email
    }
    
    hash := sha256.Sum256([]byte(data))
    return "user_" + hex.EncodeToString(hash[:12]) // take the first 12 bytes
}

// generatePseudonymBase Generate pseudonym base
func (ipm *EnhancedIdentityPolicyManager) generatePseudonymBase(offChainUserID string) string {
    hash := sha256.Sum256([]byte(offChainUserID + "|pseudonym_base"))
    return hex.EncodeToString(hash[:16])
}

// generateDeterministicPseudonym generates a deterministic pseudonym
func (ipm *EnhancedIdentityPolicyManager) generateDeterministicPseudonym(
    pseudonymBase string,
    phase types.PublishingPhase,
    paperID string,
    role types.UserRole,
) string {
    // Generate a deterministic pseudonym from base + phase + paper + role
    context := fmt.Sprintf("%s|%s|%s", phase, paperID, role)
    data := pseudonymBase + "|" + context
    
    hash := sha256.Sum256([]byte(data))
    
    // Use different prefixes by role
    prefix := "user"
    switch role {
    case types.RoleAuthor:
        prefix = "author"
    case types.RoleReviewer:
        prefix = "reviewer"
    case types.RoleEditor:
        prefix = "editor"
    }
    
    return fmt.Sprintf("%s_%s", prefix, hex.EncodeToString(hash[:10]))
}

// generateAnonymousIdentity generates an anonymous identity
func (ipm *EnhancedIdentityPolicyManager) generateAnonymousIdentity(
    phase types.PublishingPhase,
    paperID string,
    role types.UserRole,
) string {
    // Generate a fully random anonymous identity
    randomData := fmt.Sprintf("%s|%s|%s|%d", phase, paperID, role, time.Now().UnixNano())
    hash := sha256.Sum256([]byte(randomData))
    return "anon_" + hex.EncodeToString(hash[:8])
}

// generateContextHash generates a context hash
func (ipm *EnhancedIdentityPolicyManager) generateContextHash(
    offChainUserID string,
    phase types.PublishingPhase,
    paperID string,
    role types.UserRole,
    reviewMode types.ReviewMode,
) string {
    // If review phase, include review mode in the hash
    if phase == types.PhaseReview {
        data := fmt.Sprintf("%s|%s|%s|%s|%s", offChainUserID, phase, paperID, role, reviewMode)
        hash := sha256.Sum256([]byte(data))
        return hex.EncodeToString(hash[:])
    }
    // Non-review phases do not include review mode
    data := fmt.Sprintf("%s|%s|%s|%s", offChainUserID, phase, paperID, role)
    hash := sha256.Sum256([]byte(data))
    return hex.EncodeToString(hash[:])
}

// GetVisibilityPolicy gets identity visibility policy (adaptive: Context-Awareness + Logical Reasoning)
func (ipm *EnhancedIdentityPolicyManager) GetVisibilityPolicy(phase types.PublishingPhase, role types.UserRole, reviewMode types.ReviewMode) types.IdentityVisibility {
    if ipm.adaptive != nil {
        dec, err := ipm.adaptive.EvaluateIdentityPolicy(context.ContextInput{
            Phase:      string(phase),
            Role:       string(role),
            ReviewMode: string(reviewMode),
        })
        if err == nil && dec.IAPPStrategy != "" {
            return mapIAPPToVisibility(dec.IAPPStrategy)
        }
    }
    return ipm.getVisibilityPolicyLegacy(phase, role, reviewMode)
}

// getVisibilityPolicyLegacy falls back to the built-in policy table (when adaptive config is unavailable)
func (ipm *EnhancedIdentityPolicyManager) getVisibilityPolicyLegacy(phase types.PublishingPhase, role types.UserRole, reviewMode types.ReviewMode) types.IdentityVisibility {
    for _, policy := range ipm.policies {
        if policy.Phase == phase && policy.Role == role {
            // If review phase, match the review mode
            if phase == types.PhaseReview {
                if policy.ReviewMode == reviewMode {
                    return policy.RequiredVisibility
                }
            } else {
                // For non-review phases, return the matching policy directly
                return policy.RequiredVisibility
            }
        }
    }
    return types.VisibilityAnonymous // default anonymous
}

// EvaluateAdaptivePolicy exposes IAPP adaptive decisions (Context-Awareness + Logical Reasoning)
func (ipm *EnhancedIdentityPolicyManager) EvaluateAdaptivePolicy(phase types.PublishingPhase, role types.UserRole, reviewMode types.ReviewMode) (*reasoning.PolicyDecision, error) {
    if ipm.adaptive == nil {
        return nil, fmt.Errorf("adaptive coordinator not initialized")
    }
    return ipm.adaptive.EvaluateIdentityPolicy(context.ContextInput{
        Phase:      string(phase),
        Role:       string(role),
        ReviewMode: string(reviewMode),
    })
}

// GetIdentityPolicy gets the complete identity policy information
// Input parameters are the same as GetOrCreatePhaseIdentity
func (ipm *EnhancedIdentityPolicyManager) GetIdentityPolicy(
    offChainUserID string,
    userRole types.UserRole,
    phase types.PublishingPhase,
    paperID string,
    contextAttributes map[string]string,
    reviewMode types.ReviewMode,
) (*types.IdentityPolicy, error) {
    ipm.mutex.RLock()
    defer ipm.mutex.RUnlock()

    // If review phase, verify reviewMode is provided
    if phase == types.PhaseReview && reviewMode == "" {
        return nil, fmt.Errorf("review mode is required for review phase")
    }

    // Find a matching policy
    for _, policy := range ipm.policies {
        if policy.Phase == phase && policy.Role == userRole {
            // If review phase, match the review mode
            if phase == types.PhaseReview {
                if policy.ReviewMode == reviewMode {
                    // Return a copy of the policy
                    return &types.IdentityPolicy{
                        Phase:              policy.Phase,
                        Role:               policy.Role,
                        RequiredVisibility: policy.RequiredVisibility,
                        Description:        policy.Description,
                        ReviewMode:         policy.ReviewMode,
                    }, nil
                }
            } else {
                // For non-review phases, return the matching policy directly
                return &types.IdentityPolicy{
                    Phase:              policy.Phase,
                    Role:               policy.Role,
                    RequiredVisibility: policy.RequiredVisibility,
                    Description:        policy.Description,
                    ReviewMode:         policy.ReviewMode,
                }, nil
            }
        }
    }
    
    // If no matching policy is found, return the default policy
    return &types.IdentityPolicy{
        Phase:              phase,
        Role:               userRole,
        RequiredVisibility: types.VisibilityAnonymous,
        Description:        "Default policy: anonymous identity",
        ReviewMode:         reviewMode,
    }, nil
}

// ResolvePseudonym resolves a pseudonym to a real identity (editor permission only)
func (ipm *EnhancedIdentityPolicyManager) ResolvePseudonym(pseudonym string, requesterRole types.UserRole) (string, error) {
    if requesterRole != types.RoleEditor {
        return "", fmt.Errorf("only editors can resolve pseudonyms")
    }
    
    ipm.mutex.RLock()
    defer ipm.mutex.RUnlock()
    
    offChainUserID, exists := ipm.pseudonymRegistry[pseudonym]
    if !exists {
        return "", fmt.Errorf("pseudonym not found: %s", pseudonym)
    }
    
    return offChainUserID, nil
}

// GetUserMapping gets user mapping information
func (ipm *EnhancedIdentityPolicyManager) GetUserMapping(offChainUserID string) (*UserIdentityMapping, error) {
    ipm.mutex.RLock()
    defer ipm.mutex.RUnlock()
    
    mapping, exists := ipm.userMappings[offChainUserID]
    if !exists {
        return nil, fmt.Errorf("user mapping not found: %s", offChainUserID)
    }
    
    return mapping, nil
}

// GetPhaseIdentityHistory gets the user's phase identity history
func (ipm *EnhancedIdentityPolicyManager) GetPhaseIdentityHistory(offChainUserID string) ([]*PhaseSpecificIdentity, error) {
    ipm.mutex.RLock()
    defer ipm.mutex.RUnlock()
    
    var history []*PhaseSpecificIdentity
    for _, phaseIdentity := range ipm.phaseIdentities {
        // Reverse lookup via the pseudonym registry
        if realID, exists := ipm.pseudonymRegistry[phaseIdentity.Pseudonym]; exists && realID == offChainUserID {
            history = append(history, phaseIdentity)
        }
    }
    
    return history, nil
}

// VerifyConsistency verifies identity consistency
// reviewMode: required for the review phase; may be empty for other phases
func (ipm *EnhancedIdentityPolicyManager) VerifyConsistency(offChainUserID, phase, paperID, role, expectedPseudonym string, reviewMode types.ReviewMode) bool {
    contextHash := ipm.generateContextHash(offChainUserID, types.PublishingPhase(phase), paperID, types.UserRole(role), reviewMode)
    
    ipm.mutex.RLock()
    defer ipm.mutex.RUnlock()
    
    phaseIdentity, exists := ipm.phaseIdentities[contextHash]
    if !exists {
        return false
    }
    
    return phaseIdentity.Pseudonym == expectedPseudonym
}