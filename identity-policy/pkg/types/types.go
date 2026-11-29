package types

// UserRole user role enumeration
type UserRole string

const (
    RoleAuthor   UserRole = "AUTHOR"   // Author
    RoleEditor   UserRole = "EDITOR"   // Editor
    RoleReviewer UserRole = "REVIEWER" // Reviewer
)

// IdentityVisibility identity visibility enumeration
type IdentityVisibility string

const (
    VisibilityReal      IdentityVisibility = "REAL_IDENTITY" // Real identity
    VisibilityPseudonym IdentityVisibility = "PSEUDONYMOUS"  // Pseudonym
    VisibilityAnonymous IdentityVisibility = "ANONYMOUS"     // Anonymous
)

// IdentityPolicy identity policy
type IdentityPolicy struct {
    Phase              PublishingPhase    `json:"phase"`
    Role               UserRole           `json:"role"`
    RequiredVisibility IdentityVisibility `json:"requiredVisibility"`
    Description        string             `json:"description"`
    ReviewMode         ReviewMode         `json:"reviewMode,omitempty"` // Review mode (used only in the review phase)
}

// User user information
type User struct {
    UserID      string            `json:"userID"`
    Name        string            `json:"name"`
    Email       string            `json:"email"`
    Institution string            `json:"institution"`
    Role        UserRole          `json:"role"`
    Attributes  map[string]string `json:"attributes"`
    CreatedAt   string            `json:"createdAt"`
}

// PaperStatus paper status
type PaperStatus string

const (
	StatusSubmitted   PaperStatus = "SUBMITTED"     // Submitted
	StatusUnderReview PaperStatus = "UNDER_REVIEW"  // Under review
	StatusRevisionReq PaperStatus = "REVISION_REQ"  // Revision required
	StatusAccepted    PaperStatus = "ACCEPTED"      // Accepted
	StatusRejected    PaperStatus = "REJECTED"      // Rejected
	StatusPublished   PaperStatus = "PUBLISHED"     // Published
)

type PublishingPhase string

const (
	PhaseSubmission  PublishingPhase = "SUBMISSION"  // Submission phase
	PhaseReview      PublishingPhase = "REVIEW"      // Review phase
	PhasePublication PublishingPhase = "PUBLICATION" // Publication phase
)

// ReviewMode review mode enumeration
type ReviewMode string

const (
	ReviewModeDoubleBlind ReviewMode = "DOUBLE_BLIND" // Double-blind: author and reviewer identities hidden; editor identity visible
	ReviewModeSingleBlind ReviewMode = "SINGLE_BLIND" // Single-blind: reviewer identity hidden; author and editor identities visible
	ReviewModeOpen        ReviewMode = "OPEN"         // Open: reviewer, author, and editor identities all visible
)
// Message message interaction - JSON tags match chaincode
type Message struct {
	MessageID    string `json:"MessageID"`    // Uppercase to match chaincode
	PaperID      string `json:"PaperID"`      // Uppercase to match chaincode
	FromUserID   string `json:"fromUserID"`   // Keep lowercase for off-chain use
	FromIdentity string `json:"FromIdentity"` // Uppercase to match chaincode
	ToUserID     string `json:"toUserID"`     // Keep lowercase for off-chain use
	ToIdentity   string `json:"ToIdentity"`   // Uppercase to match chaincode
	Content      string `json:"Content"`      // Uppercase to match chaincode
	MessageType  string `json:"MessageType"`  // Uppercase to match chaincode
	Timestamp    string `json:"Timestamp"`    // Uppercase to match chaincode
	Phase        string `json:"Phase"`        // Uppercase to match chaincode
}

// Transaction transaction record - JSON tags match chaincode
type Transaction struct {
	TxID         string            `json:"TxID"`         // Uppercase to match chaincode
	PaperID      string            `json:"PaperID"`      // Uppercase to match chaincode
	UserID       string            `json:"userID"`       // Keep lowercase for off-chain use
	UserIdentity string            `json:"UserIdentity"` // Uppercase to match chaincode
	Action       string            `json:"Action"`       // Uppercase to match chaincode
	Phase        string            `json:"Phase"`        // Uppercase to match chaincode
	Timestamp    string            `json:"Timestamp"`    // Uppercase to match chaincode
	Data         map[string]string `json:"Data"`         // Uppercase to match chaincode
}
// Paper paper information - JSON tags match chaincode
type Paper struct {
    PaperID        string            `json:"PaperID"`        // Uppercase to match chaincode
    Title          string            `json:"Title"`          // Uppercase to match chaincode
    Abstract       string            `json:"Abstract"`       // Uppercase to match chaincode
    Content        string            `json:"Content"`        // Uppercase to match chaincode
    ContentHash    string            `json:"ContentHash"`    // Uppercase to match chaincode
    AuthorID       string            `json:"AuthorID"`       // Uppercase to match chaincode
    AuthorIdentity string            `json:"AuthorIdentity"` // Uppercase to match chaincode
    Status         string            `json:"Status"`         // Uppercase to match chaincode
    Phase          string            `json:"Phase"`          // Uppercase to match chaincode
    SubmittedAt    string            `json:"SubmittedAt"`    // Uppercase to match chaincode
    UpdatedAt      string            `json:"UpdatedAt"`      // Uppercase to match chaincode
    Metadata       map[string]string `json:"Metadata,omitempty"` // Uppercase to match chaincode; omitempty added
}
