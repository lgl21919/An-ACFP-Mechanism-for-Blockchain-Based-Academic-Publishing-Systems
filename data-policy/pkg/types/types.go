package types

// UserRole user role enumeration
type UserRole string

const (
    RoleAuthor   UserRole = "AUTHOR"   // author
    RoleEditor   UserRole = "EDITOR"   // editor
    RoleReviewer UserRole = "REVIEWER" // reviewer
)

// IdentityVisibility identity visibility enumeration
type IdentityVisibility string

const (
    VisibilityReal      IdentityVisibility = "REAL_IDENTITY" // real identity
    VisibilityPseudonym IdentityVisibility = "PSEUDONYMOUS"  // pseudonym
    VisibilityAnonymous IdentityVisibility = "ANONYMOUS"     // anonymous
)

// IdentityPolicy identity policy
type IdentityPolicy struct {
    Phase              PublishingPhase    `json:"phase"`
    Role               UserRole           `json:"role"`
    RequiredVisibility IdentityVisibility `json:"requiredVisibility"`
    Description        string             `json:"description"`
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
	StatusSubmitted   PaperStatus = "SUBMITTED"     // submitted
	StatusUnderReview PaperStatus = "UNDER_REVIEW"  // under review
	StatusRevisionReq PaperStatus = "REVISION_REQ"  // revision required
	StatusAccepted    PaperStatus = "ACCEPTED"      // accepted
	StatusRejected    PaperStatus = "REJECTED"      // rejected
	StatusPublished   PaperStatus = "PUBLISHED"     // published
)

type PublishingPhase string

const (
	PhaseSubmission  PublishingPhase = "SUBMISSION"  // submission phase
	PhaseReview      PublishingPhase = "REVIEW"      // review phase
	PhasePublication PublishingPhase = "PUBLICATION" // publication phase
)

// DataSecurityLevel data security level enumeration
type DataSecurityLevel int

const (
	DataSecLevel0 DataSecurityLevel = 0 // no encryption (public)
	DataSecLevel1 DataSecurityLevel = 1 // basic encryption
	DataSecLevel2 DataSecurityLevel = 2 // advanced encryption
	DataSecLevel3 DataSecurityLevel = 3 // strong encryption
)

// DataType data type enumeration
type DataType string

const (
	DataTypeManuscript          DataType = "MANUSCRIPT"           // manuscript
	DataTypeMessage             DataType = "MESSAGE"              // interaction message
	DataTypeEncryptionKey       DataType = "ENCRYPTION_KEY"       // encryption key
	DataTypeSupplementaryData   DataType = "SUPPLEMENTARY_DATA"    // supplementary data
	DataTypeFinalRecommendation DataType = "FINAL_RECOMMENDATION" // final recommendation/vote
)
// Message message interaction - JSON tags aligned with chaincode
type Message struct {
	MessageID    string `json:"MessageID"`    // PascalCase to match chaincode
	PaperID      string `json:"PaperID"`      // PascalCase to match chaincode
	FromUserID   string `json:"fromUserID"`   // lowercase retained for off-chain use
	FromIdentity string `json:"FromIdentity"` // PascalCase to match chaincode
	ToUserID     string `json:"toUserID"`     // lowercase retained for off-chain use
	ToIdentity   string `json:"ToIdentity"`   // PascalCase to match chaincode
	Content      string `json:"Content"`      // PascalCase to match chaincode
	MessageType  string `json:"MessageType"`  // PascalCase to match chaincode
	Timestamp    string `json:"Timestamp"`    // PascalCase to match chaincode
	Phase        string `json:"Phase"`        // PascalCase to match chaincode
}

// Transaction transaction record - JSON tags aligned with chaincode
type Transaction struct {
	TxID         string            `json:"TxID"`         // PascalCase to match chaincode
	PaperID      string            `json:"PaperID"`      // PascalCase to match chaincode
	UserID       string            `json:"userID"`       // lowercase retained for off-chain use
	UserIdentity string            `json:"UserIdentity"` // PascalCase to match chaincode
	Action       string            `json:"Action"`       // PascalCase to match chaincode
	Phase        string            `json:"Phase"`        // PascalCase to match chaincode
	Timestamp    string            `json:"Timestamp"`    // PascalCase to match chaincode
	Data         map[string]string `json:"Data"`         // PascalCase to match chaincode
}
// Paper paper information - JSON tags aligned with chaincode
type Paper struct {
    PaperID        string            `json:"PaperID"`        // PascalCase to match chaincode
    Title          string            `json:"Title"`          // PascalCase to match chaincode
    Abstract       string            `json:"Abstract"`       // PascalCase to match chaincode
    Content        string            `json:"Content"`        // PascalCase to match chaincode
    ContentHash    string            `json:"ContentHash"`    // PascalCase to match chaincode
    AuthorID       string            `json:"AuthorID"`       // PascalCase to match chaincode
    AuthorIdentity string            `json:"AuthorIdentity"` // PascalCase to match chaincode
    Status         string            `json:"Status"`         // PascalCase to match chaincode
    Phase          string            `json:"Phase"`          // PascalCase to match chaincode
    SubmittedAt    string            `json:"SubmittedAt"`    // PascalCase to match chaincode
    UpdatedAt      string            `json:"UpdatedAt"`
	Version        int               `json:"Version"`      // PascalCase to match chaincode
    Metadata       map[string]string `json:"Metadata,omitempty"` // PascalCase to match chaincode; omitempty added
}

// Appended to the existing types.go file

// EncryptedData encrypted data structure
type EncryptedData struct {
	DataID       string              `json:"data_id"`
	PaperID      string              `json:"paper_id,omitempty"`
	FromUserID   string              `json:"fromUserID"`     // lowercase retained for off-chain use
	FromIdentity string              `json:"FromIdentity"`   // PascalCase to match chaincode
	ToUserIDs    []string            `json:"toUserIDs"`      // list for broadcast; lowercase retained for off-chain use
	ToIdentities []string            `json:"ToIdentities"`   // list for broadcast; PascalCase to match chaincode
	L1Content    []byte              `json:"l1_content"`     // Layer-1 encrypted content: re-encryption ciphertext or AES key
	L1Encrypted  bool                `json:"l1_encrypted"`   // whether L1 content is encrypted
	L1EncryptionType string          `json:"l1_encryption_type,omitempty"` // encryption type (Re-encry, Public)
	L2Content    []byte              `json:"l2_content,omitempty"` // Layer-2 encrypted content: AES-encrypted data
	L2Encrypted  bool                `json:"l2_encrypted"`   // whether L2 content is encrypted
	L2EncryptionType string          `json:"l2_encryption_type,omitempty"` // encryption type (e.g., ECDH, SSS)
	DataType     DataType            `json:"data_type,omitempty"` // data type
	SecurityLevel DataSecurityLevel  `json:"security_level,omitempty"` // data security level (0-3)
	Phase        PublishingPhase     `json:"phase"`
	Timestamp    int64               `json:"timestamp"`
	Metadata     map[string][]byte   `json:"metadata"`
	AccessControl map[string]string  `json:"access_control,omitempty"`  // access control information
}

// EncryptedPaper encrypted paper structure for blockchain storage
type EncryptedPaper struct {
	PaperID        string            `json:"PaperID"`        // PascalCase to match chaincode
	Version        int               `json:"Version"`        // version number
	Title          string            `json:"Title"`          // PascalCase to match chaincode
	Abstract       string            `json:"Abstract"`       // PascalCase to match chaincode
	ContentHash    string            `json:"ContentHash"`    // PascalCase to match chaincode
	AuthorID       string            `json:"AuthorID"`       // PascalCase to match chaincode
	AuthorIdentity string            `json:"AuthorIdentity"` // PascalCase to match chaincode
	FromUserID     string            `json:"fromUserID"`     // lowercase retained for off-chain use
	FromIdentity   string            `json:"FromIdentity"`   // PascalCase to match chaincode
	ToUserIDs      []string          `json:"toUserIDs"`      // list for broadcast; lowercase retained for off-chain use
	ToIdentities   []string          `json:"ToIdentities"`   // list for broadcast; PascalCase to match chaincode
	L1Content      []byte            `json:"l1_content"`     // Layer-1 encrypted content: re-encrypted AES key or key shares
	L1Encrypted    bool              `json:"l1_encrypted"`   // whether L1 content is encrypted
	L1EncryptionType string          `json:"l1_encryption_type,omitempty"` // encryption type (Re-encry, Public)
	L2Content      map[string][]byte `json:"l2_content,omitempty"` // Layer-2 encrypted content: key=user ID, value=re-encryption key for that user
	L2Encrypted    bool              `json:"l2_encrypted"`   // whether L2 content is encrypted
	L2EncryptionType string          `json:"l2_encryption_type,omitempty"` // encryption type (e.g., ECDH, SSS)
	DataType       DataType          `json:"data_type,omitempty"` // data type (e.g., MANUSCRIPT)
	SecurityLevel  DataSecurityLevel `json:"security_level,omitempty"` // data security level (0-3)
	Status         string            `json:"Status"`         // PascalCase to match chaincode
	Phase          string            `json:"Phase"`          // PascalCase to match chaincode
	SubmittedAt    string            `json:"SubmittedAt"`    // PascalCase to match chaincode
	UpdatedAt      string            `json:"UpdatedAt"`      // PascalCase to match chaincode
	Metadata       map[string][]byte `json:"Metadata,omitempty"` // encrypted metadata
	AccessControl  map[string]string `json:"AccessControl,omitempty"`  // access control information
}


// EncryptedMessage encrypted inter-user message
type EncryptedMessage struct {
	MessageID    string              `json:"message_id"`
	PaperID      string              `json:"paper_id,omitempty"`
	FromUserID   string              `json:"fromUserID"`     // lowercase retained for off-chain use
	FromIdentity string              `json:"FromIdentity"`   // PascalCase to match chaincode
	ToUserIDs    []string            `json:"toUserIDs"`      // list for broadcast; lowercase retained for off-chain use
	ToIdentities []string            `json:"ToIdentities"`   // list for broadcast; PascalCase to match chaincode
	L1Content    []byte              `json:"l1_content"`     // Layer-1 encrypted content: re-encryption ciphertext or AES key
	L1Encrypted  bool                `json:"l1_encrypted"`   // whether L1 content is encrypted
	L1EncryptionType string          `json:"l1_encryption_type,omitempty"` // encryption type (Re-encry, Public)
	L2Content    []byte              `json:"l2_content,omitempty"` // Layer-2 encrypted content: AES-encrypted data
	L2Encrypted  bool                `json:"l2_encrypted"`   // whether L2 content is encrypted
	L2EncryptionType string          `json:"l2_encryption_type,omitempty"` // encryption type (e.g., ECDH, SSS)
	DataType     DataType            `json:"data_type,omitempty"` // data type (MESSAGE, SUPPLEMENTARY_DATA, FINAL_RECOMMENDATION, etc.)
	SecurityLevel DataSecurityLevel  `json:"security_level,omitempty"` // data security level (0-3)
	Phase        PublishingPhase     `json:"phase"`
	Timestamp    int64               `json:"timestamp"`
	Metadata     map[string][]byte   `json:"metadata"`
	AccessControl map[string]string  `json:"access_control,omitempty"`  // access control information
}

// OrganizationInfo organization detail information
type OrganizationInfo struct {
    // Basic organization info
    OrgName    string `json:"org_name"`              // organization name (e.g., publisher, publishing group)
    OrgID      string `json:"org_id"`                // unique organization identifier
    OrgType    string `json:"org_type"`              // organization type (e.g., publisher, university)
    
    // Organization structure info
    Department string `json:"department,omitempty"`  // department (e.g., review dept, publishing dept)
    Branch     string `json:"branch,omitempty"`      // branch (e.g., Beijing office)
    Unit       string `json:"unit,omitempty"`        // unit
    
    // Position info
    Position        string `json:"position,omitempty"`        // position (e.g., review editor, editor-in-chief)
    Level           string `json:"level,omitempty"`           // level (e.g., junior, senior)
    Responsibilities string `json:"responsibilities,omitempty"` // scope of responsibilities
    
    // Other info
    JoinDate      string `json:"join_date,omitempty"`      // date joined the organization
    Certification  string `json:"certification,omitempty"`  // related certifications
    Status         string `json:"status,omitempty"`         // status (e.g., active, inactive)
    
    // Extensible fields for additional organization info
    ExtraInfo      map[string]string `json:"extra_info,omitempty"`
}

// UserIdentityInfo user identity information
type UserIdentityInfo struct {
    // Basic identity info
    Username        string            `json:"username,omitempty"`  // username (off-chain; plaintext not stored on-chain)
    HashedUsername  string            `json:"hashed_username"`     // hashed username (on-chain)
	OffChainID      string            `json:"off_chain_id"`        // off-chain ID
    OnChainIdentity string            `json:"on_chain_identity"`   // on-chain identity
    
    // Fabric-specific identity info
    MSPID           string            `json:"msp_id"`              // Membership Service Provider ID
    CertSerialNum   string            `json:"cert_serial_num,omitempty"` // certificate serial number
    PublicKey       string            `json:"public_key,omitempty"`      // user public key
    
    // Organization and role info
    OrgInfo         *OrganizationInfo `json:"org_info,omitempty"`        // organization info including name, unit, etc.
    Role            string            `json:"role"`                // user role
    Phase           string            `json:"phase"`               // phase information
    
    // Permissions and access control
    Channels        []string          `json:"channels,omitempty"`        // accessible channel list
    Contracts       []string          `json:"contracts,omitempty"`       // invokable contract list
    AccessLevel     int               `json:"access_level,omitempty"`    // access permission level
    
    // Certificate and time info
    CertValidFrom   int64             `json:"cert_valid_from,omitempty"` // certificate valid-from
    CertValidTo     int64             `json:"cert_valid_to,omitempty"`   // certificate valid-to
    RegisteredAt    int64             `json:"registered_at,omitempty"`   // registration time
    UpdatedAt       int64             `json:"updated_at,omitempty"`      // update time
    
    // Privacy and extension info
    PrivacyLevel    int               `json:"privacy_level,omitempty"`   // privacy protection level
    IsRevoked       bool              `json:"is_revoked,omitempty"`      // whether revoked
    Attributes      map[string]string `json:"attributes,omitempty"`      // custom attributes
    Salt            string            `json:"-"`                   // hash salt (not serialized)
}