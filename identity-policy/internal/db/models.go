package db
import (
    "encoding/json"
    "fmt"
)
// UserIdentityInfo user identity information structure
type UserIdentityInfo struct {
    Username        string
    OffChainID      string
    OnChainIdentity string
    PseudonymBase   string
    PhasePseudonym  string // Phase-specific pseudonym (generated per policy)
    Role            string
    Phase           string // Phase information
    ReviewMode      string // Review mode (used only in the review phase)
    Attributes      map[string]string
}

// SaveUser saves user identity information to the database (backward compatible)
func SaveUser(user UserIdentityInfo) error {
    // Default to submission phase if none specified
    if user.Phase == "" {
        user.Phase = "SUBMISSION"
    }
    return SavePhaseUser(user)
}

// SavePhaseUser saves phase-specific user identity information to the database
func SavePhaseUser(user UserIdentityInfo) error {
    db, err := GetDB()
    if err != nil {
        return err
    }
    
    // Convert attributes to a JSON string
    attributesJSON, err := json.Marshal(user.Attributes)
    if err != nil {
        return err
    }
    
    _, err = db.Exec(
        "INSERT OR REPLACE INTO users (username, off_chain_id, on_chain_identity, pseudonym_base, phase_pseudonym, role, phase, review_mode, attributes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        user.Username, user.OffChainID, user.OnChainIdentity, user.PseudonymBase, user.PhasePseudonym, user.Role, user.Phase, user.ReviewMode, string(attributesJSON),
    )
    return err
}

// GetUserByOffChainID gets user information by off-chain ID (backward compatible)
func GetUserByOffChainID(offChainID string) (*UserIdentityInfo, error) {
    return GetPhaseUserByOffChainID(offChainID, "SUBMISSION")
}

// GetPhaseUserByOffChainID gets user information by off-chain ID and phase
func GetPhaseUserByOffChainID(offChainID string, phase string) (*UserIdentityInfo, error) {
    db, err := GetDB()
    if err != nil {
        return nil, err
    }
    
    var user UserIdentityInfo
    var attributesJSON string
    
    err = db.QueryRow(
        "SELECT username, off_chain_id, on_chain_identity, pseudonym_base, phase_pseudonym, role, phase, review_mode, attributes FROM users WHERE off_chain_id = ? AND phase = ?",
        offChainID, phase,
    ).Scan(&user.Username, &user.OffChainID, &user.OnChainIdentity, &user.PseudonymBase, &user.PhasePseudonym, &user.Role, &user.Phase, &user.ReviewMode, &attributesJSON)
    
    if err != nil {
        return nil, fmt.Errorf("failed to query user: %w", err)
    }
    
    // Parse JSON attributes
    user.Attributes = make(map[string]string)
    err = json.Unmarshal([]byte(attributesJSON), &user.Attributes)
    if err != nil {
        return nil, fmt.Errorf("failed to parse user attributes: %w", err)
    }
    
    return &user, nil
}

// GetUserByOnChainID gets user information by on-chain ID (backward compatible)
func GetUserByOnChainID(onChainID string) (*UserIdentityInfo, error) {
    return GetPhaseUserByOnChainID(onChainID, "SUBMISSION")
}

// GetPhaseUserByOnChainID gets user information by on-chain ID and phase
func GetPhaseUserByOnChainID(onChainID string, phase string) (*UserIdentityInfo, error) {
    db, err := GetDB()
    if err != nil {
        return nil, err
    }
    
    var user UserIdentityInfo
    var attributesJSON string
    
    err = db.QueryRow(
        "SELECT username, off_chain_id, on_chain_identity, pseudonym_base, phase_pseudonym, role, phase, review_mode, attributes FROM users WHERE on_chain_identity = ? AND phase = ?",
        onChainID, phase,
    ).Scan(&user.Username, &user.OffChainID, &user.OnChainIdentity, &user.PseudonymBase, &user.PhasePseudonym, &user.Role, &user.Phase, &user.ReviewMode, &attributesJSON)
    
    if err != nil {
        return nil, fmt.Errorf("failed to query user: %w", err)
    }
    
    // Parse JSON attributes
    user.Attributes = make(map[string]string)
    err = json.Unmarshal([]byte(attributesJSON), &user.Attributes)
    if err != nil {
        return nil, fmt.Errorf("failed to parse user attributes: %w", err)
    }
    
    return &user, nil
}

// GetAllUsers returns all users
func GetAllUsers() ([]UserIdentityInfo, error) {
    db, err := GetDB()
    if err != nil {
        return nil, err
    }
    
    rows, err := db.Query("SELECT username, off_chain_id, on_chain_identity, pseudonym_base, phase_pseudonym, role, phase, review_mode, attributes FROM users")
    if err != nil {
        return nil, fmt.Errorf("failed to query all users: %w", err)
    }
    defer rows.Close()
    
    var users []UserIdentityInfo
    for rows.Next() {
        var user UserIdentityInfo
        var attributesJSON string
        
        err := rows.Scan(&user.Username, &user.OffChainID, &user.OnChainIdentity, &user.PseudonymBase, &user.PhasePseudonym, &user.Role, &user.Phase, &user.ReviewMode, &attributesJSON)
        if err != nil {
            return nil, fmt.Errorf("failed to read user data: %w", err)
        }
        
        // Parse JSON attributes
        user.Attributes = make(map[string]string)
        err = json.Unmarshal([]byte(attributesJSON), &user.Attributes)
        if err != nil {
            return nil, fmt.Errorf("failed to parse user attributes: %w", err)
        }
        
        users = append(users, user)
    }
    
    return users, nil
}

// GetUsersByPhase returns all users for a specific phase
func GetUsersByPhase(phase string) ([]UserIdentityInfo, error) {
    db, err := GetDB()
    if err != nil {
        return nil, err
    }
    
    rows, err := db.Query("SELECT username, off_chain_id, on_chain_identity, pseudonym_base, phase_pseudonym, role, phase, review_mode, attributes FROM users WHERE phase = ?", phase)
    if err != nil {
        return nil, fmt.Errorf("failed to query users by phase: %w", err)
    }
    defer rows.Close()
    
    var users []UserIdentityInfo
    for rows.Next() {
        var user UserIdentityInfo
        var attributesJSON string
        
        err := rows.Scan(&user.Username, &user.OffChainID, &user.OnChainIdentity, &user.PseudonymBase, &user.PhasePseudonym, &user.Role, &user.Phase, &user.ReviewMode, &attributesJSON)
        if err != nil {
            return nil, fmt.Errorf("failed to read user data: %w", err)
        }
        
        // Parse JSON attributes
        user.Attributes = make(map[string]string)
        err = json.Unmarshal([]byte(attributesJSON), &user.Attributes)
        if err != nil {
            return nil, fmt.Errorf("failed to parse user attributes: %w", err)
        }
        
        users = append(users, user)
    }
    
    return users, nil
}
// DebugPrintAllUsers prints all user records for debugging
func DebugPrintAllUsers() error {
    db, err := GetDB()
    if err != nil {
        return err
    }
    
    // Query all user records
    rows, err := db.Query("SELECT username, off_chain_id, on_chain_identity, pseudonym_base, phase_pseudonym, role, phase, review_mode, attributes FROM users")
    if err != nil {
        return fmt.Errorf("failed to query all users: %w", err)
    }
    defer rows.Close()
    
    fmt.Println("\n=== All user records ===")
    recordCount := 0
    for rows.Next() {
        recordCount++
        var username, offChainID, onChainIdentity, pseudonymBase, phasePseudonym, role, phase, reviewMode, attributesJSON string
        
        err := rows.Scan(&username, &offChainID, &onChainIdentity, &pseudonymBase, &phasePseudonym, &role, &phase, &reviewMode, &attributesJSON)
        if err != nil {
            return fmt.Errorf("failed to read user data: %w", err)
        }
        
        fmt.Printf("Record %d:\n", recordCount)
        fmt.Printf("  Username: %s\n", username)
        fmt.Printf("  Off-chain ID: %s\n", offChainID)
        fmt.Printf("  On-chain identity: %s\n", onChainIdentity)
        fmt.Printf("  Pseudonym base: %s\n", pseudonymBase)
        fmt.Printf("  Phase pseudonym: %s\n", phasePseudonym)
        fmt.Printf("  Role: %s\n", role)
        fmt.Printf("  Phase: %s\n", phase)
        fmt.Printf("  Review mode: %s\n", reviewMode)
        fmt.Printf("  Attributes: %s\n", attributesJSON)
        fmt.Println()
    }
    
    if recordCount == 0 {
        fmt.Println("No user records in the database!")
    } else {
        fmt.Printf("Found %d user records in total\n", recordCount)
    }
    
    return nil
}
