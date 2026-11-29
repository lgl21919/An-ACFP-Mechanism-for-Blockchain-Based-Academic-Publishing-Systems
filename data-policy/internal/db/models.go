package db
import (
    "encoding/json"
    "fmt"
)
// UserIdentityInfo user identity information struct
type UserIdentityInfo struct {
    Username        string
    OffChainID      string
    OnChainIdentity string
    PseudonymBase   string
    Role            string
    Phase           string // phase information
    Attributes      map[string]string
}

// SaveUser saves user identity to the database (backward compatible)
func SaveUser(user UserIdentityInfo) error {
    // Default to submission phase if none specified
    if user.Phase == "" {
        user.Phase = "SUBMISSION"
    }
    return SavePhaseUser(user)
}

// SavePhaseUser saves phase-specific user identity to the database
func SavePhaseUser(user UserIdentityInfo) error {
    db, err := GetDB()
    if err != nil {
        return err
    }
    
    // Serialize attributes to JSON
    attributesJSON, err := json.Marshal(user.Attributes)
    if err != nil {
        return err
    }
    
    _, err = db.Exec(
        "INSERT OR REPLACE INTO users (username, off_chain_id, on_chain_identity, pseudonym_base, role, phase, attributes) VALUES (?, ?, ?, ?, ?, ?, ?)",
        user.Username, user.OffChainID, user.OnChainIdentity, user.PseudonymBase, user.Role, user.Phase, string(attributesJSON),
    )
    return err
}

// GetUserByOffChainID gets user by off-chain ID (backward compatible)
func GetUserByOffChainID(offChainID string) (*UserIdentityInfo, error) {
    return GetPhaseUserByOffChainID(offChainID, "SUBMISSION")
}

// GetPhaseUserByOffChainID gets user by off-chain ID and phase
func GetPhaseUserByOffChainID(offChainID string, phase string) (*UserIdentityInfo, error) {
    db, err := GetDB()
    if err != nil {
        return nil, err
    }
    
    var user UserIdentityInfo
    var attributesJSON string
    
    err = db.QueryRow(
        "SELECT username, off_chain_id, on_chain_identity, pseudonym_base, role, phase, attributes FROM users WHERE off_chain_id = ? AND phase = ?",
        offChainID, phase,
    ).Scan(&user.Username, &user.OffChainID, &user.OnChainIdentity, &user.PseudonymBase, &user.Role, &user.Phase, &attributesJSON)
    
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

// GetUserByOnChainID gets user by on-chain ID (backward compatible)
func GetUserByOnChainID(onChainID string) (*UserIdentityInfo, error) {
    return GetPhaseUserByOnChainID(onChainID, "SUBMISSION")
}

// GetPhaseUserByOnChainID gets user by on-chain ID and phase
func GetPhaseUserByOnChainID(onChainID string, phase string) (*UserIdentityInfo, error) {
    db, err := GetDB()
    if err != nil {
        return nil, err
    }
    
    var user UserIdentityInfo
    var attributesJSON string
    
    err = db.QueryRow(
        "SELECT username, off_chain_id, on_chain_identity, pseudonym_base, role, phase, attributes FROM users WHERE on_chain_identity = ? AND phase = ?",
        onChainID, phase,
    ).Scan(&user.Username, &user.OffChainID, &user.OnChainIdentity, &user.PseudonymBase, &user.Role, &user.Phase, &attributesJSON)
    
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

// GetAllUsers gets all users
func GetAllUsers() ([]UserIdentityInfo, error) {
    db, err := GetDB()
    if err != nil {
        return nil, err
    }
    
    rows, err := db.Query("SELECT username, off_chain_id, on_chain_identity, pseudonym_base, role, phase, attributes FROM users")
    if err != nil {
        return nil, fmt.Errorf("failed to query all users: %w", err)
    }
    defer rows.Close()
    
    var users []UserIdentityInfo
    for rows.Next() {
        var user UserIdentityInfo
        var attributesJSON string
        
        err := rows.Scan(&user.Username, &user.OffChainID, &user.OnChainIdentity, &user.PseudonymBase, &user.Role, &user.Phase, &attributesJSON)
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

// GetUsersByPhase gets all users for a phase
func GetUsersByPhase(phase string) ([]UserIdentityInfo, error) {
    db, err := GetDB()
    if err != nil {
        return nil, err
    }
    
    rows, err := db.Query("SELECT username, off_chain_id, on_chain_identity, pseudonym_base, role, phase, attributes FROM users WHERE phase = ?", phase)
    if err != nil {
        return nil, fmt.Errorf("failed to query users by phase: %w", err)
    }
    defer rows.Close()
    
    var users []UserIdentityInfo
    for rows.Next() {
        var user UserIdentityInfo
        var attributesJSON string
        
        err := rows.Scan(&user.Username, &user.OffChainID, &user.OnChainIdentity, &user.PseudonymBase, &user.Role, &user.Phase, &attributesJSON)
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

// GetUsersByRole gets users by role (returns the first match)
func GetUsersByRole(role string) ([]UserIdentityInfo, error) {
    db, err := GetDB()
    if err != nil {
        return nil, err
    }
    
    rows, err := db.Query("SELECT username, off_chain_id, on_chain_identity, pseudonym_base, role, phase, attributes FROM users WHERE role = ?", role)
    if err != nil {
        return nil, fmt.Errorf("failed to query users by role: %w", err)
    }
    defer rows.Close()
    
    var users []UserIdentityInfo
    for rows.Next() {
        var user UserIdentityInfo
        var attributesJSON string
        
        err := rows.Scan(&user.Username, &user.OffChainID, &user.OnChainIdentity, &user.PseudonymBase, &user.Role, &user.Phase, &attributesJSON)
        if err != nil {
            return nil, fmt.Errorf("failed to read user data: %w", err)
        }
        
        // Parse JSON attributes
        user.Attributes = make(map[string]string)
        if attributesJSON != "" {
            err = json.Unmarshal([]byte(attributesJSON), &user.Attributes)
            if err != nil {
                return nil, fmt.Errorf("failed to parse user attributes: %w", err)
            }
        } else {
            user.Attributes = make(map[string]string)
        }
        
        users = append(users, user)
    }
    
    return users, nil
}

// GetUserByRole gets the first user with the given role
func GetUserByRole(role string) (*UserIdentityInfo, error) {
    users, err := GetUsersByRole(role)
    if err != nil {
        return nil, err
    }
    if len(users) == 0 {
        return nil, fmt.Errorf("no user found with role %s", role)
    }
    return &users[0], nil
}
// DebugPrintAllUsers prints all user records for debugging
func DebugPrintAllUsers() error {
    db, err := GetDB()
    if err != nil {
        return err
    }
    
    // Query all user records
    rows, err := db.Query("SELECT username, off_chain_id, on_chain_identity, pseudonym_base, role, phase, attributes FROM users")
    if err != nil {
        return fmt.Errorf("failed to query all users: %w", err)
    }
    defer rows.Close()
    
    fmt.Println("\n=== All User Records ===")
    recordCount := 0
    for rows.Next() {
        recordCount++
        var username, offChainID, onChainIdentity, pseudonymBase, role, phase, attributesJSON string
        
        err := rows.Scan(&username, &offChainID, &onChainIdentity, &pseudonymBase, &role, &phase, &attributesJSON)
        if err != nil {
            return fmt.Errorf("failed to read user data: %w", err)
        }
        
        fmt.Printf("Record %d:\n", recordCount)
        fmt.Printf("  Username: %s\n", username)
        fmt.Printf("  Off-chain ID: %s\n", offChainID)
        fmt.Printf("  On-chain identity: %s\n", onChainIdentity)
        fmt.Printf("  Pseudonym base: %s\n", pseudonymBase)
        fmt.Printf("  Role: %s\n", role)
        fmt.Printf("  Phase: %s\n", phase)
        fmt.Printf("  Attributes: %s\n", attributesJSON)
        fmt.Println()
    }
    
    if recordCount == 0 {
        fmt.Println("No user records in the database!")
    } else {
        fmt.Printf("Found %d user record(s)\n", recordCount)
    }
    
    return nil
}