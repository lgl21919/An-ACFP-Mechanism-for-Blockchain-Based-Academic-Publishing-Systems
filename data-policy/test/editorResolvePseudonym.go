func editorResolvePseudonym(ipm *EnhancedIdentityPolicyManager) {
    // Editor needs to know the reviewer's real identity
    pseudonym := "reviewer_c8f2a1e9b5"
    
    realUserID, err := ipm.ResolvePseudonym(pseudonym, RoleEditor)
    if err != nil {
        fmt.Printf("Resolution failed: %v\n", err)
        return
    }
    
    fmt.Printf("Pseudonym %s maps to real user: %s\n", pseudonym, realUserID)
    
    // Get user mapping information
    userMapping, _ := ipm.GetUserMapping(realUserID)
    fmt.Printf("User on-chain identity: %s\n", userMapping.OnChainIdentity)
}
