// Author submission phase
func authorSubmissionExample(ipm *EnhancedIdentityPolicyManager) {
    phaseIdentity, err := ipm.GetOrCreatePhaseIdentity(
        "zhang_prof_001",
        RoleAuthor,
        PhaseSubmission,
        "paper_2024_001",
        nil,
    )
    if err != nil {
        panic(err)
    }
    
    fmt.Printf("Submission-phase identity: %s (visibility: %s)\n", 
        phaseIdentity.Pseudonym, phaseIdentity.Visibility)
    // Output: Submission-phase identity: user_a1b2c3d4e5f6 (visibility: REAL_IDENTITY)
}

// Same author, same paper — review phase
func authorReviewPhaseExample(ipm *EnhancedIdentityPolicyManager) {
    phaseIdentity, err := ipm.GetOrCreatePhaseIdentity(
        "zhang_prof_001", 
        RoleAuthor,
        PhaseReview,
        "paper_2024_001",
        nil,
    )
    
    fmt.Printf("Review-phase identity: %s (visibility: %s)\n",
        phaseIdentity.Pseudonym, phaseIdentity.Visibility)
    // Output: Review-phase identity: author_c8f2a1e9b5 (visibility: PSEUDONYMOUS)
}

// Verify consistency
func verifyConsistencyExample(ipm *EnhancedIdentityPolicyManager) {
    // The same user in the same context should get the same pseudonym
    phaseIdentity1, _ := ipm.GetOrCreatePhaseIdentity("zhang_prof_001", RoleAuthor, PhaseReview, "paper_2024_001", nil)
    phaseIdentity2, _ := ipm.GetOrCreatePhaseIdentity("zhang_prof_001", RoleAuthor, PhaseReview, "paper_2024_001", nil)
    
    fmt.Printf("Identity consistency: %t\n", phaseIdentity1.Pseudonym == phaseIdentity2.Pseudonym)
    // Output: Identity consistency: true
}
