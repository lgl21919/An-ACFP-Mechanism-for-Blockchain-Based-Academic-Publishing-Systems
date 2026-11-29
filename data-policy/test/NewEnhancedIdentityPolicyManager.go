package main
func main() {
    ipm := NewEnhancedIdentityPolicyManager()
    
    // User registration
    userAttributes := map[string]string{
        "name":        "Prof. Zhang",
        "institution": "Tsinghua University",
        "email":       "zhang@tsinghua.edu.cn",
        "expertise":   "blockchain,cryptography",
    }
    
    mapping, err := ipm.RegisterUser("zhang_prof_001", userAttributes)
    if err != nil {
        panic(err)
    }
    
    fmt.Printf("On-chain identity: %s\n", mapping.OnChainIdentity)
    fmt.Printf("Pseudonym base: %s\n", mapping.PseudonymBase)
}
