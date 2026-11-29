package main

import (
    "github.com/tap-thesis/privacy-protection-data/internal/blockchain"
    "github.com/tap-thesis/privacy-protection-data/internal/db"
    "github.com/tap-thesis/privacy-protection-data/pkg/types"
    "fmt"
    "log"
    "os"
    "strconv"
    "strings"
    "time"
)

func main() {
    fmt.Println("=== Academic Publishing System - Paper Management ===")

    // Connect to database
    _, err := db.InitDB("../identity_manager/academic_publishing.db")
    if err != nil {
        log.Fatalf("Failed to connect to database: %v", err)
    }
    defer db.CloseDB()

    // Debug: print all user records
    fmt.Println("\nDebug: printing all user records...")
    err = db.DebugPrintAllUsers()
    if err != nil {
        log.Fatalf("Debug print failed: %v", err)
    }
    
    // Try executing a direct SQL query
    fmt.Println("\nTrying direct SQL query...")
    dbInstance, err := db.GetDB()
    if err != nil {
        log.Fatalf("Failed to get database instance: %v", err)
    }
    
    debugAuthorID := "zhang4@tsinghua.edu.cn"
    debugPhase := "SUBMISSION"
    rows, err := dbInstance.Query("SELECT username FROM users WHERE off_chain_id = ? AND phase = ?", debugAuthorID, debugPhase)
    if err != nil {
        log.Fatalf("Direct query failed: %v", err)
    }
    defer rows.Close()
    
    foundUser := false
    for rows.Next() {
        foundUser = true
        var username string
        if err := rows.Scan(&username); err != nil {
            log.Fatalf("Failed to read query result: %v", err)
        }
        fmt.Printf("Found user: %s\n", username)
    }
    
    if !foundUser {
        fmt.Printf("User not found: off_chain_id = %s, phase = %s\n", debugAuthorID, debugPhase)
        
        // Try querying all zhang4@tsinghua.edu.cn users without phase filter
        fmt.Println("\nTrying to query all zhang4@tsinghua.edu.cn users without phase filter...")
        rows, err = dbInstance.Query("SELECT username, phase FROM users WHERE off_chain_id = ?", debugAuthorID)
        if err != nil {
            log.Fatalf("Query failed: %v", err)
        }
        defer rows.Close()
        
        foundAny := false
        for rows.Next() {
            foundAny = true
            var username, userPhase string
            if err := rows.Scan(&username, &userPhase); err != nil {
                log.Fatalf("Failed to read query result: %v", err)
            }
            fmt.Printf("Found user: %s, phase: %s\n", username, userPhase)
        }
        
        if !foundAny {
            fmt.Printf("No user with off_chain_id = %s exists in the database\n", debugAuthorID)
            
            // Try querying any users
            fmt.Println("\nTrying to query any users...")
            rows, err = dbInstance.Query("SELECT username, off_chain_id, phase FROM users LIMIT 5")
            if err != nil {
                log.Fatalf("Query failed: %v", err)
            }
            defer rows.Close()
            
            foundAny = false
            for rows.Next() {
                foundAny = true
                var username, offChainID, userPhase string
                if err := rows.Scan(&username, &offChainID, &userPhase); err != nil {
                    log.Fatalf("Failed to read query result: %v", err)
                }
                fmt.Printf("User: %s, off-chain ID: %s, phase: %s\n", username, offChainID, userPhase)
            }
            
            if !foundAny {
                fmt.Println("No user records in the database!")
            }
        }
    }

    // Step 1: Get author information
    fmt.Println("\n1. Getting author information...")
    authorOffChainID := "zhang@tsinghua.edu.cn"  // Use a known existing user
    phase := "SUBMISSION" // Specify the submission phase
    
    // Get author info for the specific phase from the database
    authorInfo, err := db.GetPhaseUserByOffChainID(authorOffChainID, phase)
    if err != nil {
        log.Fatalf("Failed to get author information: %v", err)
    }
    fmt.Printf("✓ Author information retrieved: %s (on-chain identity: %s, phase: %s)\n", 
        authorInfo.Username, authorInfo.OnChainIdentity, authorInfo.Phase)

    // Step 2: Initialize blockchain client
    fmt.Println("\n2. Initializing blockchain client...")
    
    // Initialize blockchain client with author information
    clientConfig := blockchain.BlockchainClientConfig{
        MSPID:       "Org1MSP",
        CryptoPath:  "../../../fabric-samples/test-network/organizations/peerOrganizations/org1.example.com",
        CertPath:    "../../../fabric-samples/test-network/organizations/peerOrganizations/org1.example.com/users/" + authorInfo.Username+ "@org1.example.com/msp/signcerts",
        KeyPath:     "../../../fabric-samples/test-network/organizations/peerOrganizations/org1.example.com/users/" + authorInfo.Username+ "@org1.example.com/msp/keystore",
        TLSCertPath: "../../../fabric-samples/test-network/organizations/peerOrganizations/org1.example.com/peers/peer0.org1.example.com/tls/ca.crt",
        PeerEndpoint: "dns:///localhost:7051",
        GatewayPeer:  "peer0.org1.example.com",
        ChannelName:  "mychannel",
        ChaincodeName: "basic",
    }
    
    blockchainClient, err := blockchain.NewClientWithConfig(clientConfig)
    if err != nil {
        log.Fatalf("Failed to initialize blockchain client: %v", err)
    }
    defer blockchainClient.Close()
    fmt.Println("✓ Blockchain client initialized successfully")

    // Step 3: Author submits paper
    fmt.Println("\n3. Author submitting paper...")
    
    // Read or create counter file
    counterFile := "paper_counter.txt"
    counter := 1
    
    // Try reading existing counter value
    data, err := os.ReadFile(counterFile)
    if err == nil {
        // File exists, read counter value
        counterStr := strings.TrimSpace(string(data))
        counter, err = strconv.Atoi(counterStr)
        if err != nil {
            counter = 1 // Reset to 1 if parsing fails
        } else {
            counter++ // Increment counter
        }
    }
    
    // Generate new paperID, keeping the original format and inserting a number after PAPER
    paperID := fmt.Sprintf("PAPER%d-%s", counter, authorInfo.OnChainIdentity[:8])
    
    // Save new counter value to file
    err = os.WriteFile(counterFile, []byte(strconv.Itoa(counter)), 0644)
    if err != nil {
        log.Printf("Warning: unable to save counter value: %v", err)
    }
    
    title := "Privacy Protection in Blockchain-Based Academic Publishing"
    abstract := "This paper proposes a blockchain-based privacy protection mechanism for academic publishing..."
    contentHash := "0x123456789abcdef"
    
    paper := &types.Paper{
        PaperID:        paperID,
        Title:          title,
        Abstract:       abstract,
        ContentHash:    contentHash,
        AuthorIdentity: authorInfo.OnChainIdentity,
        Status:         string(types.StatusSubmitted),
        Phase:          string(types.PhaseSubmission),
        Metadata: map[string]string{
            "keywords": "blockchain,privacy protection,academic publishing",
            "language": "English",
            "pages":    "15",
        },
    }
    
    err = blockchainClient.SubmitPaper(paper)
    if err != nil {
        log.Fatalf("Paper submission failed: %v", err)
    }
    fmt.Printf("✓ Paper submitted successfully, ID: %s\n", paperID)

    // Step 4: Query all papers
    fmt.Println("\n4. Querying all papers...")
    papers, err := blockchainClient.GetAllPapers()
    if err != nil {
        log.Fatalf("Failed to get all papers: %v", err)
    }
    fmt.Printf("✓ Successfully retrieved all papers, total: %d\n", len(papers))
    for i, p := range papers {
        fmt.Printf("  %d. %s (author: %s, phase: %s)\n", i+1, p.Title, p.AuthorIdentity, p.Phase)
    }

    // Step 5: Get editor information
    fmt.Println("\n5. Getting editor information...")
    editorOffChainID := "li@journal.com"
    // Also specify the submission phase
    editorInfo, err := db.GetPhaseUserByOffChainID(editorOffChainID, phase)
    if err != nil {
        log.Printf("Warning: failed to get editor information: %v, using simulated editor identity", err)
        editorInfo = &db.UserIdentityInfo{
            OnChainIdentity: "editor_li_789012", // Use simulated editor identity
            Phase:           phase,
        }
    } else {
        fmt.Printf("✓ Editor information retrieved: %s (on-chain identity: %s, phase: %s)\n", 
            editorInfo.Username, editorInfo.OnChainIdentity, editorInfo.Phase)
    }

    // Step 6: Author sends message to editor
    fmt.Println("\n6. Author sending message to editor...")
    authorMessage := &types.Message{
        MessageID:    fmt.Sprintf("msg_%d_1", time.Now().Unix()),
        PaperID:      paperID,
        FromIdentity: authorInfo.OnChainIdentity,
        ToIdentity:   editorInfo.OnChainIdentity,
        Content:      "Could you please tell me the review progress of my paper?",
        MessageType:  "INQUIRY",
        Phase:        phase,
    }
    err = blockchainClient.SendMessage(authorMessage)
    if err != nil {
        log.Fatalf("Failed to send message: %v", err)
    }
    fmt.Println("✓ Author message sent successfully")

    // Step 7: Editor replies to author
    fmt.Println("\n7. Editor replying to author...")
    editorMessage := &types.Message{
        MessageID:    fmt.Sprintf("msg_%d_2", time.Now().Unix()),
        PaperID:      paperID,
        FromIdentity: editorInfo.OnChainIdentity,
        ToIdentity:   authorInfo.OnChainIdentity,
        Content:      "Your paper has been assigned to reviewers; the initial review is expected within two weeks.",
        MessageType:  "REPLY",
        Phase:        phase,
    }
    err = blockchainClient.SendMessage(editorMessage)
    if err != nil {
        log.Fatalf("Failed to send message: %v", err)
    }
    fmt.Println("✓ Editor reply sent successfully")

    // Step 8: Query paper message list
    fmt.Println("\n8. Querying paper message list...")
    messages, err := blockchainClient.GetMessagesByPaper(paperID)
    if err != nil {
        log.Fatalf("Failed to get messages: %v", err)
    }
    fmt.Printf("✓ Retrieved %d messages:\n", len(messages))
    for i, msg := range messages {
        fmt.Printf("  Message %d: from %s to %s - %s\n", 
            i+1, msg.FromIdentity, msg.ToIdentity, msg.Content)
    }

    fmt.Println("\n=== Paper management complete ===")
}
