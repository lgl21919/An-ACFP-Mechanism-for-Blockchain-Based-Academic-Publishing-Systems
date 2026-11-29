package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"time"
)

// Main function: demonstrate the full academic publishing system flow
func main() {
	fmt.Println("=== Academic Publishing System Demo ===")

	// 1. Initialize client
	fmt.Println("\n1. Initializing blockchain client...")
	client, err := NewAcademicPublishingClient()
	if err != nil {
		log.Fatalf("Failed to initialize client: %v", err)
	}
	defer client.Close()
	fmt.Println("✓ Client initialized successfully")

	// 2. Author submits paper
	fmt.Println("\n2. Author submitting paper...")
	paperID := fmt.Sprintf("paper_%d", time.Now().Unix())
	authorIdentity := "author_zhang_123456" // Assume this is the author's on-chain identity

	// Simulate PDF content (in practice this should be a hash of the file content)
	pdfContent := "This is the Base64 encoding of the paper PDF content"
	contentHash := base64.StdEncoding.EncodeToString([]byte(pdfContent))

	paper := &Paper{
		PaperID:        paperID,
		Title:          "Privacy Protection in Blockchain-Based Academic Publishing",
		Abstract:       "This paper studies how to use blockchain technology to protect privacy in the academic publishing process...",
		ContentHash:    contentHash,
		AuthorIdentity: authorIdentity,
		Status:         string(StatusSubmitted),
		Phase:          string(PhaseSubmission),
		Metadata: map[string]string{
			"keywords": "blockchain,privacy protection,academic publishing",
			"language": "English",
			"pages":    "15",
		},
	}

	err = client.SubmitPaper(paper)
	if err != nil {
		log.Fatalf("Failed to submit paper: %v", err)
	}
	fmt.Printf("✓ Paper submitted successfully, ID: %s\n", paperID)

	// 3. Editor reads paper
	fmt.Println("\n3. Editor reading paper...")
	retrievedPaper, err := client.ReadPaper(paperID)
	if err != nil {
		log.Fatalf("Failed to read paper: %v", err)
	}
	fmt.Printf("✓ Paper read successfully: %s (status: %s, phase: %s)\n", 
		retrievedPaper.Title, retrievedPaper.Status, retrievedPaper.Phase)

	// 4. Editor updates paper status
	fmt.Println("\n4. Editor updating paper status...")
	editorIdentity := "editor_li_789012" // Assume this is the editor's on-chain identity
	err = client.UpdatePaperStatus(paperID, string(StatusUnderReview), editorIdentity)
	if err != nil {
		log.Fatalf("Failed to update paper status: %v", err)
	}
	fmt.Println("✓ Paper status updated to: UNDER_REVIEW")

	// 5. Update paper phase
	fmt.Println("\n5. Updating paper phase...")
	err = client.UpdatePaperPhase(paperID, string(PhaseReview))
	if err != nil {
		log.Fatalf("Failed to update paper phase: %v", err)
	}
	fmt.Println("✓ Paper phase updated to: REVIEW")

	// 6. Author sends message to editor
	fmt.Println("\n6. Author sending message to editor...")
	authorMessage := &Message{
		MessageID:    fmt.Sprintf("msg_%d_1", time.Now().Unix()),
		PaperID:      paperID,
		FromIdentity: authorIdentity,
		ToIdentity:   editorIdentity,
		Content:      "Could you please tell me the review progress of my paper?",
		MessageType:  "INQUIRY",
		Phase:        string(PhaseReview),
	}
	err = client.SendMessage(authorMessage)
	if err != nil {
		log.Fatalf("Failed to send message: %v", err)
	}
	fmt.Println("✓ Author message sent successfully")

	// 7. Editor replies to author
	fmt.Println("\n7. Editor replying to author...")
	editorMessage := &Message{
		MessageID:    fmt.Sprintf("msg_%d_2", time.Now().Unix()),
		PaperID:      paperID,
		FromIdentity: editorIdentity,
		ToIdentity:   authorIdentity,
		Content:      "Your paper has been assigned to reviewers; the initial review is expected within two weeks.",
		MessageType:  "REPLY",
		Phase:        string(PhaseReview),
	}
	err = client.SendMessage(editorMessage)
	if err != nil {
		log.Fatalf("Failed to send message: %v", err)
	}
	fmt.Println("✓ Editor reply sent successfully")

	// 8. Query paper message list
	fmt.Println("\n8. Querying paper message list...")
	messages, err := client.GetMessagesByPaper(paperID)
	if err != nil {
		log.Fatalf("Failed to get messages: %v", err)
	}
	fmt.Printf("✓ Retrieved %d messages:\n", len(messages))
	for i, msg := range messages {
		fmt.Printf("  Message %d: from %s to %s - %s\n", 
			i+1, msg.FromIdentity, msg.ToIdentity, msg.Content)
	}

	// 9. Query author's paper list
	fmt.Println("\n9. Querying author's paper list...")
	authorPapers, err := client.GetPapersByAuthor(authorIdentity)
	if err != nil {
		log.Fatalf("Failed to get author's paper list: %v", err)
	}
	fmt.Printf("✓ Author has %d papers\n", len(authorPapers))
	for i, p := range authorPapers {
		fmt.Printf("  Paper %d: %s (ID: %s)\n", i+1, p.Title, p.PaperID)
	}

	// 10. Query paper history
	fmt.Println("\n10. Querying paper history...")
	history, err := client.GetPaperHistory(paperID)
	if err != nil {
		log.Fatalf("Failed to get paper history: %v", err)
	}
	fmt.Printf("✓ Paper history has %d records\n", len(history))

	// 11. Query all papers
	fmt.Println("\n11. Querying all papers...")
	allPapers, err := client.GetAllPapers()
	if err != nil {
		log.Fatalf("Failed to get all papers: %v", err)
	}
	fmt.Printf("✓ System has %d papers in total\n", len(allPapers))

	fmt.Println("\n=== Demo complete ===")
}

// To resolve JSON tag inconsistency between chaincode and client, we modify the Paper and Message structs
// to ensure compatibility with uppercase field names in the chaincode

// Paper paper information - JSON tags modified to match chaincode
type Paper struct {
    PaperID        string            `json:"PaperID"`        // uppercase to match chaincode
    Title          string            `json:"Title"`          // uppercase to match chaincode
    Abstract       string            `json:"Abstract"`       // uppercase to match chaincode
    Content        string            `json:"Content"`        // uppercase to match chaincode
    ContentHash    string            `json:"ContentHash"`    // uppercase to match chaincode
    AuthorID       string            `json:"AuthorID"`       // uppercase to match chaincode
    AuthorIdentity string            `json:"AuthorIdentity"` // uppercase to match chaincode
    Status         string            `json:"Status"`         // uppercase to match chaincode
    Phase          string            `json:"Phase"`          // uppercase to match chaincode
    SubmittedAt    string            `json:"SubmittedAt"`    // uppercase to match chaincode
    UpdatedAt      string            `json:"UpdatedAt"`      // uppercase to match chaincode
    Metadata       map[string]string `json:"Metadata,omitempty"` // uppercase to match chaincode, with omitempty
}

// UnmarshalJSON custom deserialization to handle Metadata being null
func (p *Paper) UnmarshalJSON(data []byte) error {
	// Create an anonymous struct same as Paper but Metadata can be null
	type PaperAlias Paper
	aux := struct {
		Metadata json.RawMessage `json:"Metadata"`
		*PaperAlias
	}{
		PaperAlias: (*PaperAlias)(p),
	}

	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}

	// If Metadata is null or empty, initialize as empty map
	if len(aux.Metadata) == 0 || string(aux.Metadata) == "null" {
		p.Metadata = make(map[string]string)
	} else {
		// Otherwise parse normally
		if err := json.Unmarshal(aux.Metadata, &p.Metadata); err != nil {
			return err
		}
	}

	return nil
}

// Message message interaction - JSON tags modified to match chaincode
type Message struct {
	MessageID    string `json:"MessageID"`    // uppercase to match chaincode
	PaperID      string `json:"PaperID"`      // uppercase to match chaincode
	FromUserID   string `json:"fromUserID"`   // keep lowercase, used off-chain
	FromIdentity string `json:"FromIdentity"` // uppercase to match chaincode
	ToUserID     string `json:"toUserID"`     // keep lowercase, used off-chain
	ToIdentity   string `json:"ToIdentity"`   // uppercase to match chaincode
	Content      string `json:"Content"`      // uppercase to match chaincode
	MessageType  string `json:"MessageType"`  // uppercase to match chaincode
	Timestamp    string `json:"Timestamp"`    // uppercase to match chaincode
	Phase        string `json:"Phase"`        // uppercase to match chaincode
}

// Transaction transaction record - JSON tags modified to match chaincode
type Transaction struct {
	TxID         string            `json:"TxID"`         // uppercase to match chaincode
	PaperID      string            `json:"PaperID"`      // uppercase to match chaincode
	UserID       string            `json:"userID"`       // keep lowercase, used off-chain
	UserIdentity string            `json:"UserIdentity"` // uppercase to match chaincode
	Action       string            `json:"Action"`       // uppercase to match chaincode
	Phase        string            `json:"Phase"`        // uppercase to match chaincode
	Timestamp    string            `json:"Timestamp"`    // uppercase to match chaincode
	Data         map[string]string `json:"Data"`         // uppercase to match chaincode
}

// UnmarshalJSON custom deserialization to handle Data being null
func (t *Transaction) UnmarshalJSON(data []byte) error {
	// Create an anonymous struct same as Transaction but Data can be null
	type TransactionAlias Transaction
	aux := struct {
		Data json.RawMessage `json:"Data"`
		*TransactionAlias
	}{
		TransactionAlias: (*TransactionAlias)(t),
	}

	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}

	// If Data is null or empty, initialize as empty map
	if len(aux.Data) == 0 || string(aux.Data) == "null" {
		t.Data = make(map[string]string)
	} else {
		// Otherwise parse normally
		if err := json.Unmarshal(aux.Data, &t.Data); err != nil {
			return err
		}
	}

	return nil
}

// Keep original enum type definitions for use in main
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
