package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"time"
)

// Main function: demonstrate the full academic publishing workflow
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

	// 2. Author submitting paper
	fmt.Println("\n2. Author submitting paper...")
	paperID := fmt.Sprintf("paper_%d", time.Now().Unix())
	authorIdentity := "author_zhang_123456" // assume this is the author's on-chain identity

	// Simulate PDF content (in production this should be a hash of the file content)
	pdfContent := "This is Base64-encoded PDF content of the paper"
	contentHash := base64.StdEncoding.EncodeToString([]byte(pdfContent))

	paper := &Paper{
		PaperID:        paperID,
		Title:          "Privacy Protection for Academic Publishing Based on Blockchain",
		Abstract:       "This paper studies how to use blockchain to protect privacy in academic publishing...",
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

	// 3. Editor reading paper
	fmt.Println("\n3. Editor reading paper...")
	retrievedPaper, err := client.ReadPaper(paperID)
	if err != nil {
		log.Fatalf("Failed to read paper: %v", err)
	}
	fmt.Printf("✓ Successfully read paper: %s (status: %s, phase: %s)\n", 
		retrievedPaper.Title, retrievedPaper.Status, retrievedPaper.Phase)

	// 4. Editor updating paper status
	fmt.Println("\n4. Editor updating paper status...")
	editorIdentity := "editor_li_789012" // assume this is the editor's on-chain identity
	err = client.UpdatePaperStatus(paperID, string(StatusUnderReview), editorIdentity)
	if err != nil {
		log.Fatalf("Failed to update paper status: %v", err)
	}
	fmt.Println("✓ Paper status updated to: UNDER_REVIEW")

	// 5. Updating paper phase
	fmt.Println("\n5. Updating paper phase...")
	err = client.UpdatePaperPhase(paperID, string(PhaseReview))
	if err != nil {
		log.Fatalf("Failed to update paper phase: %v", err)
	}
	fmt.Println("✓ Paper phase updated to: REVIEW")

	// 6. Author sending message to editor
	fmt.Println("\n6. Author sending message to editor...")
	authorMessage := &Message{
		MessageID:    fmt.Sprintf("msg_%d_1", time.Now().Unix()),
		PaperID:      paperID,
		FromIdentity: authorIdentity,
		ToIdentity:   editorIdentity,
		Content:      "Could you tell me the review progress of my paper?",
		MessageType:  "INQUIRY",
		Phase:        string(PhaseReview),
	}
	err = client.SendMessage(authorMessage)
	if err != nil {
		log.Fatalf("Failed to send message: %v", err)
	}
	fmt.Println("✓ Author message sent successfully")

	// 7. Editor replying to author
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

	// 8. Querying paper message list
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

	// 9. Querying author paper list
	fmt.Println("\n9. Querying author paper list...")
	authorPapers, err := client.GetPapersByAuthor(authorIdentity)
	if err != nil {
		log.Fatalf("Failed to get author paper list: %v", err)
	}
	fmt.Printf("✓ Author has %d papers in total\n", len(authorPapers))
	for i, p := range authorPapers {
		fmt.Printf("  Paper %d: %s (ID: %s)\n", i+1, p.Title, p.PaperID)
	}

	// 10. Querying paper history
	fmt.Println("\n10. Querying paper history...")
	history, err := client.GetPaperHistory(paperID)
	if err != nil {
		log.Fatalf("Failed to get paper history: %v", err)
	}
	fmt.Printf("✓ Paper history has %d records\n", len(history))

	// 11. Querying all papers
	fmt.Println("\n11. Querying all papers...")
	allPapers, err := client.GetAllPapers()
	if err != nil {
		log.Fatalf("Failed to get all papers: %v", err)
	}
	fmt.Printf("✓ System has %d papers in total\n", len(allPapers))

	fmt.Println("\n=== Demo complete ===")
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

// UnmarshalJSON custom unmarshal to handle Metadata being null
func (p *Paper) UnmarshalJSON(data []byte) error {
	// Create an anonymous struct same as Paper but Metadata may be null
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

	// If Metadata is null or empty, initialize to an empty map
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

// UnmarshalJSON custom unmarshal to handle Data being null
func (t *Transaction) UnmarshalJSON(data []byte) error {
	// Create an anonymous struct same as Transaction but Data may be null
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

	// If Data is null or empty, initialize to an empty map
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

// Original enumeration type definitions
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