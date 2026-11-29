package data_policy_test

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/tap-thesis/privacy-protection-data/internal/data_policy"
	"github.com/tap-thesis/privacy-protection-data/pkg/types"
)

// mockPaperLedger is an in-memory stand-in for Fabric StoreEncryptedPaper / GetEncryptedPaper.
type mockPaperLedger struct {
	mu   sync.Mutex
	byID map[string]*types.EncryptedPaper
}

func newMockPaperLedger() *mockPaperLedger {
	return &mockPaperLedger{byID: make(map[string]*types.EncryptedPaper)}
}

func (m *mockPaperLedger) StoreEncryptedPaper(p *types.EncryptedPaper) error {
	if p == nil || p.PaperID == "" {
		return fmt.Errorf("nil paper")
	}
	cp := *p
	if p.L1Content != nil {
		cp.L1Content = append([]byte(nil), p.L1Content...)
	}
	m.mu.Lock()
	m.byID[p.PaperID] = &cp
	m.mu.Unlock()
	return nil
}

func (m *mockPaperLedger) GetEncryptedPaper(paperID string) (*types.EncryptedPaper, error) {
	m.mu.Lock()
	 defer m.mu.Unlock()
	p, ok := m.byID[paperID]
	if !ok {
		return nil, fmt.Errorf("paper %s not found", paperID)
	}
	cp := *p
	if p.L1Content != nil {
		cp.L1Content = append([]byte(nil), p.L1Content...)
	}
	return &cp, nil
}

type dapRowStats struct {
	Name       string
	Total      int
	Success    int
	Failure    int
	AvgLatency time.Duration
}

func runN(n int, op func(i int) error) dapRowStats {
	var sum time.Duration
	ok := 0
	for i := 0; i < n; i++ {
		start := time.Now()
		err := op(i)
		d := time.Since(start)
		if err != nil {
			continue
		}
		ok++
		sum += d
	}
	avg := time.Duration(0)
	if ok > 0 {
		avg = sum / time.Duration(ok)
	}
	return dapRowStats{
		Total: n, Success: ok, Failure: n - ok, AvgLatency: avg,
	}
}

// TestDataProtectionTableMock reproduces Table tab:data-test-results offline.
// Cases 1/4 use real off-chain crypto; cases 2/3/5 mock Fabric with an in-memory ledger.
//
//	go test ./internal/data_policy -run TestDataProtectionTableMock -v -count=1
func TestDataProtectionTableMock(t *testing.T) {
	const iterations = 100
	mgr := data_policy.NewEnhancedDataPolicyManager()
	ledger := newMockPaperLedger()
	participants := []string{"author-1", "reviewer-1"}
	plaintext := []byte("This is a test paper content for encryption testing.")

	rows := make([]dapRowStats, 0, 5)

	// 1. Off-chain Paper Encryption
	r1 := runN(iterations, func(i int) error {
		_, _, err := mgr.EncryptDataWithLevel(
			plaintext, types.PhaseReview, data_policy.DataTypeManuscript,
			participants, types.DataSecLevel1,
		)
		return err
	})
	r1.Name = "Off-chain Paper Encryption"
	rows = append(rows, r1)

	// Pre-encrypt one blob used by on-chain mock store/get (matches functional chain).
	encOnce, metaOnce, err := mgr.EncryptDataWithLevel(
		plaintext, types.PhaseReview, data_policy.DataTypeManuscript,
		participants, types.DataSecLevel1,
	)
	if err != nil {
		t.Fatalf("bootstrap encrypt: %v", err)
	}

	// 2. On-chain Submission of Paper (mocked Fabric)
	r2 := runN(iterations, func(i int) error {
		paper := &types.EncryptedPaper{
			PaperID:          fmt.Sprintf("paper-mock-%d", i),
			Title:            "Test Paper Title",
			Abstract:         "Test paper abstract",
			AuthorID:         participants[0],
			FromUserID:       "editor-1",
			ToUserIDs:        participants,
			L1Content:        encOnce,
			L1Encrypted:      true,
			L1EncryptionType: "ECDH_HKDF",
			DataType:         types.DataTypeManuscript,
			SecurityLevel:    types.DataSecLevel1,
			Status:           string(types.StatusUnderReview),
			Phase:            string(types.PhaseReview),
			Metadata:         metaOnce,
		}
		return ledger.StoreEncryptedPaper(paper)
	})
	r2.Name = "On-chain Submission of Paper"
	rows = append(rows, r2)

	// Seed papers for retrieve case.
	for i := 0; i < iterations; i++ {
		_ = ledger.StoreEncryptedPaper(&types.EncryptedPaper{
			PaperID:     fmt.Sprintf("paper-get-%d", i),
			L1Content:   encOnce,
			L1Encrypted: true,
			Metadata:    metaOnce,
			AuthorID:    participants[0],
		})
	}

	// 3. Retrieve On-chain Paper (mocked Fabric)
	r3 := runN(iterations, func(i int) error {
		_, err := ledger.GetEncryptedPaper(fmt.Sprintf("paper-get-%d", i))
		return err
	})
	r3.Name = "Retrieve On-chain Paper"
	rows = append(rows, r3)

	// 4. Off-chain Paper Decryption
	r4 := runN(iterations, func(i int) error {
		pt, err := mgr.DecryptDataWithLevel(
			encOnce, metaOnce, types.PhaseReview, data_policy.DataTypeManuscript,
			participants[0], types.DataSecLevel1,
		)
		if err != nil {
			return err
		}
		if string(pt) != string(plaintext) {
			return fmt.Errorf("plaintext mismatch")
		}
		return nil
	})
	r4.Name = "Off-chain Paper Decryption"
	rows = append(rows, r4)

	// 5. End-to-End Paper Transmission Process (encrypt → mock store → mock get → decrypt)
	r5 := runN(iterations, func(i int) error {
		enc, meta, err := mgr.EncryptDataWithLevel(
			plaintext, types.PhaseReview, data_policy.DataTypeManuscript,
			participants, types.DataSecLevel1,
		)
		if err != nil {
			return err
		}
		id := fmt.Sprintf("paper-e2e-%d", i)
		if err := ledger.StoreEncryptedPaper(&types.EncryptedPaper{
			PaperID: id, L1Content: enc, L1Encrypted: true, Metadata: meta, AuthorID: participants[0],
		}); err != nil {
			return err
		}
		got, err := ledger.GetEncryptedPaper(id)
		if err != nil {
			return err
		}
		pt, err := mgr.DecryptDataWithLevel(
			got.L1Content, got.Metadata, types.PhaseReview, data_policy.DataTypeManuscript,
			participants[0], types.DataSecLevel1,
		)
		if err != nil {
			return err
		}
		if string(pt) != string(plaintext) {
			return fmt.Errorf("e2e plaintext mismatch")
		}
		return nil
	})
	r5.Name = "End-to-End Paper Transmission Process"
	rows = append(rows, r5)

	t.Logf("\n=== Data Protection Test Results (Fabric mocked) ===")
	t.Logf("%-4s %-42s %8s %8s %8s %10s %s", "No.", "Test Case", "Total", "Success", "Failure", "Rate", "Avg Res. Time")
	for i, r := range rows {
		rate := 0.0
		if r.Total > 0 {
			rate = float64(r.Success) / float64(r.Total)
		}
		t.Logf("%-4d %-42s %8d %8d %8d %10.2f %s",
			i+1, r.Name, r.Total, r.Success, r.Failure, rate, formatDAPDuration(r.AvgLatency))
		if r.Failure != 0 || r.Success != r.Total {
			t.Errorf("%s: want 100%% success, got %d/%d", r.Name, r.Success, r.Total)
		}
	}
}

func formatDAPDuration(d time.Duration) string {
	if d < time.Millisecond {
		return fmt.Sprintf("%.2f µs", float64(d.Nanoseconds())/1000.0)
	}
	if d < time.Second {
		return fmt.Sprintf("%.2f ms", float64(d.Nanoseconds())/1e6)
	}
	return d.String()
}
