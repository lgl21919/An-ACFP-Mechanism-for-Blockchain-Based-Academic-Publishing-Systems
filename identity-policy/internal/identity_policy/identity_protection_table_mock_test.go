package identity_policy_test

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/tap-thesis/privacy-protection-identity/internal/db"
	"github.com/tap-thesis/privacy-protection-identity/internal/identity_policy"
	"github.com/tap-thesis/privacy-protection-identity/pkg/types"
)

// mockFabricCA stands in for Fabric CA Register / Enroll (table rows 2–3).
type mockFabricCA struct {
	mu      sync.Mutex
	secrets map[string]string
	enrolled map[string]string // username -> fake cert fingerprint
}

func newMockFabricCA() *mockFabricCA {
	return &mockFabricCA{
		secrets:  make(map[string]string),
		enrolled: make(map[string]string),
	}
}

func (c *mockFabricCA) RegisterUser(username, userType string, attrs map[string]string) (string, error) {
	if username == "" {
		return "", fmt.Errorf("empty username")
	}
	secret := make([]byte, 16)
	_, _ = rand.Read(secret)
	s := hex.EncodeToString(secret)
	c.mu.Lock()
	c.secrets[username] = s
	c.mu.Unlock()
	_ = userType
	_ = attrs
	return s, nil
}

func (c *mockFabricCA) EnrollUser(username, secret string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	want, ok := c.secrets[username]
	if !ok || want != secret {
		return fmt.Errorf("invalid enrollment secret for %s", username)
	}
	sum := sha256.Sum256([]byte(username + ":" + secret))
	c.enrolled[username] = hex.EncodeToString(sum[:])
	return nil
}

// mockIdentityLedger stands in for chaincode SaveUserIdentity (table row 4).
type mockIdentityLedger struct {
	mu   sync.Mutex
	byKey map[string]db.UserIdentityInfo
}

func newMockIdentityLedger() *mockIdentityLedger {
	return &mockIdentityLedger{byKey: make(map[string]db.UserIdentityInfo)}
}

func (m *mockIdentityLedger) SaveUserIdentity(u db.UserIdentityInfo) error {
	if u.OffChainID == "" {
		return fmt.Errorf("empty OffChainID")
	}
	key := u.OffChainID + "|" + u.Phase + "|" + u.Role + "|" + u.ReviewMode
	m.mu.Lock()
	m.byKey[key] = u
	m.mu.Unlock()
	return nil
}

type iapRowStats struct {
	Name       string
	Total      int
	Success    int
	Failure    int
	AvgLatency time.Duration
}

func runN(n int, op func(i int) error) iapRowStats {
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
	return iapRowStats{Total: n, Success: ok, Failure: n - ok, AvgLatency: avg}
}

// TestIdentityProtectionTableMock reproduces Table tab:identity-test-results offline.
// Row 1 uses real in-memory GetIdentityPolicy; rows 2–4 mock Fabric CA / Gateway.
//
//	go test ./internal/identity_policy -run TestIdentityProtectionTableMock -v -count=1
func TestIdentityProtectionTableMock(t *testing.T) {
	ipm := identity_policy.NewEnhancedIdentityPolicyManager()
	ca := newMockFabricCA()
	ledger := newMockIdentityLedger()

	policyCases := []struct {
		role types.UserRole
		phase types.PublishingPhase
		mode types.ReviewMode
	}{
		{types.RoleAuthor, types.PhaseSubmission, ""},
		{types.RoleEditor, types.PhaseSubmission, ""},
		{types.RoleAuthor, types.PhaseReview, types.ReviewModeDoubleBlind},
		{types.RoleReviewer, types.PhaseReview, types.ReviewModeDoubleBlind},
		{types.RoleEditor, types.PhaseReview, types.ReviewModeDoubleBlind},
		{types.RoleAuthor, types.PhaseReview, types.ReviewModeSingleBlind},
		{types.RoleReviewer, types.PhaseReview, types.ReviewModeSingleBlind},
		{types.RoleAuthor, types.PhaseReview, types.ReviewModeOpen},
		{types.RoleReviewer, types.PhaseReview, types.ReviewModeOpen},
		{types.RoleAuthor, types.PhasePublication, ""},
		{types.RoleReviewer, types.PhasePublication, ""},
		{types.RoleEditor, types.PhasePublication, ""},
		{types.RoleAuthor, types.PhaseReview, types.ReviewModeDoubleBlind},
		{types.RoleEditor, types.PhaseReview, types.ReviewModeOpen},
		{types.RoleReviewer, types.PhaseReview, types.ReviewModeSingleBlind},
	} // 15 distinct lookups × 10 = 150

	rows := make([]iapRowStats, 0, 4)

	// 1. Retrieve Identity Protection Policy (150)
	r1 := runN(150, func(i int) error {
		c := policyCases[i%len(policyCases)]
		pol, err := ipm.GetIdentityPolicy(
			fmt.Sprintf("user-%d", i), c.role, c.phase, "paper-1", nil, c.mode,
		)
		if err != nil {
			return err
		}
		if pol == nil || pol.RequiredVisibility == "" {
			return fmt.Errorf("empty policy")
		}
		return nil
	})
	r1.Name = "Retrieve Identity Protection Policy"
	rows = append(rows, r1)

	// 2. Fabric CA User Registration (50) — mocked
	secrets := make([]string, 50)
	r2 := runN(50, func(i int) error {
		s, err := ca.RegisterUser(fmt.Sprintf("ca-user-%d", i), "client", map[string]string{
			"role": "REVIEWER",
		})
		if err != nil {
			return err
		}
		secrets[i] = s
		return nil
	})
	r2.Name = "Fabric CA User Registration"
	rows = append(rows, r2)

	// 3. Fabric CA User Enrollment (50) — mocked
	r3 := runN(50, func(i int) error {
		return ca.EnrollUser(fmt.Sprintf("ca-user-%d", i), secrets[i])
	})
	r3.Name = "Fabric CA User Enrollment"
	rows = append(rows, r3)

	// 4. On-chain Mapping of User Identity (140) — mocked SaveUserIdentity
	// Build local mapping via RegisterUser then persist to mock ledger.
	r4 := runN(140, func(i int) error {
		uid := fmt.Sprintf("map-user-%d", i)
		mapping, err := ipm.RegisterUser(uid, map[string]string{
			"name": fmt.Sprintf("User%d", i), "institution": "MockU",
		})
		if err != nil {
			return err
		}
		phase := "SUBMISSION"
		role := "AUTHOR"
		mode := ""
		switch i % 7 {
		case 1, 2, 3:
			phase, role, mode = "REVIEW", "REVIEWER", "DOUBLE_BLIND"
		case 4:
			phase, role, mode = "REVIEW", "AUTHOR", "SINGLE_BLIND"
		case 5:
			phase, role = "PUBLICATION", "AUTHOR"
		case 6:
			phase, role = "PUBLICATION", "REVIEWER"
		}
		return ledger.SaveUserIdentity(db.UserIdentityInfo{
			Username:        uid,
			OffChainID:      uid,
			OnChainIdentity: mapping.OnChainIdentity,
			PseudonymBase:   mapping.PseudonymBase,
			Role:            role,
			Phase:           phase,
			ReviewMode:      mode,
			Attributes:      map[string]string{"source": "mock"},
		})
	})
	r4.Name = "On-chain Mapping of User Identity"
	rows = append(rows, r4)

	t.Logf("\n=== Identity Protection Test Results (Fabric mocked) ===")
	t.Logf("%-4s %-42s %8s %8s %8s %10s %s", "No.", "Test Case", "Total", "Success", "Failure", "Rate", "Avg Res. Time")
	for i, r := range rows {
		rate := 0.0
		if r.Total > 0 {
			rate = float64(r.Success) / float64(r.Total)
		}
		t.Logf("%-4d %-42s %8d %8d %8d %10.2f %s",
			i+1, r.Name, r.Total, r.Success, r.Failure, rate, formatIAPDuration(r.AvgLatency))
		if r.Failure != 0 || r.Success != r.Total {
			t.Errorf("%s: want 100%% success, got %d/%d", r.Name, r.Success, r.Total)
		}
	}
}

func formatIAPDuration(d time.Duration) string {
	ns := d.Nanoseconds()
	if ns < 1000 {
		return fmt.Sprintf("%d ns", ns)
	}
	if d < time.Millisecond {
		return fmt.Sprintf("%.2f µs", float64(ns)/1000.0)
	}
	if d < time.Second {
		return fmt.Sprintf("%.2f ms", float64(ns)/1e6)
	}
	return fmt.Sprintf("%.2f s", d.Seconds())
}
