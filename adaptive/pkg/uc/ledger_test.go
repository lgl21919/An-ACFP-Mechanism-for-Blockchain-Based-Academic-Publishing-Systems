package uc_test

import (
	"testing"

	"privacy-protection/adaptive/pkg/context"
	"privacy-protection/adaptive/pkg/reasoning"
	"privacy-protection/adaptive/pkg/uc"
)

func TestClosedLoopAttestsSteps7And11(t *testing.T) {
	mc := uc.NewMonitorController(3)
	mem := uc.NewMemoryLedger()
	mc.SetLedger(mem)

	lr := mc.ObserveProduction(uc.ProductionStrategy{
		SID: "sid-ledger", UserID: "alice",
		IAPP: reasoning.IAPPPseudonym, DAPP: reasoning.DAPPECDH,
		Phase: "REVIEW", Role: "AUTHOR", ReviewMode: "DOUBLE_BLIND",
		DataType: "MANUSCRIPT", Level: 1, Plaintext: []byte("m"),
	})
	if lr.RecordOnly {
		t.Fatal("unverified pair must trigger UC path")
	}
	if !lr.UCTriggered {
		t.Fatal("expected UC trigger")
	}
	if !lr.DiscriminatorOnChain {
		t.Fatalf("step 7 discriminator should be attested: %+v", lr)
	}
	if !lr.VerificationOnChain {
		t.Fatalf("step 11 verification status should be attested: %+v", lr)
	}
	if lr.LedgerError != "" {
		t.Fatalf("unexpected ledger error: %s", lr.LedgerError)
	}
	if mem.DiscriminatorCount() != 1 {
		t.Fatalf("want 1 discriminator, got %d", mem.DiscriminatorCount())
	}
	if mem.StatusCount() != 1 {
		t.Fatalf("want 1 verification status, got %d", mem.StatusCount())
	}
	d := mem.Discriminators[0]
	if d.SID != "sid-ledger" || d.IAPP != reasoning.IAPPPseudonym || d.DAPP != reasoning.DAPPECDH {
		t.Fatalf("discriminator fields: %+v", d)
	}
	if d.TraceHash == "" || d.RecordID == "" {
		t.Fatalf("discriminator missing ids: %+v", d)
	}
	st := mem.Statuses[0]
	if !st.Verified || st.IAPP != reasoning.IAPPPseudonym || st.DAPP != reasoning.DAPPECDH {
		t.Fatalf("verification status: %+v", st)
	}
}

func TestCompareAndAttestWritesDiscriminator(t *testing.T) {
	pair, err := uc.NewGoldenAuditPair()
	if err != nil {
		t.Fatal(err)
	}
	mem := uc.NewMemoryLedger()
	pair.Ledger = mem
	req := uc.AdaptiveRequest{
		SID: "s1", UserID: "u1",
		Input: context.ContextInput{
			Phase: "REVIEW", Role: "AUTHOR", ReviewMode: "DOUBLE_BLIND",
			DataType: "MANUSCRIPT", SecurityLevel: 1,
			RegisteredRole: "AUTHOR", AuthenticatedPhase: "REVIEW",
		},
		Plaintext: []byte("x"),
		OnlineStrategy: &uc.OnlineStrategy{
			IAPP: reasoning.IAPPPseudonym, DAPP: reasoning.DAPPECDH, SecurityLevel: 1,
		},
	}

	rec, ledErr, err := pair.CompareAndAttest(req)
	if err != nil {
		t.Fatal(err)
	}
	if ledErr != nil {
		t.Fatal(ledErr)
	}
	if rec == nil || mem.DiscriminatorCount() != 1 {
		t.Fatalf("rec=%v count=%d", rec, mem.DiscriminatorCount())
	}
}
