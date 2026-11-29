package uc

import (
	"sync"
	"time"
)

// LedgerAttestor abstracts Fabric writes for closed-loop steps 7 and 11.
// Implementations: NopLedger (default), MemoryLedger (tests), or
// blockchain.UCVerifyClient (Hyperledger Fabric Gateway).
type LedgerAttestor interface {
	// RecordDiscriminator is step 7: UD → chain (UC Discriminator record).
	RecordDiscriminator(rec UCDiscriminatorRecord) error
	// RecordVerificationStatus is step 11: DC → chain (policy UC verification status).
	RecordVerificationStatus(status UCVerificationStatusRecord) error
}

// UCDiscriminatorRecord is the off-chain view of the step-7 ledger payload.
// Aligns with chaincode UCDiscriminatorRecord / OnChainConsistencyPayload.
type UCDiscriminatorRecord struct {
	RecordID     string `json:"RecordID"`
	SID          string `json:"SID"`
	IAPP         string `json:"IAPP"`
	DAPP         string `json:"DAPP"`
	Consistent   bool   `json:"Consistent"`
	TraceHash    string `json:"TraceHash"`
	Reason       string `json:"Reason,omitempty"`
	FallbackUsed bool   `json:"FallbackUsed"`
	RecordedAt   string `json:"RecordedAt"`
}

// UCVerificationStatusRecord is the off-chain view of the step-11 ledger payload.
type UCVerificationStatusRecord struct {
	IAPP          string `json:"IAPP"`
	DAPP          string `json:"DAPP"`
	FNymKind      string `json:"FNymKind,omitempty"`
	FSCPrimitive  string `json:"FSCPrimitive,omitempty"`
	FAdaptivePath string `json:"FAdaptivePath,omitempty"`
	Description   string `json:"Description,omitempty"`
	Verified      bool   `json:"Verified"`
	VerifiedRunID string `json:"VerifiedRunID,omitempty"`
	VerifiedAt    string `json:"VerifiedAt,omitempty"`
	SID           string `json:"SID,omitempty"`
	UpdatedAt     string `json:"UpdatedAt"`
}

// DiscriminatorFromConsistency builds a step-7 record from a UC compare result.
func DiscriminatorFromConsistency(rec *ConsistencyRecord, iapp, dapp string) UCDiscriminatorRecord {
	if rec == nil {
		return UCDiscriminatorRecord{IAPP: iapp, DAPP: dapp}
	}
	p := rec.OnChainPayload()
	id := p.SID + "|" + p.TraceHash
	if p.SID == "" {
		id = "nosid|" + p.TraceHash
	}
	return UCDiscriminatorRecord{
		RecordID:     id,
		SID:          p.SID,
		IAPP:         iapp,
		DAPP:         dapp,
		Consistent:   p.Consistent,
		TraceHash:    p.TraceHash,
		Reason:       p.Reason,
		FallbackUsed: p.FallbackUsed,
		RecordedAt:   p.RecordedAt,
	}
}

// VerificationStatusFromEntry builds a step-11 record from a VerificationMap entry.
func VerificationStatusFromEntry(entry IdealMappingEntry, sid string) UCVerificationStatusRecord {
	updated := entry.VerifiedAt
	if updated == "" {
		updated = time.Now().UTC().Format(time.RFC3339)
	}
	return UCVerificationStatusRecord{
		IAPP: entry.IAPP, DAPP: entry.DAPP,
		FNymKind: entry.FNymKind, FSCPrimitive: entry.FSCPrimitive,
		FAdaptivePath: entry.FAdaptivePath, Description: entry.Description,
		Verified: entry.Verified, VerifiedRunID: entry.VerifiedRunID,
		VerifiedAt: entry.VerifiedAt, SID: sid, UpdatedAt: updated,
	}
}

// NopLedger discards attestations (default when Fabric is unavailable).
type NopLedger struct{}

func (NopLedger) RecordDiscriminator(UCDiscriminatorRecord) error       { return nil }
func (NopLedger) RecordVerificationStatus(UCVerificationStatusRecord) error { return nil }

// MemoryLedger stores attestations in process for tests / offline demos.
type MemoryLedger struct {
	mu             sync.Mutex
	Discriminators []UCDiscriminatorRecord
	Statuses       []UCVerificationStatusRecord
}

func NewMemoryLedger() *MemoryLedger {
	return &MemoryLedger{}
}

func (m *MemoryLedger) RecordDiscriminator(rec UCDiscriminatorRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Discriminators = append(m.Discriminators, rec)
	return nil
}

func (m *MemoryLedger) RecordVerificationStatus(status UCVerificationStatusRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Keep latest per (IAPP,DAPP) like the chaincode key model.
	key := mappingKey(status.IAPP, status.DAPP)
	for i := range m.Statuses {
		if mappingKey(m.Statuses[i].IAPP, m.Statuses[i].DAPP) == key {
			m.Statuses[i] = status
			return nil
		}
	}
	m.Statuses = append(m.Statuses, status)
	return nil
}

func (m *MemoryLedger) DiscriminatorCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.Discriminators)
}

func (m *MemoryLedger) StatusCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.Statuses)
}
