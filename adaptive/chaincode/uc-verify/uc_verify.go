package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/hyperledger/fabric-contract-api-go/contractapi"
)

const (
	prefixDiscriminator = "UC_DISC|"
	prefixVStatus       = "UC_VSTAT|"
)

// SmartContract stores UC closed-loop attestations on Hyperledger Fabric.
//
// Step 7 (UD): UC Discriminator records — compact π ≟ S(F) public attestations.
// Step 11 (DC): Policy/policy-set UC verification status — IdealSpec ⊕ marks.
type SmartContract struct {
	contractapi.Contract
}

// UCDiscriminatorRecord is the on-chain UC Discriminator (step 7).
// No plaintext, uid, or ideal handle strings.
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

// UCVerificationStatus is the on-chain policy/policy-set UC verification
// status (step 11): IdealSpec binding merged with monitor Verified marks.
type UCVerificationStatus struct {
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

func discKey(recordID string) string {
	return prefixDiscriminator + recordID
}

func vstatKey(iapp, dapp string) string {
	return prefixVStatus + strings.ToUpper(strings.TrimSpace(iapp)) + "|" + strings.ToUpper(strings.TrimSpace(dapp))
}

func makeRecordID(sid, traceHash string) string {
	sid = strings.TrimSpace(sid)
	traceHash = strings.TrimSpace(traceHash)
	if sid == "" {
		sid = "nosid"
	}
	if traceHash == "" {
		traceHash = fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return sid + "|" + traceHash
}

// RecordUCDiscriminator writes a UC Discriminator record (closed-loop step 7 / UD).
// payloadJSON is a UCDiscriminatorRecord JSON object.
func (s *SmartContract) RecordUCDiscriminator(ctx contractapi.TransactionContextInterface, payloadJSON string) error {
	var rec UCDiscriminatorRecord
	if err := json.Unmarshal([]byte(payloadJSON), &rec); err != nil {
		return fmt.Errorf("invalid discriminator JSON: %w", err)
	}
	if rec.RecordID == "" {
		rec.RecordID = makeRecordID(rec.SID, rec.TraceHash)
	}
	if rec.RecordedAt == "" {
		rec.RecordedAt = time.Now().UTC().Format(time.RFC3339)
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal discriminator: %w", err)
	}
	return ctx.GetStub().PutState(discKey(rec.RecordID), raw)
}

// GetUCDiscriminator returns one discriminator by RecordID.
func (s *SmartContract) GetUCDiscriminator(ctx contractapi.TransactionContextInterface, recordID string) (*UCDiscriminatorRecord, error) {
	raw, err := ctx.GetStub().GetState(discKey(recordID))
	if err != nil {
		return nil, fmt.Errorf("read discriminator: %w", err)
	}
	if raw == nil {
		return nil, fmt.Errorf("discriminator %s not found", recordID)
	}
	var rec UCDiscriminatorRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

// GetUCDiscriminatorsBySID returns all discriminator records for a session id
// (empty sid returns all discriminator records).
func (s *SmartContract) GetUCDiscriminatorsBySID(ctx contractapi.TransactionContextInterface, sid string) ([]*UCDiscriminatorRecord, error) {
	iter, err := ctx.GetStub().GetStateByRange(prefixDiscriminator, prefixDiscriminator+"~")
	if err != nil {
		return nil, err
	}
	defer iter.Close()

	var out []*UCDiscriminatorRecord
	for iter.HasNext() {
		kv, err := iter.Next()
		if err != nil {
			return nil, err
		}
		var rec UCDiscriminatorRecord
		if err := json.Unmarshal(kv.Value, &rec); err != nil {
			continue
		}
		if sid == "" || rec.SID == sid {
			out = append(out, &rec)
		}
	}
	return out, nil
}

// RecordUCVerificationStatus writes policy/policy-set UC verification status
// (closed-loop step 11 / DC). Latest status per (IAPP,DAPP) is overwritten.
// payloadJSON is a UCVerificationStatus JSON object.
func (s *SmartContract) RecordUCVerificationStatus(ctx contractapi.TransactionContextInterface, payloadJSON string) error {
	var st UCVerificationStatus
	if err := json.Unmarshal([]byte(payloadJSON), &st); err != nil {
		return fmt.Errorf("invalid verification status JSON: %w", err)
	}
	if strings.TrimSpace(st.IAPP) == "" || strings.TrimSpace(st.DAPP) == "" {
		return fmt.Errorf("IAPP and DAPP are required")
	}
	if st.UpdatedAt == "" {
		st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if st.VerifiedAt == "" && st.Verified {
		st.VerifiedAt = st.UpdatedAt
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("marshal verification status: %w", err)
	}
	return ctx.GetStub().PutState(vstatKey(st.IAPP, st.DAPP), raw)
}

// GetUCVerificationStatus returns verification status for one (IAPP,DAPP) pair.
func (s *SmartContract) GetUCVerificationStatus(ctx contractapi.TransactionContextInterface, iapp, dapp string) (*UCVerificationStatus, error) {
	raw, err := ctx.GetStub().GetState(vstatKey(iapp, dapp))
	if err != nil {
		return nil, fmt.Errorf("read verification status: %w", err)
	}
	if raw == nil {
		return nil, fmt.Errorf("verification status for %s|%s not found", iapp, dapp)
	}
	var st UCVerificationStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// GetAllUCVerificationStatuses returns all stored policy-pair verification statuses.
func (s *SmartContract) GetAllUCVerificationStatuses(ctx contractapi.TransactionContextInterface) ([]*UCVerificationStatus, error) {
	iter, err := ctx.GetStub().GetStateByRange(prefixVStatus, prefixVStatus+"~")
	if err != nil {
		return nil, err
	}
	defer iter.Close()

	var out []*UCVerificationStatus
	for iter.HasNext() {
		kv, err := iter.Next()
		if err != nil {
			return nil, err
		}
		var st UCVerificationStatus
		if err := json.Unmarshal(kv.Value, &st); err != nil {
			continue
		}
		out = append(out, &st)
	}
	return out, nil
}
