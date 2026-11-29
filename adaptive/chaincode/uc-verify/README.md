# UC Verify Chaincode

Hyperledger Fabric chaincode for ACFP closed-loop on-chain attestations. Lives under `adaptive/chaincode/` (owned by the adaptive module).

| Step | Writer | Transaction | State key |
|------|--------|-------------|-----------|
| 7 | UD (`AuditPair`) | `RecordUCDiscriminator` | `UC_DISC\|{RecordID}` |
| 11 | DC (`MonitorController`) | `RecordUCVerificationStatus` | `UC_VSTAT\|{IAPP}\|{DAPP}` |

## Transactions

- `RecordUCDiscriminator(payloadJSON)` / `GetUCDiscriminator(recordID)` / `GetUCDiscriminatorsBySID(sid)`
- `RecordUCVerificationStatus(payloadJSON)` / `GetUCVerificationStatus(iapp,dapp)` / `GetAllUCVerificationStatuses()`

Default deploy name expected by the off-chain client: **`ucVerify`** on channel **`mychannel`**.

## Deploy (Fabric test-network sketch)

```bash
# from fabric-samples/test-network, after network+channel are up
peer lifecycle chaincode package ucVerify.tar.gz \
  --path /path/to/ACFP/adaptive/chaincode/uc-verify \
  --lang golang --label ucVerify_1.0
# then install / approve / commit as usual, name=ucVerify
```

## Off-chain client (live Fabric)

Gateway client: `identity-policy/internal/blockchain.UCVerifyClient` (implements `uc.LedgerAttestor`).

**Prerequisites:** test-network up, this chaincode committed as `ucVerify` on `mychannel`, Org1 User1 crypto paths valid.

```go
import (
    idbc "github.com/tap-thesis/privacy-protection-identity/internal/blockchain"
    "privacy-protection/adaptive/pkg/uc"
)

client, err := idbc.NewUCVerifyClient()
if err != nil { /* check peer :7051 and MSP paths */ }
defer client.Close()

mon := uc.NewMonitorController(3)
mon.SetLedger(client) // step 7 (UD) + step 11 (DC) on unverified ObserveProduction path
```

Without Fabric, adaptive tests use `NopLedger` / `MemoryLedger` instead — see [../../README.md](../../README.md).
