# Identity Policy (\(\Pi_{\mathrm{id}}\))

Go module `github.com/tap-thesis/privacy-protection-identity` — phase-aware identity visibility (real / pseudonym / anonymous), Fabric CA/Gateway clients, and anonymity experiments.

Requires **Go 1.21+**. Sibling module: `../adaptive`.

## Identity protection tests (IAP in HoP)

| No. | Function | Ops | Offline mock | Live Fabric |
|-----|----------|-----|--------------|-------------|
| 1 | Retrieve identity protection policy | 150 | `GetIdentityPolicy` | same (off-chain; no peer) |
| 2 | Fabric CA user registration | 50 | mock CA | real Fabric CA |
| 3 | Fabric CA user enrollment | 50 | mock CA | real Fabric CA |
| 4 | On-chain user identity mapping | 140 | mock ledger | `SaveUserIdentity` via Gateway |

### Offline (Fabric mocked) — recommended without network

```bash
cd identity-policy
go test ./internal/identity_policy -run TestIdentityProtectionTableMock -v -count=1
```

Source: [`internal/identity_policy/identity_protection_table_mock_test.go`](./internal/identity_policy/identity_protection_table_mock_test.go).

### Live Fabric (non-mock)

**Prerequisites**

- Fabric test-network running (`fabric-samples/test-network`)
- Fabric CA reachable (default Org1 CA `localhost:7054`)
- Peer Gateway endpoint (default `localhost:7051`), channel `mychannel`
- Identity-capable chaincode committed (client default name often `basic` / project-specific — match your deploy)
- Config: `config.yaml` or `config/config.yaml` (CCP, wallet, DB path)
- Crypto material under `organizations/peerOrganizations/org1.example.com/...`

**1 — Retrieve identity protection policy**

In-process; no Fabric. Used by managers / mock suite:

```go
ipm := identity_policy.NewEnhancedIdentityPolicyManager()
pol, err := ipm.GetIdentityPolicy(uid, role, phase, paperID, attrs, reviewMode)
```

**2–3 — Fabric CA registration / enrollment**

| Item | Path |
|------|------|
| Client | `user/fabricCAClient.go` (restore from `user/fabricCAClient.go.bak` if missing) |
| Demo | `test/fabricCAclient-test.go` |

```bash
cd identity-policy
# Ensure config.yaml points at your test-network CCP and CA
# Run CA register then enroll (single-user smoke; scale N yourself for 50× timing)
go run ./test/fabricCAclient-test.go
```

Do **not** mix Fabric CA SDK and Fabric Gateway in the same process (protobuf conflict). Use separate CLIs.

**4 — On-chain user identity mapping**

| Item | Path |
|------|------|
| CLI | `cmd/identity_manager/main.go` |
| Client | `internal/blockchain/identityPolicyClient.go` → `SaveUserIdentity` |
| Stats | `internal/utils/performance.go` |

```bash
cd identity-policy
go run ./cmd/identity_manager
```

Seeds / expands local SQLite (`academic_publishing.db`), then submits each user identity record on-chain and prints success rate / average latency. Op count follows DB size (≈140 in typical seeded runs).

Also:

```bash
go run ./cmd/paper_manager   # paper submit / messaging on-chain (needs Gateway)
```

## Other offline CLIs

| Command | Purpose |
|---------|---------|
| `go run ./cmd/anonymity_experiment` | Anonymity-set size experiment |
| `go run ./cmd/deanonymisation_sim` | Deanonymisation simulation |

## UC closed-loop ledger client (for adaptive)

When Fabric has `ucVerify` deployed:

```go
client, err := blockchain.NewUCVerifyClient() // this module: internal/blockchain
mon.SetLedger(client)
```

See [`../adaptive/chaincode/uc-verify/README.md`](../adaptive/chaincode/uc-verify/README.md).

## Documentation

| Doc | Content |
|-----|---------|
| [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) | Architecture |
| [docs/EXPERIMENTS.md](./docs/EXPERIMENTS.md) | Experiments and mapping |
