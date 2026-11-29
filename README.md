# ACFP — Adaptive Context-aware Privacy Protection

This repository contains the **user-identity security** and **data-protection** code from two research projects:

1. **Research on Blockchain-Intelligence-Driven Metaverse Modeling, Collaboration, and Decision-Making Technologies**
2. **Research on Key Technologies of Federated Large Models for Transportation Governance Based on Decentralized Autonomous Organizations (DAOs)**

ACFP implements a two-stage adaptive privacy pipeline:

1. **Context-Awareness Module** — \(\mathcal{C} = (s, m, r, d, l)\)
2. **Logical Reasoning Engine** — \(\text{Policy} = f(\mathcal{C}) \rightarrow \{\text{IAPP}, \text{DAPP}\}\)

Rule base: [`adaptive/config/adaptive_rules.yaml`](./adaptive/config/adaptive_rules.yaml) (override with `ADAPTIVE_RULES_PATH`; no chaincode redeploy).

## Repository layout

| Directory | Role |
|-----------|------|
| [`adaptive/`](./adaptive/) | ACFP core: context, reasoning, UC verification, closed-loop, attack suites; chaincode under `adaptive/chaincode/uc-verify/` |
| [`identity-policy/`](./identity-policy/) | \(\Pi_{\mathrm{id}}\) — identity policies, CA/Gateway clients, anonymity experiments |
| [`data-policy/`](./data-policy/) | \(\Pi_{\mathrm{data}}\) — encryption policies, DAP tests, Caliper |

Modules are wired by `go.work`. Import paths: [EXPORT_PACKAGES.md](./EXPORT_PACKAGES.md).

## Environment

| Requirement | Notes |
|-------------|-------|
| Go **1.21+** | All tests and CLIs |
| Hyperledger Fabric test-network | Required for **live** CA / Gateway / Caliper paths below |
| Node.js + Caliper | Only for `data-policy/caliper-workspace` |
| SQLite | Used by identity / paper managers for local mapping |

Typical Fabric layout assumed by clients: `fabric-samples/test-network`, channel `mychannel`, peer `localhost:7051`, CA `localhost:7054`. Align paths in `identity-policy` / `data-policy` config YAML (or hard-coded relative paths in clients).

---

## Functional tests — offline (no Fabric)

Run from the indicated module directory. Recommended default when Fabric is unavailable.

### Adaptive (`adaptive/`)

| Function | Entry | Command |
|----------|-------|---------|
| UC verification (E1–E11) | `pkg/uc/verify.go` | `go test ./pkg/uc ./pkg/reasoning ./pkg/context ./pkg/identity ./pkg/crypto -count=1` |
| Cross-stage key reuse attacks | `TestStageKeyReuseAndComposition` | `go test ./pkg/uc -run TestStageKeyReuseAndComposition -v -count=1` |
| Composition vs static encryption | `TestCompositionVsSingleStaticECDH` | `go test ./pkg/uc -run TestCompositionVsSingleStaticECDH -v -count=1` |
| Closed-loop checks (C1–C6) | `TestAdaptiveClosedLoopC1toC6` | `go test ./pkg/uc -run TestAdaptiveClosedLoopC1toC6 -v -count=1` |

```bash
cd adaptive
go test ./pkg/uc -run "TestStageKeyReuseAndComposition|TestCompositionVsSingleStaticECDH|TestAdaptiveClosedLoopC1toC6" -v -count=1
go test ./pkg/uc ./pkg/reasoning ./pkg/context ./pkg/identity ./pkg/crypto -count=1
```

### Data policy — DAP in HoP (`data-policy/`)

| Function | Entry | Command (Fabric **mocked**) |
|----------|-------|------------------------------|
| Data protection Enc/Store/Get/Dec + E2E | `TestDataProtectionTableMock` | `go test ./internal/data_policy -run TestDataProtectionTableMock -v -count=1` |

### Identity policy — IAP in HoP (`identity-policy/`)

| Function | Entry | Command (Fabric **mocked**) |
|----------|-------|------------------------------|
| Identity policy retrieve / CA / on-chain mapping | `TestIdentityProtectionTableMock` | `go test ./internal/identity_policy -run TestIdentityProtectionTableMock -v -count=1` |

---

## Live Fabric paths (non-mock)

Prerequisites: Fabric test-network up, channel created, required chaincode committed, MSP/crypto paths reachable from the CLI cwd.

### Data protection (DAP)

| Item | Detail |
|------|--------|
| Entry | `cmd/data_manager/encryption_chain.go` (`//go:build encryption_chain`) |
| Chaincode | `academicPublishing` on `mychannel` |
| Client | Fabric Gateway (Org1 User1) via `internal/blockchain` |

```bash
cd data-policy
go run -tags encryption_chain ./cmd/data_manager
```

Runs off-chain encrypt → on-chain `StoreEncryptedPaper` → on-chain `GetEncryptedPaper` → off-chain decrypt (and related policy store). Align `test-network/organizations/...` paths inside the file with your Fabric layout.

Related live CLIs:

```bash
go run ./cmd/paper_manager          # paper workflow + Gateway
cd caliper-workspace && ./run.sh    # throughput (needs Node + Caliper bind)
```

### Identity protection (IAP)

| No. | Function | Live entry | How to run |
|-----|----------|------------|------------|
| 1 | Retrieve identity protection policy | `GetIdentityPolicy` (in-process; no Fabric) | same as offline / used inside managers |
| 2–3 | Fabric CA registration / enrollment | `user/fabricCAClient.go` (+ `.bak` if not restored), `test/fabricCAclient-test.go` | CA at `:7054`; see below |
| 4 | On-chain user identity mapping | `cmd/identity_manager` → `SaveUserIdentity` | Gateway + identity chaincode |

```bash
cd identity-policy
# CA register + enroll (requires live Fabric CA; restore fabricCAClient.go from .bak if needed)
go run ./test/fabricCAclient-test.go   # or package as appropriate for your tree

# Seed DB + push identities on-chain (SaveUserIdentity latency report)
go run ./cmd/identity_manager

# Paper / messaging on-chain
go run ./cmd/paper_manager
```

Configure CCP / wallet in `config.yaml` or `config/config.yaml`. Keep Fabric CA SDK and Gateway in **separate processes** (protobuf conflict).

### Adaptive closed-loop on-chain attest (steps 7 / 11)

Offline C1–C6 do not need Fabric. With Fabric, deploy [`adaptive/chaincode/uc-verify`](./adaptive/chaincode/uc-verify) as **`ucVerify`**, then:

```go
client, err := blockchain.NewUCVerifyClient() // identity-policy/internal/blockchain
mon := uc.NewMonitorController(3)
mon.SetLedger(client)
```

See [adaptive/chaincode/uc-verify/README.md](./adaptive/chaincode/uc-verify/README.md).

---

## Configuration

| File | Purpose |
|------|---------|
| `adaptive/config/adaptive_rules.yaml` | IAPP / DAPP rule base |
| `identity-policy` config YAML | Fabric CA / gateway / local DB |
| `data-policy` config YAML | Fabric gateway / encryption workflow |
| `data-policy/caliper-workspace/networks/networkConfig.yaml` | Caliper peer/identity paths |

Module details: [adaptive/README.md](./adaptive/README.md) · [identity-policy/README.md](./identity-policy/README.md) · [data-policy/README.md](./data-policy/README.md).

## License and citation

Please cite the two research projects listed above when using this code in academic work.
