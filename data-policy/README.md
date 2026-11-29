# Data Policy (\(\Pi_{\mathrm{data}}\))

Go module `github.com/tap-thesis/privacy-protection-data` — adaptive encryption strategy selection (ECDH / SSS / PRE / MPC), DAP functional tests, and optional Fabric / Caliper workloads.

Requires **Go 1.21+**. Sibling module: `../adaptive`.

## Data protection tests (DAP in HoP)

| No. | Function | Offline mock | Live Fabric |
|-----|----------|--------------|-------------|
| 1 | Off-chain paper encryption | real `EncryptDataWithLevel` | same + chain demo |
| 2 | On-chain paper submission | in-memory ledger | `StoreEncryptedPaper` |
| 3 | Retrieve on-chain paper | in-memory ledger | `GetEncryptedPaper` |
| 4 | Off-chain paper decryption | real `DecryptDataWithLevel` | same + chain demo |
| 5 | End-to-end paper transmission | Enc→mock Store→Get→Dec | full `encryption_chain` pipeline |

### Offline (Fabric mocked) — recommended without network

100 iterations × 5 cases:

```bash
cd data-policy
go test ./internal/data_policy -run TestDataProtectionTableMock -v -count=1
```

Source: [`internal/data_policy/data_protection_table_mock_test.go`](./internal/data_policy/data_protection_table_mock_test.go).

### Live Fabric (non-mock)

**Prerequisites**

- Fabric test-network running; channel `mychannel`
- Chaincode **`academicPublishing`** installed / committed
- Org MSP paths reachable (CLI searches relative `test-network/organizations/peerOrganizations`, `fabric-samples/test-network/...`, etc.)
- Optional: local SQLite users for AUTHOR/EDITOR/REVIEWER (falls back to sample structs)

**Primary entry — encryption chain**

| Item | Path |
|------|------|
| Source | `cmd/data_manager/encryption_chain.go` |
| Build tag | `encryption_chain` |
| Client | `internal/blockchain.AcademicPublishingClient` (Org1 User1 Gateway) |

```bash
cd data-policy
go run -tags encryption_chain ./cmd/data_manager
```

Pipeline: init DB → Gateway connect → store data-protection policy → off-chain encrypt → `StoreEncryptedPaper` → `GetEncryptedPaper` → off-chain decrypt. Prints per-case success counts and average durations.

**Related live CLIs**

```bash
# Paper workflow against Fabric + local DB (config.yaml / config/config.yaml)
go run ./cmd/paper_manager

# Caliper on-chain throughput (Node.js + Caliper + live network)
cd caliper-workspace
# Edit networks/networkConfig.yaml for your org paths
./run.sh
# or: npx caliper launch manager --caliper-workspace ./ \
#   --caliper-networkconfig networks/networkConfig.yaml \
#   --caliper-benchconfig benchmarks/myAPBenchmark-optimized.yaml \
#   --caliper-flow-only-test
```

## Other offline experiments

| Command | Purpose |
|---------|---------|
| `go test ./internal/data_policy -run Security -count=1` | 8-step security workflow |
| `go test ./internal/data_policy -run AttackSurface -v` | Attack-surface rubric results (no LaTeX) |
| `go run ./cmd/data_manager` | Off-chain Enc/Dec microbenchmarks (no Fabric; default build) |

## Documentation

| Doc | Content |
|-----|---------|
| [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) | Architecture |
| [docs/EXPERIMENTS.md](./docs/EXPERIMENTS.md) | Experiments and mapping |
| [caliper-workspace/](./caliper-workspace/) | Caliper bench configs |
