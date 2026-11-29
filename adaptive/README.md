# Adaptive Privacy Engine (ACFP core)

Go module `privacy-protection/adaptive` — context-aware IAPP/DAPP selection, UC-oriented verification, and closed-loop governance.

Upstream: `identity-policy` → `EvaluateIdentityPolicy`; `data-policy` → `EvaluateDataPolicy`.

Rule base: [`config/adaptive_rules.yaml`](./config/adaptive_rules.yaml) (`ADAPTIVE_RULES_PATH` override; no chaincode redeploy).

Requires **Go 1.21+**.

## Functional tests (offline — no Fabric)

```bash
cd adaptive
```

| Function | Source | Command |
|----------|--------|---------|
| UC verification (E1–E11) | `pkg/uc/verify.go` | `go test ./pkg/uc ./pkg/reasoning ./pkg/context ./pkg/identity ./pkg/crypto -count=1` |
| Cross-stage key reuse attacks | `TestStageKeyReuseAndComposition` | `go test ./pkg/uc -run TestStageKeyReuseAndComposition -v -count=1` |
| Composition vs static encryption | `TestCompositionVsSingleStaticECDH` | `go test ./pkg/uc -run TestCompositionVsSingleStaticECDH -v -count=1` |
| Closed-loop checks (C1–C6) | `TestAdaptiveClosedLoopC1toC6` | `go test ./pkg/uc -run TestAdaptiveClosedLoopC1toC6 -v -count=1` |

```bash
go test ./pkg/uc -run "TestStageKeyReuseAndComposition|TestCompositionVsSingleStaticECDH|TestAdaptiveClosedLoopC1toC6" -v -count=1
```

Default ledger is `NopLedger` / `MemoryLedger` in tests — no peer required.

Optional adaptivity benchmark (console + JSON/CSV only):

```bash
go run ./cmd/adaptive -out ./benchmark_output
```

## Live Fabric (non-mock) — closed-loop on-chain attest

UC verification, attack suites, and C1–C6 above are offline. Fabric is used only to **persist** closed-loop steps 7 and 11 (UC Discriminator + policy UC verification status).

| Item | Detail |
|------|--------|
| Chaincode | [`chaincode/uc-verify`](./chaincode/uc-verify) — deploy name **`ucVerify`**, channel **`mychannel`** |
| Off-chain client | `identity-policy/internal/blockchain.UCVerifyClient` (`NewUCVerifyClient`) |
| Hook | `MonitorController.SetLedger(client)` → UD step 7 + DC step 11 on unverified path |

```bash
# 1) Start Fabric test-network + create channel
# 2) Package / install / approve / commit chaincode uc-verify as name=ucVerify
# 3) From application code (or a small main):
```

```go
import (
    idbc "github.com/tap-thesis/privacy-protection-identity/internal/blockchain"
    "privacy-protection/adaptive/pkg/uc"
)

client, err := idbc.NewUCVerifyClient() // Org1 User1, peer :7051 — adjust paths if needed
if err != nil { /* ... */ }
defer client.Close()

mon := uc.NewMonitorController(3)
mon.SetLedger(client)
_ = mon.ObserveProduction(uc.ProductionStrategy{ /* SID, IAPP, DAPP, ... */ })
```

Default client crypto paths point at `fabric-samples/test-network/organizations/...`. Override with `NewUCVerifyClientWithConfig` when your layout differs. See [chaincode/uc-verify/README.md](./chaincode/uc-verify/README.md).

## Documentation

| Doc | Content |
|-----|---------|
| [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) | Architecture |
| [docs/MODULES.md](./docs/MODULES.md) | Package map |
| [docs/UC_AND_VERIFICATION.md](./docs/UC_AND_VERIFICATION.md) | E1–E11 |
| [docs/CLOSED_LOOP.md](./docs/CLOSED_LOOP.md) | C1–C6 / DC→UD→Gov |
| [docs/EXPERIMENTS.md](./docs/EXPERIMENTS.md) | Broader experiment notes |

## Layout

```
adaptive/
├── config/adaptive_rules.yaml
├── chaincode/uc-verify/     # Fabric CC for closed-loop steps 7 & 11
├── cmd/adaptive/
├── pkg/context|reasoning|identity|crypto|uc/
├── benchmark_output/
└── docs/
```

## Minimal API

```go
coord, err := reasoning.LoadCoordinatorFromEnv()
dec, err := coord.EvaluatePolicy(context.ContextInput{
    Phase: "REVIEW", Role: "AUTHOR", ReviewMode: "DOUBLE_BLIND",
    DataType: "MANUSCRIPT", SecurityLevel: 1,
    RegisteredRole: "AUTHOR", AuthenticatedPhase: "REVIEW",
})
```
