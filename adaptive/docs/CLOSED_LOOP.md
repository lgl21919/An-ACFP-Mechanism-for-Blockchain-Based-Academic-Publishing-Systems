# Closed-Loop Control (Hot Path ⇄ Monitor ⇄ UC ⇄ Governor)

Code: `pkg/uc/monitor_controller.go`, `feedback_governor.go`, `audit_pair.go`, `verification_map.go`, `ideal_map.go`.

UC does **not** route every business request. The hot path produces authenticated \(\mathcal{C}\) and IAPP/DAPP; the monitor samples; the governor writes the **next** request’s `ModeConfig` / weights.

## Responsibility split

| Component | Owner | Duty |
|-----------|-------|------|
| `IdealSpec` | UC | Read-only `(IAPP,DAPP) → F_nym / F_SC` bindings |
| `VerificationMap` | Monitor | Spec reference + runtime `Verified` marks; sole writer of `MarkVerified` |
| `AuditPair` / Compare | UC | \(\pi\) ≟ \(S(\mathcal{F})\) on `PublicTrace` |
| `FeedbackGovernor` | Governance | Sync weights; optionally lift \(\sigma\) (`ModeConfig`) |

## Loop stages

```
[1] Production  → IAPP/DAPP from AdaptiveCoordinator
[2] Monitor     → ObserveProduction → VerificationMap.Status
       ├─ mapped ∧ verified → record only
       └─ else → dual trigger:
            [3] UC AuditPair.Compare (+ MarkVerified)
            [4] FeedbackGovernor (weights / ModeConfig) → next request
```

```mermaid
flowchart TB
  subgraph P1["[1] Production"]
    COORD["AdaptiveCoordinator"]
    EXEC["identity-policy / data-policy / Fabric"]
    COORD --> EXEC
  end

  subgraph P2["[2] MonitorController"]
    DET["EventDetector"]
    VMAP["VerificationMap"]
    DEC{"mapped ∧ verified?"}
    DET --> VMAP --> DEC
  end

  subgraph P3["[3] UC verify"]
    AUD["AuditPair golden/synced"]
    CMP["CompareRealIdeal"]
    AUD --> CMP
  end

  subgraph P4["[4] FeedbackGovernor"]
    W["PolicyWeightStore"]
    CFG["ModeConfig σ"]
  end

  EXEC -->|"ObserveProduction"| DET
  DEC -->|no| CMP
  DEC -->|no| W
  CMP -->|"MarkVerified"| VMAP
  W --> COORD
  CFG -->|"PrepareInput"| COORD
```

## Production integration

```go
mon := uc.NewMonitorController(/* journalThreshold */ 3)

// After hot-path strategy decision:
mon.ObserveProduction(uc.ProductionStrategy{
    SID: sid, IAPP: iapp, DAPP: dapp,
    Phase: phase, Role: role, ReviewMode: mode,
    DataType: dtype, Level: level,
})

// Before the next Evaluate*:
mon.PrepareInput(&nextInput) // injects EffectiveCfg into ContextInput.ModeConfig
```

Or via protocol helper: `Protocol.InvokeWithMonitor(req, mon)`.

### Online vs ideal comparison

When auditing a live decision, set `AdaptiveRequest.OnlineStrategy` so \(\pi\) pins the production IAPP/DAPP. Ideal \(\mathcal{F}\) **ignores** that pin and re-selects from \(\mathcal{C}\). Consistency therefore means: **online business strategy ≡ ideal strategy for the same \(\mathcal{C}\)**.

## Sequence (one closed-loop step)

```mermaid
sequenceDiagram
  autonumber
  participant Prod as Production
  participant Mon as MonitorController (DC)
  participant VMap as VerificationMap
  participant UD as AuditPair (UD)
  participant Gov as FeedbackGovernor
  participant Fab as Hyperledger Fabric

  Prod->>Mon: ObserveProduction(IAPP, DAPP, C)
  Mon->>VMap: Status(mapped, verified)
  alt mapped ∧ verified
    Mon->>Mon: RecordOnly
  else miss
    par dual trigger
      Mon->>Gov: governance
      Mon->>UD: π ≟ S(F)
      UD->>Fab: On-chain UC Discriminator (step 7)
    end
    UD-->>Mon: ok?
    Mon->>VMap: MarkVerified(ok)
    Mon->>Gov: SyncWeightsFromMap
    Mon->>Fab: On-chain policy UC verification status (step 11)
    Gov-->>Prod: weights + σ for next request
  end
```

### On-chain attestations (steps 7 and 11)

| Step | Writer | Payload | Chaincode API | Off-chain hook |
|------|--------|---------|---------------|----------------|
| 7 | UD (`AuditPair`) | `UCDiscriminatorRecord` (SID, IAPP/DAPP, Consistent, TraceHash, …) | `RecordUCDiscriminator` | `CompareAndAttest` / `LedgerAttestor` |
| 11 | DC (`MonitorController`) | `UCVerificationStatusRecord` (IdealSpec ⊕ Verified marks) | `RecordUCVerificationStatus` | after `MarkVerified` + `SyncWeightsFromMap` |

Chaincode: [`chaincode/uc-verify`](../chaincode/uc-verify). Gateway client: `identity-policy/internal/blockchain.UCVerifyClient` (implements `uc.LedgerAttestor`). Default ledger is `NopLedger` (no Fabric required for unit tests); wire with `MonitorController.SetLedger(client)`.

## Hot-path business sequence (no UC internals)

```mermaid
sequenceDiagram
  autonumber
  actor U as Client
  participant HP as Hot Path<br/>Capture → Evaluate → Protect/Encrypt
  participant FAB as Fabric / chaincode
  participant DC as MonitorController
  participant UC as AuditPair
  participant GOV as FeedbackGovernor

  U->>HP: business request
  HP->>FAB: optional on-chain attest / ciphertext
  HP->>DC: ObserveProduction(IAPP, DAPP)
  alt need sample
    DC->>UC: CompareRealIdeal
    UC-->>DC: consistent / reason
  end
  alt unverified / inconsistent
    DC->>GOV: lift weights / ModeConfig
    GOV-->>HP: next request σ
  end
```

## Spec ↔ hot-path config sync

Runtime Spec is **not** rewritten per request. Keep catalogs aligned:

1. `reasoning.ConfigCatalogVersion` == `RuleSet.Version` == `IdealSpec.Version` (`"1.0"`)
2. `CheckHotPathSpecSync(spec, rules)` — mutual vocabulary inclusion
3. After editing `adaptive_rules.yaml` / `DefaultRuleSet` / `DefaultIdealSpec`, bump version and run:

```bash
go test ./pkg/uc -run TestHotPathIdealSpecConfigSync
```

## Environment

| Variable | Effect |
|----------|--------|
| `ADAPTIVE_RULES_PATH` | Production coordinator YAML; golden \(\pi\) uses the same singleton |

Shared weights: `reasoning.SharedPolicyWeights()` — governor updates affect subsequent `Evaluate*` immediately.
