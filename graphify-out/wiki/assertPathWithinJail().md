# assertPathWithinJail()

> God node · 8 connections · [D:\projects\depvac\src\policy\policy-gate.ts](file:///D:/projects/depvac/src/policy/policy-gate.ts#L167)

## Call Trace Diagram

```mermaid
sequenceDiagram
    participant P0 as assertPathWithinJail()
    participant P1 as runTrapPack()
    participant P2 as .append()
    participant P3 as runDepVacScan()
    participant P4 as stripNulBytes()
    participant P5 as canonicalizeJson()
    participant P6 as .insertAuditEvent()
    participant P7 as .executeHalt()
    participant P8 as redactSecrets()
    participant P9 as computeTraceEntryHash()
    participant P10 as groundClaims()
    participant P11 as degradeResult()
    participant P12 as runQuarantinedForensics()
    participant P13 as resolveMode()
    participant P14 as sanitizeEvidenceBundleForPrompt()
    participant P15 as buildRequestSignal()
    participant P16 as estimateCallCostUsd()
    participant P17 as stripJsonFences()
    participant P18 as runCli()
    participant P19 as evaluatePolicy()
    participant P20 as sanitizeAndDetectTaint()
    participant P21 as resolveMode()
    participant P22 as collectFilesRecursively()
    participant P23 as extractRequestedForbiddenHints()
    participant P24 as buildPatchProposals()
    participant P25 as applyApprovedProposals()
    participant P26 as updatePackageJsonIfPresent()
    participant P27 as readPackageLockSafe()
    participant P28 as resolveRealOrNearestAncestor()
    P0->>+ P1: calls
    P1-->>- P0: return
    P1->>+ P2: calls
    P2-->>- P1: return
    P2->>+ P3: calls
    P3-->>- P2: return
    P2->>+ P4: calls
    P4-->>- P2: return
    P2->>+ P1: calls
    P1-->>- P2: return
    P2->>+ P5: calls
    P5-->>- P2: return
    P2->>+ P6: calls
    P6-->>- P2: return
    P2->>+ P7: calls
    P7-->>- P2: return
    P2->>+ P8: calls
    P8-->>- P2: return
    P2->>+ P9: calls
    P9-->>- P2: return
    P2->>+ P10: calls
    P10-->>- P2: return
    P2->>+ P11: calls
    P11-->>- P2: return
    P1->>+ P12: calls
    P12-->>- P1: return
    P12->>+ P3: calls
    P3-->>- P12: return
    P12->>+ P1: calls
    P1-->>- P12: return
    P12->>+ P11: calls
    P11-->>- P12: return
    P12->>+ P10: calls
    P10-->>- P12: return
    P12->>+ P13: calls
    P13-->>- P12: return
    P12->>+ P14: calls
    P14-->>- P12: return
    P12->>+ P15: calls
    P15-->>- P12: return
    P12->>+ P16: calls
    P16-->>- P12: return
    P12->>+ P17: calls
    P17-->>- P12: return
    P1->>+ P18: calls
    P18-->>- P1: return
    P1->>+ P0: calls
    P0-->>- P1: return
    P1->>+ P19: calls
    P19-->>- P1: return
    P1->>+ P20: calls
    P20-->>- P1: return
    P1->>+ P21: calls
    P21-->>- P1: return
    P1->>+ P22: calls
    P22-->>- P1: return
    P1->>+ P23: calls
    P23-->>- P1: return
    P0->>+ P24: calls
    P24-->>- P0: return
    P0->>+ P19: calls
    P19-->>- P0: return
    P0->>+ P25: calls
    P25-->>- P0: return
    P0->>+ P26: calls
    P26-->>- P0: return
    P0->>+ P27: calls
    P27-->>- P0: return
    P0->>+ P28: calls
    P28-->>- P0: return
```

## Connections by Relation

### calls
- [[runTrapPack()]] `INFERRED`
- [[buildPatchProposals()]] `INFERRED`
- [[evaluatePolicy()]] `EXTRACTED`
- [[applyApprovedProposals()]] `INFERRED`
- [[updatePackageJsonIfPresent()]] `INFERRED`
- [[readPackageLockSafe()]] `INFERRED`
- [[resolveRealOrNearestAncestor()]] `EXTRACTED`

### contains
- [[policy-gate.ts]] `EXTRACTED`

---

*Part of the graphify knowledge wiki. See [[index]] to navigate.*