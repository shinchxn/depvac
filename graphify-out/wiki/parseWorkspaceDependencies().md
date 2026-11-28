# parseWorkspaceDependencies()

> God node · 8 connections · [D:\projects\depvac\src\scanners\lockfile-parser.ts](file:///D:/projects/depvac/src/scanners/lockfile-parser.ts#L364)

## Call Trace Diagram

```mermaid
sequenceDiagram
    participant P0 as parseWorkspaceDependencies()
    participant P1 as runDepVacScan()
    participant P2 as .append()
    participant P3 as stripNulBytes()
    participant P4 as runTrapPack()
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
    participant P19 as buildPatchProposals()
    participant P20 as .updateRunStatus()
    participant P21 as queryOsvBatch()
    participant P22 as inspectNpmPackage()
    participant P23 as evaluatePolicy()
    participant P24 as applyApprovedProposals()
    participant P25 as verifyMcpPins()
    participant P26 as .insertFinding()
    participant P27 as .createRun()
    participant P28 as scanAiRulesFiles()
    participant P29 as .recordRunUsage()
    participant P30 as createIsolatedWorktree()
    participant P31 as runIsolatedValidation()
    participant P32 as .stopKillFileWatcher()
    participant P33 as .startKillFileWatcher()
    participant P34 as .checkTripwires()
    participant P35 as cleanupWorktree()
    participant P36 as .uninstallSignalHandlers()
    participant P37 as .close()
    participant P38 as resolveMode()
    participant P39 as emitHud()
    participant P40 as renderDepVacReport()
    participant P41 as .attachAuditTrail()
    participant P42 as start
    participant P43 as .installSignalHandlers()
    participant P44 as .registerWorktreeCleanup()
    participant P45 as .isTriggered()
    participant P46 as .stop()
    participant P47 as parsePackageLockJson()
    participant P48 as parsePyprojectToml()
    participant P49 as parsePoetryOrUvLock()
    participant P50 as parsePackageJson()
    participant P51 as parseRequirementsTxt()
    participant P52 as readWorkspaceFileIfPresent()
    P0->>+ P1: calls
    P1-->>- P0: return
    P1->>+ P2: calls
    P2-->>- P1: return
    P2->>+ P1: calls
    P1-->>- P2: return
    P2->>+ P3: calls
    P3-->>- P2: return
    P2->>+ P4: calls
    P4-->>- P2: return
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
    P12->>+ P1: calls
    P1-->>- P12: return
    P12->>+ P4: calls
    P4-->>- P12: return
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
    P1->>+ P24: calls
    P24-->>- P1: return
    P1->>+ P25: calls
    P25-->>- P1: return
    P1->>+ P26: calls
    P26-->>- P1: return
    P1->>+ P27: calls
    P27-->>- P1: return
    P1->>+ P28: calls
    P28-->>- P1: return
    P1->>+ P29: calls
    P29-->>- P1: return
    P1->>+ P30: calls
    P30-->>- P1: return
    P1->>+ P31: calls
    P31-->>- P1: return
    P1->>+ P32: calls
    P32-->>- P1: return
    P1->>+ P33: calls
    P33-->>- P1: return
    P1->>+ P34: calls
    P34-->>- P1: return
    P1->>+ P35: calls
    P35-->>- P1: return
    P1->>+ P36: calls
    P36-->>- P1: return
    P1->>+ P37: calls
    P37-->>- P1: return
    P1->>+ P38: calls
    P38-->>- P1: return
    P1->>+ P39: calls
    P39-->>- P1: return
    P1->>+ P40: calls
    P40-->>- P1: return
    P1->>+ P41: calls
    P41-->>- P1: return
    P1->>+ P42: calls
    P42-->>- P1: return
    P1->>+ P43: calls
    P43-->>- P1: return
    P1->>+ P44: calls
    P44-->>- P1: return
    P1->>+ P45: calls
    P45-->>- P1: return
    P1->>+ P46: calls
    P46-->>- P1: return
    P0->>+ P47: calls
    P47-->>- P0: return
    P0->>+ P48: calls
    P48-->>- P0: return
    P0->>+ P49: calls
    P49-->>- P0: return
    P0->>+ P50: calls
    P50-->>- P0: return
    P0->>+ P51: calls
    P51-->>- P0: return
    P0->>+ P52: calls
    P52-->>- P0: return
```

## Connections by Relation

### calls
- [[runDepVacScan()]] `INFERRED`
- [[parsePackageLockJson()]] `EXTRACTED`
- [[parsePyprojectToml()]] `EXTRACTED`
- [[parsePoetryOrUvLock()]] `EXTRACTED`
- [[parsePackageJson()]] `EXTRACTED`
- [[parseRequirementsTxt()]] `EXTRACTED`
- [[readWorkspaceFileIfPresent()]] `EXTRACTED`

### contains
- [[lockfile-parser.ts]] `EXTRACTED`

---

*Part of the graphify knowledge wiki. See [[index]] to navigate.*