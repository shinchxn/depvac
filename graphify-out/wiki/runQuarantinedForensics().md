# runQuarantinedForensics()

> God node · 10 connections · [D:\projects\depvac\src\llm\quarantined-llm.ts](file:///D:/projects/depvac/src/llm/quarantined-llm.ts#L191)

## Call Trace Diagram

```mermaid
sequenceDiagram
    participant P0 as runQuarantinedForensics()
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
    participant P12 as runCli()
    participant P13 as verifyTraceFile()
    participant P14 as verifyTracesDirectory()
    participant P15 as startWorkspaceWatcher()
    participant P16 as initMcpPins()
    participant P17 as printHelp()
    participant P18 as parseFlags()
    participant P19 as parseWorkspaceDependencies()
    participant P20 as buildPatchProposals()
    participant P21 as .updateRunStatus()
    participant P22 as queryOsvBatch()
    participant P23 as inspectNpmPackage()
    participant P24 as evaluatePolicy()
    participant P25 as applyApprovedProposals()
    participant P26 as verifyMcpPins()
    participant P27 as .insertFinding()
    participant P28 as .createRun()
    participant P29 as scanAiRulesFiles()
    participant P30 as .recordRunUsage()
    participant P31 as createIsolatedWorktree()
    participant P32 as runIsolatedValidation()
    participant P33 as .stopKillFileWatcher()
    participant P34 as .startKillFileWatcher()
    participant P35 as .checkTripwires()
    participant P36 as cleanupWorktree()
    participant P37 as .uninstallSignalHandlers()
    participant P38 as .close()
    participant P39 as resolveMode()
    participant P40 as emitHud()
    participant P41 as renderDepVacReport()
    participant P42 as .attachAuditTrail()
    participant P43 as start
    participant P44 as .installSignalHandlers()
    participant P45 as .registerWorktreeCleanup()
    participant P46 as .isTriggered()
    participant P47 as .stop()
    participant P48 as resolveMode()
    participant P49 as sanitizeEvidenceBundleForPrompt()
    participant P50 as buildRequestSignal()
    participant P51 as estimateCallCostUsd()
    participant P52 as stripJsonFences()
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
    P1->>+ P0: calls
    P0-->>- P1: return
    P1->>+ P12: calls
    P12-->>- P1: return
    P12->>+ P1: calls
    P1-->>- P12: return
    P12->>+ P4: calls
    P4-->>- P12: return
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
    P12->>+ P18: calls
    P18-->>- P12: return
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
    P1->>+ P47: calls
    P47-->>- P1: return
    P0->>+ P4: calls
    P4-->>- P0: return
    P0->>+ P11: calls
    P11-->>- P0: return
    P0->>+ P10: calls
    P10-->>- P0: return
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
- [[runTrapPack()]] `INFERRED`
- [[degradeResult()]] `EXTRACTED`
- [[groundClaims()]] `EXTRACTED`
- [[resolveMode()]] `EXTRACTED`
- [[sanitizeEvidenceBundleForPrompt()]] `EXTRACTED`
- [[buildRequestSignal()]] `EXTRACTED`
- [[estimateCallCostUsd()]] `EXTRACTED`
- [[stripJsonFences()]] `EXTRACTED`

### contains
- [[quarantined-llm.ts]] `EXTRACTED`

---

*Part of the graphify knowledge wiki. See [[index]] to navigate.*