# runDepVacScan()

> God node · 33 connections · [D:\projects\depvac\src\core\orchestrator.ts](file:///D:/projects/depvac/src/core/orchestrator.ts#L161)

## Call Trace Diagram

```mermaid
sequenceDiagram
    participant P0 as runDepVacScan()
    participant P1 as .append()
    participant P2 as stripNulBytes()
    participant P3 as serializeScrubbedJson()
    participant P4 as .updateRunStatus()
    participant P5 as .setCache()
    participant P6 as redactValue()
    participant P7 as .insertFinding()
    participant P8 as .getCache()
    participant P9 as .insertAuditEvent()
    participant P10 as redactString()
    participant P11 as redactError()
    participant P12 as .createRun()
    participant P13 as .recordRunUsage()
    participant P14 as .constructor()
    participant P15 as sanitizeAndDetectTaint()
    participant P16 as scrubValueForJson()
    participant P17 as scrubNullableText()
    participant P18 as .getRun()
    participant P19 as .listFindings()
    participant P20 as .listAuditEvents()
    participant P21 as containsPotentialSecret()
    participant P22 as sanitizeFilenameSegment()
    participant P23 as runTrapPack()
    participant P24 as canonicalizeJson()
    participant P25 as .executeHalt()
    participant P26 as redactSecrets()
    participant P27 as computeTraceEntryHash()
    participant P28 as groundClaims()
    participant P29 as degradeResult()
    participant P30 as runQuarantinedForensics()
    participant P31 as runCli()
    participant P32 as parseWorkspaceDependencies()
    participant P33 as buildPatchProposals()
    participant P34 as queryOsvBatch()
    participant P35 as inspectNpmPackage()
    participant P36 as evaluatePolicy()
    participant P37 as applyApprovedProposals()
    participant P38 as verifyMcpPins()
    participant P39 as scanAiRulesFiles()
    participant P40 as createIsolatedWorktree()
    participant P41 as runIsolatedValidation()
    participant P42 as .stopKillFileWatcher()
    participant P43 as .startKillFileWatcher()
    participant P44 as .checkTripwires()
    participant P45 as cleanupWorktree()
    participant P46 as .uninstallSignalHandlers()
    participant P47 as .close()
    participant P48 as resolveMode()
    participant P49 as emitHud()
    participant P50 as renderDepVacReport()
    participant P51 as .attachAuditTrail()
    participant P52 as start
    participant P53 as .installSignalHandlers()
    participant P54 as .registerWorktreeCleanup()
    participant P55 as .isTriggered()
    participant P56 as .stop()
    P0->>+ P1: calls
    P1-->>- P0: return
    P1->>+ P0: calls
    P0-->>- P1: return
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
    P2->>+ P12: calls
    P12-->>- P2: return
    P2->>+ P13: calls
    P13-->>- P2: return
    P2->>+ P14: calls
    P14-->>- P2: return
    P2->>+ P15: calls
    P15-->>- P2: return
    P2->>+ P16: calls
    P16-->>- P2: return
    P2->>+ P17: calls
    P17-->>- P2: return
    P2->>+ P18: calls
    P18-->>- P2: return
    P2->>+ P19: calls
    P19-->>- P2: return
    P2->>+ P20: calls
    P20-->>- P2: return
    P2->>+ P21: calls
    P21-->>- P2: return
    P2->>+ P22: calls
    P22-->>- P2: return
    P1->>+ P23: calls
    P23-->>- P1: return
    P1->>+ P24: calls
    P24-->>- P1: return
    P1->>+ P9: calls
    P9-->>- P1: return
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
    P0->>+ P30: calls
    P30-->>- P0: return
    P0->>+ P31: calls
    P31-->>- P0: return
    P0->>+ P32: calls
    P32-->>- P0: return
    P0->>+ P33: calls
    P33-->>- P0: return
    P0->>+ P4: calls
    P4-->>- P0: return
    P0->>+ P34: calls
    P34-->>- P0: return
    P0->>+ P35: calls
    P35-->>- P0: return
    P0->>+ P36: calls
    P36-->>- P0: return
    P0->>+ P37: calls
    P37-->>- P0: return
    P0->>+ P38: calls
    P38-->>- P0: return
    P0->>+ P7: calls
    P7-->>- P0: return
    P0->>+ P12: calls
    P12-->>- P0: return
    P0->>+ P39: calls
    P39-->>- P0: return
    P0->>+ P13: calls
    P13-->>- P0: return
    P0->>+ P40: calls
    P40-->>- P0: return
    P0->>+ P41: calls
    P41-->>- P0: return
    P0->>+ P42: calls
    P42-->>- P0: return
    P0->>+ P43: calls
    P43-->>- P0: return
    P0->>+ P44: calls
    P44-->>- P0: return
    P0->>+ P45: calls
    P45-->>- P0: return
    P0->>+ P46: calls
    P46-->>- P0: return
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
    P0->>+ P53: calls
    P53-->>- P0: return
    P0->>+ P54: calls
    P54-->>- P0: return
    P0->>+ P55: calls
    P55-->>- P0: return
    P0->>+ P56: calls
    P56-->>- P0: return
```

## Connections by Relation

### calls
- [[.append()]] `INFERRED`
- [[runQuarantinedForensics()]] `INFERRED`
- [[runCli()]] `INFERRED`
- [[parseWorkspaceDependencies()]] `INFERRED`
- [[buildPatchProposals()]] `INFERRED`
- [[.updateRunStatus()]] `INFERRED`
- [[queryOsvBatch()]] `INFERRED`
- [[inspectNpmPackage()]] `INFERRED`
- [[evaluatePolicy()]] `INFERRED`
- [[applyApprovedProposals()]] `INFERRED`
- [[verifyMcpPins()]] `INFERRED`
- [[.insertFinding()]] `INFERRED`
- [[.createRun()]] `INFERRED`
- [[scanAiRulesFiles()]] `INFERRED`
- [[.recordRunUsage()]] `INFERRED`
- [[createIsolatedWorktree()]] `INFERRED`
- [[runIsolatedValidation()]] `INFERRED`
- [[.stopKillFileWatcher()]] `INFERRED`
- [[.startKillFileWatcher()]] `INFERRED`
- [[.checkTripwires()]] `INFERRED`

### contains
- [[orchestrator.ts]] `EXTRACTED`

---

*Part of the graphify knowledge wiki. See [[index]] to navigate.*