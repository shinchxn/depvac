# stripNulBytes()

> God node · 22 connections · [D:\projects\depvac\src\core\db.ts](file:///D:/projects/depvac/src/core/db.ts#L15)

## Call Trace Diagram

```mermaid
sequenceDiagram
    participant P0 as stripNulBytes()
    participant P1 as .append()
    participant P2 as runDepVacScan()
    participant P3 as runQuarantinedForensics()
    participant P4 as runCli()
    participant P5 as parseWorkspaceDependencies()
    participant P6 as buildPatchProposals()
    participant P7 as .updateRunStatus()
    participant P8 as queryOsvBatch()
    participant P9 as inspectNpmPackage()
    participant P10 as evaluatePolicy()
    participant P11 as applyApprovedProposals()
    participant P12 as verifyMcpPins()
    participant P13 as .insertFinding()
    participant P14 as .createRun()
    participant P15 as scanAiRulesFiles()
    participant P16 as .recordRunUsage()
    participant P17 as createIsolatedWorktree()
    participant P18 as runIsolatedValidation()
    participant P19 as .stopKillFileWatcher()
    participant P20 as .startKillFileWatcher()
    participant P21 as .checkTripwires()
    participant P22 as cleanupWorktree()
    participant P23 as .uninstallSignalHandlers()
    participant P24 as .close()
    participant P25 as resolveMode()
    participant P26 as emitHud()
    participant P27 as renderDepVacReport()
    participant P28 as .attachAuditTrail()
    participant P29 as start
    participant P30 as .installSignalHandlers()
    participant P31 as .registerWorktreeCleanup()
    participant P32 as .isTriggered()
    participant P33 as .stop()
    participant P34 as runTrapPack()
    participant P35 as canonicalizeJson()
    participant P36 as .insertAuditEvent()
    participant P37 as .executeHalt()
    participant P38 as redactSecrets()
    participant P39 as computeTraceEntryHash()
    participant P40 as groundClaims()
    participant P41 as degradeResult()
    participant P42 as serializeScrubbedJson()
    participant P43 as .setCache()
    participant P44 as redactValue()
    participant P45 as .getCache()
    participant P46 as redactString()
    participant P47 as redactError()
    participant P48 as .constructor()
    participant P49 as sanitizeAndDetectTaint()
    participant P50 as scrubValueForJson()
    participant P51 as scrubNullableText()
    participant P52 as .getRun()
    participant P53 as .listFindings()
    participant P54 as .listAuditEvents()
    participant P55 as containsPotentialSecret()
    participant P56 as sanitizeFilenameSegment()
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
    P2->>+ P23: calls
    P23-->>- P2: return
    P2->>+ P24: calls
    P24-->>- P2: return
    P2->>+ P25: calls
    P25-->>- P2: return
    P2->>+ P26: calls
    P26-->>- P2: return
    P2->>+ P27: calls
    P27-->>- P2: return
    P2->>+ P28: calls
    P28-->>- P2: return
    P2->>+ P29: calls
    P29-->>- P2: return
    P2->>+ P30: calls
    P30-->>- P2: return
    P2->>+ P31: calls
    P31-->>- P2: return
    P2->>+ P32: calls
    P32-->>- P2: return
    P2->>+ P33: calls
    P33-->>- P2: return
    P1->>+ P0: calls
    P0-->>- P1: return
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
    P0->>+ P42: calls
    P42-->>- P0: return
    P0->>+ P7: calls
    P7-->>- P0: return
    P0->>+ P43: calls
    P43-->>- P0: return
    P0->>+ P44: calls
    P44-->>- P0: return
    P0->>+ P13: calls
    P13-->>- P0: return
    P0->>+ P45: calls
    P45-->>- P0: return
    P0->>+ P36: calls
    P36-->>- P0: return
    P0->>+ P46: calls
    P46-->>- P0: return
    P0->>+ P47: calls
    P47-->>- P0: return
    P0->>+ P14: calls
    P14-->>- P0: return
    P0->>+ P16: calls
    P16-->>- P0: return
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
- [[serializeScrubbedJson()]] `EXTRACTED`
- [[.updateRunStatus()]] `EXTRACTED`
- [[.setCache()]] `EXTRACTED`
- [[redactValue()]] `INFERRED`
- [[.insertFinding()]] `EXTRACTED`
- [[.getCache()]] `EXTRACTED`
- [[.insertAuditEvent()]] `EXTRACTED`
- [[redactString()]] `INFERRED`
- [[redactError()]] `INFERRED`
- [[.createRun()]] `EXTRACTED`
- [[.recordRunUsage()]] `EXTRACTED`
- [[.constructor()]] `INFERRED`
- [[sanitizeAndDetectTaint()]] `INFERRED`
- [[scrubValueForJson()]] `EXTRACTED`
- [[scrubNullableText()]] `EXTRACTED`
- [[.getRun()]] `EXTRACTED`
- [[.listFindings()]] `EXTRACTED`
- [[.listAuditEvents()]] `EXTRACTED`
- [[containsPotentialSecret()]] `INFERRED`

### contains
- [[db.ts]] `EXTRACTED`

---

*Part of the graphify knowledge wiki. See [[index]] to navigate.*