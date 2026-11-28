# Secure Audit Tracing

> 43 nodes · cohesion 0.11

## Key Concepts

- [audit-trail.ts](file:///D:/projects/depvac/src/safety/audit-trail.ts#L1) (27 connections)
- [stripNulBytes()](file:///D:/projects/depvac/src/core/db.ts#L15) (22 connections)
- [db.ts](file:///D:/projects/depvac/src/core/db.ts#L1) (19 connections)
- [DepVacDatabase](file:///D:/projects/depvac/src/core/db.ts#L182) (16 connections)
- [.append()](file:///D:/projects/depvac/src/safety/audit-trail.ts#L313) (11 connections)
- [.run()](file:///D:/projects/depvac/src/core/db.ts#L210) (8 connections)
- [.assertOpen()](file:///D:/projects/depvac/src/core/db.ts#L204) (7 connections)
- [serializeScrubbedJson()](file:///D:/projects/depvac/src/core/db.ts#L49) (7 connections)
- [AuditTrail](file:///D:/projects/depvac/src/safety/audit-trail.ts#L273) (6 connections)
- [redactValue()](file:///D:/projects/depvac/src/safety/audit-trail.ts#L143) (6 connections)
- [.setCache()](file:///D:/projects/depvac/src/core/db.ts#L319) (6 connections)
- [.updateRunStatus()](file:///D:/projects/depvac/src/core/db.ts#L249) (6 connections)
- [canonicalizeJson()](file:///D:/projects/depvac/src/safety/audit-trail.ts#L223) (5 connections)
- [redactError()](file:///D:/projects/depvac/src/safety/audit-trail.ts#L93) (5 connections)
- [redactString()](file:///D:/projects/depvac/src/safety/audit-trail.ts#L74) (5 connections)
- [.getCache()](file:///D:/projects/depvac/src/core/db.ts#L342) (5 connections)
- [.insertAuditEvent()](file:///D:/projects/depvac/src/core/db.ts#L365) (5 connections)
- [.insertFinding()](file:///D:/projects/depvac/src/core/db.ts#L297) (5 connections)
- [.constructor()](file:///D:/projects/depvac/src/safety/audit-trail.ts#L281) (4 connections)
- [computeTraceEntryHash()](file:///D:/projects/depvac/src/safety/audit-trail.ts#L232) (4 connections)
- [redactSecrets()](file:///D:/projects/depvac/src/safety/audit-trail.ts#L196) (4 connections)
- [.createRun()](file:///D:/projects/depvac/src/core/db.ts#L234) (4 connections)
- [.recordRunUsage()](file:///D:/projects/depvac/src/core/db.ts#L270) (4 connections)
- [containsPotentialSecret()](file:///D:/projects/depvac/src/safety/audit-trail.ts#L89) (3 connections)
- [redactProperty()](file:///D:/projects/depvac/src/safety/audit-trail.ts#L127) (3 connections)
- *... and 18 more nodes in this community*

## Class Diagram

```mermaid
classDiagram
    class AuditTrail {
        +audit-trail.ts()
        +.constructor()
        +.resumeExistingChain()
        +.append()
        +.getLastHash()
        +.getNextSeq()
    }
    class DepVacDatabase {
        +db.ts()
        +.constructor()
        +.assertOpen()
        +.run()
        +.getPragmas()
        +.createRun()
        +.updateRunStatus()
        +.recordRunUsage()
        +.getRun()
        +.insertFinding()
    }
```

## Relationships

- No strong cross-community connections detected

## Source Files

- [D:\projects\depvac\src\core\db.ts](file:///D:/projects/depvac/src/core/db.ts)
- [D:\projects\depvac\src\safety\audit-trail.ts](file:///D:/projects/depvac/src/safety/audit-trail.ts)

## Audit Trail

- EXTRACTED: 199 (86%)
- INFERRED: 33 (14%)
- AMBIGUOUS: 0 (0%)

---

*Part of the graphify knowledge wiki. See [[index]] to navigate.*