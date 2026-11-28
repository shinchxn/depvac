# Community 10

> 26 nodes · cohesion 0.13

## Key Concepts

- [runDepVacScan()](file:///D:/projects/depvac/src/core/orchestrator.ts#L161) (33 connections)
- [orchestrator.ts](file:///D:/projects/depvac/src/core/orchestrator.ts#L1) (22 connections)
- [EmergencyStopController](file:///D:/projects/depvac/src/safety/kill-switch.ts#L76) (15 connections)
- [LiveMonitorServer](file:///D:/projects/depvac/src/safety/monitor-server.ts#L76) (6 connections)
- [.executeHalt()](file:///D:/projects/depvac/src/safety/kill-switch.ts#L207) (5 connections)
- [.stopKillFileWatcher()](file:///D:/projects/depvac/src/safety/kill-switch.ts#L166) (4 connections)
- [.checkTripwires()](file:///D:/projects/depvac/src/safety/kill-switch.ts#L173) (3 connections)
- [.startKillFileWatcher()](file:///D:/projects/depvac/src/safety/kill-switch.ts#L152) (3 connections)
- [.trigger()](file:///D:/projects/depvac/src/safety/kill-switch.ts#L190) (3 connections)
- [.uninstallSignalHandlers()](file:///D:/projects/depvac/src/safety/kill-switch.ts#L141) (3 connections)
- [.attachAuditTrail()](file:///D:/projects/depvac/src/safety/kill-switch.ts#L91) (2 connections)
- [.attachMonitorEmitter()](file:///D:/projects/depvac/src/safety/kill-switch.ts#L95) (2 connections)
- [.installSignalHandlers()](file:///D:/projects/depvac/src/safety/kill-switch.ts#L127) (2 connections)
- [.isTriggered()](file:///D:/projects/depvac/src/safety/kill-switch.ts#L119) (2 connections)
- [.registerWorktreeCleanup()](file:///D:/projects/depvac/src/safety/kill-switch.ts#L115) (2 connections)
- [.emitEvent()](file:///D:/projects/depvac/src/safety/monitor-server.ts#L114) (2 connections)
- [.start()](file:///D:/projects/depvac/src/safety/monitor-server.ts#L124) (2 connections)
- [.stop()](file:///D:/projects/depvac/src/safety/monitor-server.ts#L202) (2 connections)
- [emitHud()](file:///D:/projects/depvac/src/core/orchestrator.ts#L71) (2 connections)
- [renderDepVacReport()](file:///D:/projects/depvac/src/core/orchestrator.ts#L77) (2 connections)
- [resolveMode()](file:///D:/projects/depvac/src/core/orchestrator.ts#L66) (2 connections)
- [.getRegisteredPids()](file:///D:/projects/depvac/src/safety/kill-switch.ts#L111) (1 connections)
- [.registerChildProcess()](file:///D:/projects/depvac/src/safety/kill-switch.ts#L99) (1 connections)
- [.unregisterChildProcess()](file:///D:/projects/depvac/src/safety/kill-switch.ts#L107) (1 connections)
- [.constructor()](file:///D:/projects/depvac/src/safety/monitor-server.ts#L84) (1 connections)
- *... and 1 more nodes in this community*

## Class Diagram

```mermaid
classDiagram
    class EmergencyStopController {
        +kill-switch.ts()
        +.attachAuditTrail()
        +.attachMonitorEmitter()
        +.registerChildProcess()
        +.unregisterChildProcess()
        +.getRegisteredPids()
        +.registerWorktreeCleanup()
        +.isTriggered()
        +.installSignalHandlers()
        +.uninstallSignalHandlers()
    }
    class LiveMonitorServer {
        +monitor-server.ts()
        +.constructor()
        +.isValidLoopbackRequest()
        +.emitEvent()
        +.start()
        +.stop()
    }
```

## Relationships

- No strong cross-community connections detected

## Source Files

- [D:\projects\depvac\src\core\orchestrator.ts](file:///D:/projects/depvac/src/core/orchestrator.ts)
- [D:\projects\depvac\src\safety\kill-switch.ts](file:///D:/projects/depvac/src/safety/kill-switch.ts)
- [D:\projects\depvac\src\safety\monitor-server.ts](file:///D:/projects/depvac/src/safety/monitor-server.ts)

## Audit Trail

- EXTRACTED: 82 (66%)
- INFERRED: 42 (34%)
- AMBIGUOUS: 0 (0%)

---

*Part of the graphify knowledge wiki. See [[index]] to navigate.*