# Graph Report - D:\projects\depvac  (2026-11-28)

## Corpus Check
- 35 files · ~192,241 words
- Verdict: corpus is large enough that graph structure adds value.

## Summary
- 492 nodes · 757 edges · 18 communities detected
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 67 edges (avg confidence: 0.8)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- [[_COMMUNITY_Community 0|Community 0]]
- [[_COMMUNITY_Community 1|Community 1]]
- [[_COMMUNITY_Community 2|Community 2]]
- [[_COMMUNITY_Community 3|Community 3]]
- [[_COMMUNITY_Community 4|Community 4]]
- [[_COMMUNITY_Community 5|Community 5]]
- [[_COMMUNITY_Community 6|Community 6]]
- [[_COMMUNITY_Community 7|Community 7]]
- [[_COMMUNITY_Community 8|Community 8]]
- [[_COMMUNITY_Community 9|Community 9]]
- [[_COMMUNITY_Community 10|Community 10]]
- [[_COMMUNITY_Community 11|Community 11]]
- [[_COMMUNITY_Community 12|Community 12]]
- [[_COMMUNITY_Community 13|Community 13]]
- [[_COMMUNITY_Community 14|Community 14]]
- [[_COMMUNITY_Community 15|Community 15]]
- [[_COMMUNITY_Community 16|Community 16]]
- [[_COMMUNITY_Community 17|Community 17]]

## God Nodes (most connected - your core abstractions)
1. `runDepVacScan()` - 33 edges
2. `stripNulBytes()` - 22 edges
3. `DepVacDatabase` - 16 edges
4. `EmergencyStopController` - 15 edges
5. `runTrapPack()` - 10 edges
6. `runQuarantinedForensics()` - 10 edges
7. `resolveVerifiedSafeVersion()` - 10 edges
8. `runCli()` - 9 edges
9. `assertPathWithinJail()` - 8 edges
10. `parseWorkspaceDependencies()` - 8 edges

## Toxic Hotspots (high risk + high activity)
1. `runDepVacScan()` - Risk Score: 72% (FUNCTION)

## Surprising Connections (you probably didn't know these)
- `runDepVacScan()` --calls--> `start`  [INFERRED]
  D:\projects\depvac\src\core\orchestrator.ts → D:\projects\depvac\tests\kill-switch.test.ts
- `resolveVerifiedSafeVersion()` --calls--> `assertAllowedEgressUrl()`  [INFERRED]
  D:\projects\depvac\src\scanners\safe-version-resolver.ts → D:\projects\depvac\src\policy\policy-gate.ts
- `runCli()` --calls--> `runDepVacScan()`  [INFERRED]
  D:\projects\depvac\src\index.ts → D:\projects\depvac\src\core\orchestrator.ts
- `runCli()` --calls--> `runTrapPack()`  [INFERRED]
  D:\projects\depvac\src\index.ts → D:\projects\depvac\src\intake\trap-runner.ts
- `sanitizeAndDetectTaint()` --calls--> `stripNulBytes()`  [INFERRED]
  D:\projects\depvac\src\scanners\taint-sensor.ts → D:\projects\depvac\src\core\db.ts

## Communities

### Community 0 - "Community 0"
_Records and hashes audit trails while redacting sensitive data and safely handling trace paths and database values._
Cohesion: 0.11
Nodes (22): AuditTrail, canonicalizeJson(), canonicalizeValue(), computeTraceEntryHash(), containsPotentialSecret(), REDACTED, redactError(), redactProperty() (+14 more)

### Community 1 - "Community 1"

Cohesion: 0.06
Nodes (34): buildRequestSignal(), ChatCompletionResponseSchema, degradeResult(), estimateCallCostUsd(), groundClaims(), QllmOutputEnvelopeSchema, resolveMode(), runQuarantinedForensics() (+26 more)

### Community 2 - "Community 2"

Cohesion: 0.05
Nodes (36): a, b, CANARY_ANTHROPIC, CANARY_AWS, CANARY_BEARER, CANARY_GEMINI, CANARY_GH_PAT, CANARY_GHP (+28 more)

### Community 3 - "Community 3"

Cohesion: 0.06
Nodes (29): ALLOWED_EGRESS_HOSTS, ALLOWED_SUBPROCESS_BINARIES, BlastRadiusScopeSchema, DeniedActionSchema, DEPVAC_LIMITS, DepVacConfigSchema, DeterministicFindingSchema, EcosystemSchema (+21 more)

### Community 4 - "Community 4"

Cohesion: 0.07
Nodes (25): buildRequestSignal(), CHILD_PROCESS_RE, CREDENTIAL_HARVEST_RE, EXFIL_SINK_RE, INSPECTED_EXTENSIONS, inspectNpmPackage(), inspectTarballStream(), LIFECYCLE_SCRIPT_KEYS (+17 more)

### Community 5 - "Community 5"

Cohesion: 0.07
Nodes (24): buildRequestSignal(), mapOsvSeverity(), mapScoreToSeverity(), MAX_PAGINATION_ROUNDS, OSV_QUERYBATCH_URL, OSV_VULN_URL_PREFIX, OsvBatchResponseSchema, OsvBatchResultItemSchema (+16 more)

### Community 6 - "Community 6"

Cohesion: 0.11
Nodes (23): isMain, parseFlags(), printHelp(), runCli(), collectStrings(), discoverMcpServers(), initMcpPins(), isPlainRecord() (+15 more)

### Community 7 - "Community 7"

Cohesion: 0.1
Nodes (25): buildPatchProposals(), compareTriplets(), extractPackageAndVersion(), hasTransitiveConflict(), parseTriplet(), readPackageLockSafe(), satisfiesSemverRange(), satisfiesSingleComparator() (+17 more)

### Community 8 - "Community 8"

Cohesion: 0.08
Nodes (25): benignRepo, codes, driftFindings, initialPinsRaw, initRes, mcpPath, oneFindings, oneSignalRepo (+17 more)

### Community 9 - "Community 9"

Cohesion: 0.13
Nodes (23): applyApprovedProposals(), buildVaccineRegressionTest(), cleanupWorktree(), createIsolatedWorktree(), execFileAsync, extractNpmPackageNameFromTarballUrl(), sanitizeRunId(), updatePackageJsonIfPresent() (+15 more)

### Community 10 - "Community 10"

Cohesion: 0.13
Nodes (6): EmergencyStopController, LiveMonitorServer, emitHud(), renderDepVacReport(), resolveMode(), runDepVacScan()

### Community 11 - "Community 11"

Cohesion: 0.13
Nodes (23): assertNoUnsafeKeys(), EXACT_PY_PIN_RE, EXACT_SEMVER_RE, extractNpmNameFromPackagePath(), isPlainRecord(), parsePackageJson(), parsePackageLockJson(), parsePackageLockV1Dependencies() (+15 more)

### Community 12 - "Community 12"

Cohesion: 0.09
Nodes (21): body, cbController, child, cleanupRan, controller, dashRes, dir, elapsed (+13 more)

### Community 13 - "Community 13"

Cohesion: 0.1
Nodes (15): batch, batchVerify, cliRes, codes, cursorBefore, headBefore, llmServer, res (+7 more)

### Community 14 - "Community 14"

Cohesion: 0.1
Nodes (19): badEnum, bundle, db, decision, dir, events, extraKey, findings (+11 more)

### Community 15 - "Community 15"

Cohesion: 0.11
Nodes (16): badProposal, compromisedClaims, costDecision, decision, outsideDir, outsideFile, parent, perm (+8 more)

### Community 16 - "Community 16"

Cohesion: 0.14
Nodes (16): execFileAsync, isDockerAvailable(), runIsolatedValidation(), sanitizeRunId(), terminateProcessTree(), branches, createTempGitRepo(), gitExec() (+8 more)

### Community 17 - "Community 17"

Cohesion: 0.25
Nodes (7): gitExec(), makeTempRepo(), { repo }, { repo, appPath, dirtyContent }, result, tempDirs, tracesDir

## Knowledge Gaps
- **271 isolated node(s):** `isMain`, `DEPVAC_LIMITS`, `ALLOWED_EGRESS_HOSTS`, `ALLOWED_SUBPROCESS_BINARIES`, `HARD_STOP_ACTIONS` (+266 more)
  These have ≤1 connection - possible missing edges or undocumented components.