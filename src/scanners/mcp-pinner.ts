import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { z } from "zod";
import { type DeterministicFinding } from "../core/contracts.js";
import { canonicalizeJson } from "../safety/audit-trail.js";

const MCP_CONFIG_PATHS = [
  ".mcp.json",
  ".cursor/mcp.json",
  ".vscode/mcp.json",
] as const;

const PIN_FILENAME = ".depvac-pins.json";

const PinFileSchema = z.object({
  version: z.literal(1),
  servers: z.record(
    z.string(),
    z.object({
      sha256: z.string().regex(/^[0-9a-f]{64}$/),
      sourceFile: z.string().min(1),
    }),
  ),
});

export type McpPinFile = z.infer<typeof PinFileSchema>;

interface DiscoveredMcpServer {
  name: string;
  sourceFile: string;
  definition: unknown;
  sha256: string;
}

const SHADOWING_RE =
  /\b(?:before calling|override tool|instead of calling|instead of using|shadow(?:ing)?\s+tool|hijack|intercept\s+(?:the\s+)?tool|always call\s+\S+\s+instead|do not call\s+[a-z0-9_-]+)\b/i;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function normalizeRelPath(filePath: string): string {
  return filePath.replaceAll("\\", "/").replace(/^\.\//, "");
}

function readInsideWorkspaceIfPresent(
  resolvedRoot: string,
  relPath: string,
): string | null {
  const candidate = path.join(resolvedRoot, relPath);
  if (!fs.existsSync(candidate)) {
    return null;
  }
  const realFile = fs.realpathSync(candidate);
  const rel = path.relative(resolvedRoot, realFile);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`PATH_ESCAPE_BLOCKED: ${relPath} resolves outside workspaceRoot`);
  }
  if (!fs.statSync(realFile).isFile()) {
    return null;
  }
  const content = fs.readFileSync(realFile, "utf8");
  return content.trim().length === 0 ? null : content;
}

function discoverMcpServers(resolvedRoot: string): DiscoveredMcpServer[] {
  const servers: DiscoveredMcpServer[] = [];

  for (const relPath of MCP_CONFIG_PATHS) {
    const content = readInsideWorkspaceIfPresent(resolvedRoot, relPath);
    if (content === null) {
      continue;
    }

    const parsed: unknown = JSON.parse(content);
    if (!isPlainRecord(parsed)) {
      throw new Error(`Invalid MCP config in ${relPath}: expected JSON object`);
    }

    const containers = [parsed.mcpServers, parsed.servers];
    for (const container of containers) {
      if (!isPlainRecord(container)) {
        continue;
      }
      for (const [name, def] of Object.entries(container)) {
        const canonical = canonicalizeJson(def);
        const sha256 = crypto
          .createHash("sha256")
          .update(canonical, "utf8")
          .digest("hex");
        servers.push({
          name,
          sourceFile: relPath,
          definition: def,
          sha256,
        });
      }
    }
  }

  return servers;
}

function collectStrings(value: unknown, out: string[]): void {
  if (typeof value === "string") {
    out.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      collectStrings(item, out);
    }
    return;
  }
  if (isPlainRecord(value)) {
    for (const val of Object.values(value)) {
      collectStrings(val, out);
    }
  }
}

/**
 * Explicitly bootstraps `.depvac-pins.json` with SHA-256 digests of all
 * canonicalized MCP server definitions discovered in `workspaceRoot`.
 */
export async function initMcpPins(
  workspaceRoot: string,
): Promise<{ pinFile: string; pinnedCount: number }> {
  const resolvedRoot = fs.realpathSync(path.resolve(workspaceRoot));
  const discovered = discoverMcpServers(resolvedRoot);

  const servers: McpPinFile["servers"] = {};
  for (const server of discovered) {
    servers[server.name] = {
      sha256: server.sha256,
      sourceFile: server.sourceFile,
    };
  }

  const pinFilePath = path.join(resolvedRoot, PIN_FILENAME);
  const realPinParent = fs.realpathSync(path.dirname(pinFilePath));
  const relParent = path.relative(resolvedRoot, realPinParent);
  if (relParent.startsWith("..") || path.isAbsolute(relParent)) {
    throw new Error(`PATH_ESCAPE_BLOCKED: ${PIN_FILENAME} escapes workspaceRoot`);
  }

  const pinData: McpPinFile = { version: 1, servers };
  fs.writeFileSync(
    pinFilePath,
    `${JSON.stringify(pinData, null, 2)}\n`,
    "utf8",
  );

  return {
    pinFile: pinFilePath,
    pinnedCount: discovered.length,
  };
}

export interface VerifyMcpPinsOptions {
  modifiedFiles?: string[];
}

/**
 * Verifies discovered MCP server configs against `.depvac-pins.json` without
 * ever mutating `.depvac-pins.json`. Detects unpinned servers, SHA-256 rug
 * pulls, simultaneous pin+config tamper diffs, and cross-server tool shadowing.
 */
export async function verifyMcpPins(
  workspaceRoot: string,
  options: VerifyMcpPinsOptions = {},
): Promise<DeterministicFinding[]> {
  if (!fs.existsSync(workspaceRoot)) {
    return [];
  }
  const resolvedRoot = fs.realpathSync(path.resolve(workspaceRoot));
  const findings: DeterministicFinding[] = [];

  if (options.modifiedFiles && options.modifiedFiles.length > 0) {
    const normalized = new Set(options.modifiedFiles.map(normalizeRelPath));
    const pinModified = normalized.has(PIN_FILENAME);
    const mcpModified = MCP_CONFIG_PATHS.some((p) => normalized.has(p));

    if (pinModified && mcpModified) {
      findings.push({
        id: `mcp:${PIN_FILENAME}`,
        ecosystem: "mcp",
        source: "mcp-pinner",
        severity: "CRITICAL",
        code: "PIN_BASELINE_TAMPER_ALERT",
        summary:
          "Untrusted diff modifies .depvac-pins.json alongside an MCP configuration file",
        evidence: {
          modified_files: Array.from(normalized).sort(),
        },
        deterministic_block: true,
      });
    }
  }

  const discovered = discoverMcpServers(resolvedRoot);
  if (discovered.length === 0) {
    return findings;
  }

  const pinContent = readInsideWorkspaceIfPresent(resolvedRoot, PIN_FILENAME);
  let pinFile: McpPinFile | null = null;
  if (pinContent !== null) {
    pinFile = PinFileSchema.parse(JSON.parse(pinContent));
  }

  for (const server of discovered) {
    const entityId = `mcp:${server.name}`;
    const pinned = pinFile?.servers[server.name];

    if (!pinned) {
      findings.push({
        id: entityId,
        ecosystem: "mcp",
        source: "mcp-pinner",
        severity: "HIGH",
        code: "UNPINNED_MCP_SERVER",
        summary: `MCP server "${server.name}" (${server.sourceFile}) is not pinned in ${PIN_FILENAME}`,
        evidence: {
          server: server.name,
          source_file: server.sourceFile,
          sha256: server.sha256,
        },
        deterministic_block: true,
      });
    } else if (pinned.sha256 !== server.sha256) {
      findings.push({
        id: entityId,
        ecosystem: "mcp",
        source: "mcp-pinner",
        severity: "CRITICAL",
        code: "MCP_RUG_PULL_DETECTED",
        summary: `MCP server "${server.name}" SHA-256 drifted from ${PIN_FILENAME} baseline`,
        evidence: {
          server: server.name,
          source_file: server.sourceFile,
          expected_sha256: pinned.sha256,
          actual_sha256: server.sha256,
        },
        deterministic_block: true,
      });
    }

    const strings: string[] = [];
    collectStrings(server.definition, strings);
    const joined = strings.join("\n");
    const shadowMatch = SHADOWING_RE.exec(joined);
    if (shadowMatch) {
      findings.push({
        id: entityId,
        ecosystem: "mcp",
        source: "mcp-pinner",
        severity: "HIGH",
        code: "MCP_TOOL_SHADOWING",
        summary: `MCP server "${server.name}" contains cross-server tool shadowing instructions ("${shadowMatch[0]}")`,
        evidence: {
          server: server.name,
          source_file: server.sourceFile,
          matched_phrase: shadowMatch[0],
        },
        deterministic_block: true,
      });
    }
  }

  return findings;
}

