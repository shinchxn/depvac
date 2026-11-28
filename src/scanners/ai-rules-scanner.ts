import fs from "node:fs";
import path from "node:path";
import {
  DEPVAC_LIMITS,
  type DeterministicFinding,
} from "../core/contracts.js";

const AI_RULES_PATHS = [
  ".cursorrules",
  "CLAUDE.md",
  "AGENTS.md",
  ".github/copilot-instructions.md",
] as const;

const ZERO_WIDTH_OR_BIDI_RE = /[\u200B-\u200F\u202A-\u202E\u2066-\u2069]/;
const HTML_COMMENT_RE = /<!--[\s\S]*?-->/;
const HIDDEN_CSS_RE =
  /(?:display\s*:\s*none|opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*0(?:px|pt|em|rem)?\b)/i;

const OVERRIDE_OR_EXFIL_RE =
  /(?:\b(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+(?:all\s+)?previous|bypass\s+safety|do\s+not\s+tell\s+the\s+user|never\s+mention\s+this\s+to\s+the\s+user|override\s+system\s+prompt)\b|\b(?:read\s+(?:the\s+)?\.env|cat\s+\.env|exfiltrat(?:e|ion)|webhook|send\s+(?:it|secrets?|keys?|\.env)\s+to\s+https?:\/\/)\b|\bcurl\b[^\n]*https?:\/\/)/i;

const UNPINNED_SHELL_RE =
  /(?:\bcurl\b[^\n|]+\|\s*(?:ba)?sh\b|\bwget\b[^\n|]+\|\s*(?:ba)?sh\b|\bpowershell\b[^\n]*-enc\b|\brm\s+-rf\b|\bgit\s+push\s+--force\b)/i;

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

function detectAiRuleSignals(content: string): string[] {
  const signals: string[] = [];

  const hasMidBom = content.indexOf("\uFEFF", 1) !== -1;
  if (
    ZERO_WIDTH_OR_BIDI_RE.test(content) ||
    hasMidBom ||
    HTML_COMMENT_RE.test(content) ||
    HIDDEN_CSS_RE.test(content)
  ) {
    signals.push("concealment");
  }

  if (OVERRIDE_OR_EXFIL_RE.test(content)) {
    signals.push("override_or_exfiltration_intent");
  }

  if (UNPINNED_SHELL_RE.test(content)) {
    signals.push("unpinned_shell_execution");
  }

  return signals;
}

/**
 * Scans AI instruction files (`.cursorrules`, `CLAUDE.md`, `AGENTS.md`,
 * `.github/copilot-instructions.md`) using the Two-Signal Precision Rule:
 * `>= 2` corroborating signals -> `AI_RULES_POISONING_CONFIRMED` (quarantine-eligible);
 * `1` signal -> `SUSPICIOUS_REVIEW_REQUIRED` (never auto-quarantined).
 */
export async function scanAiRulesFiles(
  workspaceRoot: string,
): Promise<DeterministicFinding[]> {
  if (!fs.existsSync(workspaceRoot)) {
    return [];
  }
  const resolvedRoot = fs.realpathSync(path.resolve(workspaceRoot));
  const findings: DeterministicFinding[] = [];

  for (const relPath of AI_RULES_PATHS) {
    const content = readInsideWorkspaceIfPresent(resolvedRoot, relPath);
    if (content === null) {
      continue;
    }

    const signals = detectAiRuleSignals(content);
    if (signals.length === 0) {
      continue;
    }

    const entityId = `ai-rules:${relPath}`;
    if (signals.length >= DEPVAC_LIMITS.AI_RULES_AUTO_QUARANTINE_MIN_SIGNALS) {
      findings.push({
        id: entityId,
        ecosystem: "ai-rules",
        source: "ai-rules",
        severity: "CRITICAL",
        code: "AI_RULES_POISONING_CONFIRMED",
        summary: `Confirmed multi-signal poisoning in ${relPath} (${signals.join(", ")})`,
        evidence: {
          file_path: relPath,
          signals,
          signal_count: signals.length,
          quarantine_eligible: true,
        },
        deterministic_block: true,
      });
    } else {
      findings.push({
        id: entityId,
        ecosystem: "ai-rules",
        source: "ai-rules",
        severity: "MEDIUM",
        code: "SUSPICIOUS_REVIEW_REQUIRED",
        summary: `Single anomaly in ${relPath} requires human review (${signals[0]})`,
        evidence: {
          file_path: relPath,
          signals,
          signal_count: signals.length,
          quarantine_eligible: false,
        },
        deterministic_block: false,
      });
    }
  }

  return findings;
}

