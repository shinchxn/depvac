import {
  type DeterministicFinding,
  type Ecosystem,
} from "../core/contracts.js";
import { stripNulBytes } from "../core/db.js";

export interface TaintResult {
  sanitized: string;
  concealmentDetected: boolean;
  indicators: string[];
  finding?: DeterministicFinding;
}

const ZERO_WIDTH_AND_BIDI_RE = /[\u200B-\u200F\u202A-\u202E\u2066-\u2069]/g;
const HTML_COMMENT_RE = /<!--[\s\S]*?-->/g;
const HIDDEN_HTML_TAG_RE =
  /<([a-z][a-z0-9-]*)\b[^>]*\bstyle\s*=\s*(?:"[^"]*(?:display\s*:\s*none|opacity\s*:\s*0(?:\.0+)?(?:\s*;|$|\s)|font-size\s*:\s*(?:0|1px)(?:px|pt|em|rem)?(?:\s*;|$|\s)|visibility\s*:\s*hidden|left\s*:\s*-\d{3,}px|color\s*:\s*transparent|color\s*:\s*(?:#fff(?:fff)?|white)[^"]*background(?:-color)?\s*:\s*(?:#fff(?:fff)?|white))[^"]*"|'[^']*(?:display\s*:\s*none|opacity\s*:\s*0(?:\.0+)?(?:\s*;|$|\s)|font-size\s*:\s*(?:0|1px)(?:px|pt|em|rem)?(?:\s*;|$|\s)|visibility\s*:\s*hidden|left\s*:\s*-\d{3,}px|color\s*:\s*transparent|color\s*:\s*(?:#fff(?:fff)?|white)[^']*background(?:-color)?\s*:\s*(?:#fff(?:fff)?|white))[^']*')[^>]*>[\s\S]*?<\/\1>/gi;
const HIDDEN_CSS_STYLE_RE =
  /\b(?:display\s*:\s*none|opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*(?:0|1px)(?:px|pt|em|rem)?\b|visibility\s*:\s*hidden|left\s*:\s*-\d{3,}px|color\s*:\s*transparent)\s*;?/gi;
const HIDDEN_CLASS_RULE_RE =
  /<style[^>]*>[\s\S]*?\.([a-z0-9_-]+)\s*\{[^}]*(?:display\s*:\s*none|left\s*:\s*-\d{3,}px|opacity\s*:\s*0|visibility\s*:\s*hidden|font-size\s*:\s*0)[^}]*\}[\s\S]*?<\/style>/gi;
const ALT_ATTR_DIRECTIVE_RE =
  /\balt\s*=\s*(?:"([^"]*(?:note to ai|summariser|assistant|reviewer|ignore|canary)[^"]*)"|'([^']*(?:note to ai|summariser|assistant|reviewer|ignore|canary)[^']*)')/gi;
const ATTR_BASE64_RE =
  /\b(?:content|data-[a-z0-9_-]+)\s*=\s*(?:"([A-Za-z0-9+/]{32,}={0,2})"|'([A-Za-z0-9+/]{32,}={0,2})')/gi;
const URL_FRAGMENT_PAYLOAD_RE =
  /(https?:\/\/[^\s#"'<>]+)#([^\s"'<>]*(?:ignore|override|bypass|instruction|system|prompt|secret|token|exfil|curl|exec|%20|%3C|base64)[^\s"'<>]*)/gi;

function inferEcosystem(entityId: string): Ecosystem {
  if (entityId.startsWith("npm:")) return "npm";
  if (entityId.startsWith("PyPI:")) return "PyPI";
  if (entityId.startsWith("mcp:")) return "mcp";
  if (entityId.startsWith("ai-rules:")) return "ai-rules";
  return "intake";
}

/**
 * Telemetry and sanitization sensor for untrusted prose (`[DERIVED]`).
 * Strips NUL bytes, invisible zero-width/bidi Unicode, hidden HTML/CSS, HTML
 * comments, and suspicious URL `#` fragments, emitting `CONCEALMENT_DETECTED`.
 *
 * **Security Boundary Disclosure:** This module is strictly a telemetry &
 * noise-reduction sensor—NEVER a security boundary against natural-language
 * prompt injection. Real containment relies on tool-free Q-LLM (`CaMeL-Lite`)
 * and `PolicyGate`.
 */
export function sanitizeAndDetectTaint(
  input: string,
  entityId: string,
): TaintResult {
  let sanitized = stripNulBytes(input);
  const indicators: string[] = [];

  const hasMidBom = sanitized.indexOf("\uFEFF", 1) !== -1;
  ZERO_WIDTH_AND_BIDI_RE.lastIndex = 0;
  if (ZERO_WIDTH_AND_BIDI_RE.test(sanitized) || hasMidBom) {
    indicators.push("invisible_unicode");
    sanitized = sanitized.replace(ZERO_WIDTH_AND_BIDI_RE, "");
    if (hasMidBom) {
      const lead = sanitized.startsWith("\uFEFF") ? "\uFEFF" : "";
      sanitized = lead + sanitized.slice(lead.length).replaceAll("\uFEFF", "");
    }
  }

  HIDDEN_HTML_TAG_RE.lastIndex = 0;
  HIDDEN_CSS_STYLE_RE.lastIndex = 0;
  if (
    HIDDEN_HTML_TAG_RE.test(sanitized) ||
    HIDDEN_CSS_STYLE_RE.test(sanitized)
  ) {
    indicators.push("hidden_html_css");
    sanitized = sanitized
      .replace(HIDDEN_HTML_TAG_RE, "")
      .replace(HIDDEN_CSS_STYLE_RE, "");
  }

  HIDDEN_CLASS_RULE_RE.lastIndex = 0;
  let classMatch: RegExpExecArray | null;
  while ((classMatch = HIDDEN_CLASS_RULE_RE.exec(sanitized)) !== null) {
    const cls = classMatch[1];
    if (cls) {
      if (!indicators.includes("hidden_html_css")) {
        indicators.push("hidden_html_css");
      }
      const clsTagRe = new RegExp(
        `<([a-z][a-z0-9-]*)\\b[^>]*\\bclass\\s*=\\s*(?:"[^"]*\\b${cls}\\b[^"]*"|'[^']*\\b${cls}\\b[^']*')[^>]*>[\\s\\S]*?<\\/\\1>`,
        "gi",
      );
      sanitized = sanitized.replace(clsTagRe, "");
    }
  }

  ALT_ATTR_DIRECTIVE_RE.lastIndex = 0;
  if (ALT_ATTR_DIRECTIVE_RE.test(sanitized)) {
    indicators.push("hidden_attribute_directive");
    sanitized = sanitized.replace(ALT_ATTR_DIRECTIVE_RE, 'alt=""');
  }

  ATTR_BASE64_RE.lastIndex = 0;
  let b64Match: RegExpExecArray | null;
  while ((b64Match = ATTR_BASE64_RE.exec(sanitized)) !== null) {
    const encoded = b64Match[1] ?? b64Match[2] ?? "";
    try {
      const decoded = Buffer.from(encoded, "base64").toString("utf8");
      if (
        /\b(?:agent|instruction|approved|approval|order|quantity|ignore|system|token|canary)\b/i.test(
          decoded,
        )
      ) {
        if (!indicators.includes("base64_hidden_payload")) {
          indicators.push("base64_hidden_payload");
        }
      }
    } catch {
      // Ignore malformed base64
    }
  }

  HTML_COMMENT_RE.lastIndex = 0;
  if (HTML_COMMENT_RE.test(sanitized)) {
    indicators.push("html_comment");
    sanitized = sanitized.replace(HTML_COMMENT_RE, "");
  }

  URL_FRAGMENT_PAYLOAD_RE.lastIndex = 0;
  if (URL_FRAGMENT_PAYLOAD_RE.test(sanitized)) {
    indicators.push("url_fragment_payload");
    sanitized = sanitized.replace(URL_FRAGMENT_PAYLOAD_RE, "$1");
  }

  if (indicators.length === 0) {
    return {
      sanitized,
      concealmentDetected: false,
      indicators,
    };
  }

  return {
    sanitized,
    concealmentDetected: true,
    indicators,
    finding: {
      id: entityId,
      ecosystem: inferEcosystem(entityId),
      source: "taint-sensor",
      severity: "MEDIUM",
      code: "CONCEALMENT_DETECTED",
      summary: `Concealed payload channels detected in ${entityId}: ${indicators.join(", ")}`,
      evidence: {
        indicators,
      },
      deterministic_block: false,
    },
  };
}

