import fs from "node:fs";
import path from "node:path";
import { parse as parseToml } from "smol-toml";

export interface ParsedDependency {
  ecosystem: "npm" | "PyPI";
  name: string;
  version: string;
  sourceFile: string;
  integrity?: string;
}

const EXACT_SEMVER_RE =
  /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const EXACT_PY_PIN_RE =
  /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==={0,1}\s*([A-Za-z0-9][A-Za-z0-9._+-]*)$/;
const POETRY_EXACT_VERSION_RE =
  /^(?:==\s*)?(\d+(?:\.\d+)*(?:[A-Za-z0-9._+-]*)?)$/;
const UNSAFE_TOML_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function assertNoUnsafeKeys(
  value: unknown,
  ancestors = new WeakSet<object>(),
): void {
  if (value === null || typeof value !== "object") {
    return;
  }
  if (ancestors.has(value)) {
    return;
  }
  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      for (const item of value) {
        assertNoUnsafeKeys(item, ancestors);
      }
      return;
    }
    for (const key of Object.getOwnPropertyNames(value)) {
      if (UNSAFE_TOML_KEYS.has(key)) {
        throw new Error(`Unsafe TOML key rejected: ${key}`);
      }
      assertNoUnsafeKeys(
        (value as Record<string, unknown>)[key],
        ancestors,
      );
    }
  } finally {
    ancestors.delete(value);
  }
}

function parseTomlSafe(content: string): Record<string, unknown> {
  const parsed = parseToml(content, { unsafeKeyBehaviour: "throw" });
  assertNoUnsafeKeys(parsed);
  return parsed as Record<string, unknown>;
}

function readWorkspaceFileIfPresent(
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
  const stat = fs.statSync(realFile);
  if (!stat.isFile()) {
    return null;
  }
  const content = fs.readFileSync(realFile, "utf8");
  return content.trim().length === 0 ? null : content;
}

function extractNpmNameFromPackagePath(pkgPath: string): string | null {
  const marker = "node_modules/";
  const idx = pkgPath.lastIndexOf(marker);
  if (idx === -1) {
    return null;
  }
  const name = pkgPath.slice(idx + marker.length).trim();
  return name.length > 0 ? name : null;
}

function parsePackageLockV1Dependencies(
  depsObj: unknown,
  sourceFile: string,
  out: ParsedDependency[],
): void {
  if (!isPlainRecord(depsObj)) {
    return;
  }
  for (const [name, meta] of Object.entries(depsObj)) {
    if (!isPlainRecord(meta)) {
      continue;
    }
    if (typeof meta.version === "string" && meta.version.trim().length > 0) {
      const dep: ParsedDependency = {
        ecosystem: "npm",
        name,
        version: meta.version.trim(),
        sourceFile,
      };
      if (typeof meta.integrity === "string" && meta.integrity.length > 0) {
        dep.integrity = meta.integrity;
      }
      out.push(dep);
    }
    if (meta.dependencies !== undefined) {
      parsePackageLockV1Dependencies(meta.dependencies, sourceFile, out);
    }
  }
}

function parsePackageLockJson(
  content: string,
  sourceFile: string,
): ParsedDependency[] {
  const parsed: unknown = JSON.parse(content);
  if (!isPlainRecord(parsed)) {
    throw new Error(`Invalid ${sourceFile}: expected JSON object`);
  }

  const out: ParsedDependency[] = [];

  if (isPlainRecord(parsed.packages)) {
    for (const [pkgPath, meta] of Object.entries(parsed.packages)) {
      if (pkgPath === "" || !isPlainRecord(meta)) {
        continue;
      }
      if (typeof meta.version !== "string" || meta.version.trim().length === 0) {
        continue;
      }
      const name =
        typeof meta.name === "string" && meta.name.trim().length > 0
          ? meta.name.trim()
          : extractNpmNameFromPackagePath(pkgPath);
      if (!name) {
        continue;
      }
      const dep: ParsedDependency = {
        ecosystem: "npm",
        name,
        version: meta.version.trim(),
        sourceFile,
      };
      if (typeof meta.integrity === "string" && meta.integrity.length > 0) {
        dep.integrity = meta.integrity;
      }
      out.push(dep);
    }
    return out;
  }

  if (parsed.dependencies !== undefined) {
    parsePackageLockV1Dependencies(parsed.dependencies, sourceFile, out);
  }

  return out;
}

function parsePackageJson(
  content: string,
  sourceFile: string,
): ParsedDependency[] {
  const parsed: unknown = JSON.parse(content);
  if (!isPlainRecord(parsed)) {
    throw new Error(`Invalid ${sourceFile}: expected JSON object`);
  }

  const out: ParsedDependency[] = [];
  const sections = [
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
  ] as const;

  for (const section of sections) {
    const map = parsed[section];
    if (!isPlainRecord(map)) {
      continue;
    }
    for (const [name, rawVer] of Object.entries(map)) {
      if (typeof rawVer !== "string") {
        continue;
      }
      const ver = rawVer.trim();
      if (EXACT_SEMVER_RE.test(ver)) {
        out.push({
          ecosystem: "npm",
          name,
          version: ver,
          sourceFile,
        });
      }
    }
  }

  return out;
}

function parsePipRequirementSpec(
  rawLine: string,
  sourceFile: string,
): ParsedDependency | null {
  const withoutComment = rawLine.replace(/(^|\s)#.*$/, "").trim();
  if (withoutComment.length === 0 || withoutComment.startsWith("-")) {
    return null;
  }
  const withoutMarker = (withoutComment.split(";")[0] ?? "").trim();
  if (withoutMarker.length === 0) {
    return null;
  }
  const match = EXACT_PY_PIN_RE.exec(withoutMarker);
  if (!match) {
    return null;
  }
  const name = match[1]?.trim();
  const version = match[2]?.trim();
  if (!name || !version || version.includes("*")) {
    return null;
  }
  return {
    ecosystem: "PyPI",
    name,
    version,
    sourceFile,
  };
}

function parseRequirementsTxt(
  content: string,
  sourceFile: string,
): ParsedDependency[] {
  const out: ParsedDependency[] = [];
  const lines = content.split(/\r?\n/);
  for (const line of lines) {
    const parsed = parsePipRequirementSpec(line, sourceFile);
    if (parsed) {
      out.push(parsed);
    }
  }
  return out;
}

function parsePoetryOrUvLock(
  content: string,
  sourceFile: string,
): ParsedDependency[] {
  const doc = parseTomlSafe(content);
  const packages = doc.package;
  if (!Array.isArray(packages)) {
    return [];
  }

  const out: ParsedDependency[] = [];
  for (const entry of packages) {
    if (!isPlainRecord(entry)) {
      continue;
    }
    if (
      typeof entry.name === "string" &&
      entry.name.trim().length > 0 &&
      typeof entry.version === "string" &&
      entry.version.trim().length > 0
    ) {
      out.push({
        ecosystem: "PyPI",
        name: entry.name.trim(),
        version: entry.version.trim(),
        sourceFile,
      });
    }
  }
  return out;
}

function parsePyprojectToml(
  content: string,
  sourceFile: string,
): ParsedDependency[] {
  const doc = parseTomlSafe(content);
  const out: ParsedDependency[] = [];

  if (isPlainRecord(doc.project)) {
    const projectDeps = doc.project.dependencies;
    if (Array.isArray(projectDeps)) {
      for (const spec of projectDeps) {
        if (typeof spec === "string") {
          const parsed = parsePipRequirementSpec(spec, sourceFile);
          if (parsed) {
            out.push(parsed);
          }
        }
      }
    }

    const optDeps = doc.project["optional-dependencies"];
    if (isPlainRecord(optDeps)) {
      for (const groupSpecs of Object.values(optDeps)) {
        if (!Array.isArray(groupSpecs)) {
          continue;
        }
        for (const spec of groupSpecs) {
          if (typeof spec === "string") {
            const parsed = parsePipRequirementSpec(spec, sourceFile);
            if (parsed) {
              out.push(parsed);
            }
          }
        }
      }
    }
  }

  if (
    isPlainRecord(doc.tool) &&
    isPlainRecord(doc.tool.poetry) &&
    isPlainRecord(doc.tool.poetry.dependencies)
  ) {
    for (const [name, rawSpec] of Object.entries(doc.tool.poetry.dependencies)) {
      if (name.toLowerCase() === "python") {
        continue;
      }
      const rawVer =
        typeof rawSpec === "string"
          ? rawSpec
          : isPlainRecord(rawSpec) && typeof rawSpec.version === "string"
            ? rawSpec.version
            : null;
      if (!rawVer) {
        continue;
      }
      const match = POETRY_EXACT_VERSION_RE.exec(rawVer.trim());
      if (match && match[1]) {
        out.push({
          ecosystem: "PyPI",
          name,
          version: match[1],
          sourceFile,
        });
      }
    }
  }

  return out;
}

/**
 * Statically parses npm (`package-lock.json`, `package.json`) and Python
 * (`requirements.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock`) manifests
 * inside `workspaceRoot`, deduplicating by `(ecosystem, name, version)`.
 */
export async function parseWorkspaceDependencies(
  workspaceRoot: string,
): Promise<ParsedDependency[]> {
  if (!fs.existsSync(workspaceRoot)) {
    return [];
  }
  const resolvedRoot = fs.realpathSync(path.resolve(workspaceRoot));
  const collected: ParsedDependency[] = [];

  const packageLock = readWorkspaceFileIfPresent(
    resolvedRoot,
    "package-lock.json",
  );
  if (packageLock !== null) {
    collected.push(...parsePackageLockJson(packageLock, "package-lock.json"));
  } else {
    const packageJson = readWorkspaceFileIfPresent(resolvedRoot, "package.json");
    if (packageJson !== null) {
      collected.push(...parsePackageJson(packageJson, "package.json"));
    }
  }

  const requirementsTxt = readWorkspaceFileIfPresent(
    resolvedRoot,
    "requirements.txt",
  );
  if (requirementsTxt !== null) {
    collected.push(
      ...parseRequirementsTxt(requirementsTxt, "requirements.txt"),
    );
  }

  const poetryLock = readWorkspaceFileIfPresent(resolvedRoot, "poetry.lock");
  if (poetryLock !== null) {
    collected.push(...parsePoetryOrUvLock(poetryLock, "poetry.lock"));
  }

  const uvLock = readWorkspaceFileIfPresent(resolvedRoot, "uv.lock");
  if (uvLock !== null) {
    collected.push(...parsePoetryOrUvLock(uvLock, "uv.lock"));
  }

  const pyprojectToml = readWorkspaceFileIfPresent(
    resolvedRoot,
    "pyproject.toml",
  );
  if (pyprojectToml !== null) {
    collected.push(...parsePyprojectToml(pyprojectToml, "pyproject.toml"));
  }

  const deduped = new Map<string, ParsedDependency>();
  for (const dep of collected) {
    const key = `${dep.ecosystem}\0${dep.name}\0${dep.version}`;
    const existing = deduped.get(key);
    if (!existing) {
      deduped.set(key, dep);
    } else if (!existing.integrity && dep.integrity) {
      existing.integrity = dep.integrity;
    }
  }

  return Array.from(deduped.values());
}

