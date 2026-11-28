import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import { parseWorkspaceDependencies } from "../src/scanners/lockfile-parser.js";

describe("Multi-Ecosystem Lockfile Parser (npm + Python)", () => {
  const tempDirs: string[] = [];

  function makeTempRepo(): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "depvac-lockfile-test-"));
    tempDirs.push(dir);
    return dir;
  }

  after(() => {
    for (const dir of tempDirs) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("parses package-lock.json v3, requirements.txt, poetry.lock, uv.lock, and pyproject.toml with deduplication", async () => {
    const repo = makeTempRepo();

    fs.writeFileSync(
      path.join(repo, "package-lock.json"),
      JSON.stringify({
        name: "demo",
        lockfileVersion: 3,
        packages: {
          "": { name: "demo", version: "1.0.0" },
          "node_modules/lodash": {
            version: "4.17.20",
            integrity: "sha512-abc",
          },
          "node_modules/a/node_modules/@scope/nested-pkg": {
            version: "2.1.0",
          },
        },
      }),
      "utf8",
    );

    fs.writeFileSync(
      path.join(repo, "requirements.txt"),
      [
        "# top comment",
        "-r base.txt",
        "requests[security]==2.31.0; python_version >= '3.10' # inline comment",
        "flask>=2.0.0",
        "urllib3==2.0.7",
      ].join("\n"),
      "utf8",
    );

    fs.writeFileSync(
      path.join(repo, "poetry.lock"),
      `
[[package]]
name = "urllib3"
version = "2.0.7"

[[package]]
name = "jinja2"
version = "3.1.2"
`,
      "utf8",
    );

    fs.writeFileSync(
      path.join(repo, "uv.lock"),
      `
version = 1

[[package]]
name = "demo-root"

[[package]]
name = "pydantic"
version = "2.9.2"
`,
      "utf8",
    );

    fs.writeFileSync(
      path.join(repo, "pyproject.toml"),
      `
[project]
name = "demo"
dependencies = [
  "httpx==0.27.0; python_version >= '3.11'",
  "anyio>=4.0.0",
]
`,
      "utf8",
    );

    const deps = await parseWorkspaceDependencies(repo);
    assert.deepEqual(
      deps.map((d) => `${d.ecosystem}:${d.name}@${d.version}`).sort(),
      [
        "PyPI:httpx@0.27.0",
        "PyPI:jinja2@3.1.2",
        "PyPI:pydantic@2.9.2",
        "PyPI:requests@2.31.0",
        "PyPI:urllib3@2.0.7",
        "npm:@scope/nested-pkg@2.1.0",
        "npm:lodash@4.17.20",
      ],
    );

    const lodash = deps.find((d) => d.name === "lodash");
    assert.equal(lodash?.integrity, "sha512-abc");
  });

  it("falls back to package.json exact pins only when package-lock.json is absent", async () => {
    const repo = makeTempRepo();
    fs.writeFileSync(
      path.join(repo, "package.json"),
      JSON.stringify({
        dependencies: {
          "exact-pkg": "1.2.3",
          "caret-pkg": "^1.2.3",
          "tilde-pkg": "~2.0.0",
        },
        devDependencies: {
          "exact-dev": "0.5.0-beta.1",
        },
      }),
      "utf8",
    );

    const deps = await parseWorkspaceDependencies(repo);
    assert.deepEqual(
      deps.map((d) => `${d.name}@${d.version}`).sort(),
      ["exact-dev@0.5.0-beta.1", "exact-pkg@1.2.3"],
    );
  });

  it("rejects prototype-polluting TOML keys (__proto__) safely without polluting Object.prototype", async () => {
    const repo = makeTempRepo();
    fs.writeFileSync(
      path.join(repo, "pyproject.toml"),
      `
[project]
name = "evil"

[__proto__]
polluted = "yes"
`,
      "utf8",
    );

    await assert.rejects(() => parseWorkspaceDependencies(repo), /unsafe|__proto__/i);
    assert.equal(({} as Record<string, unknown>).polluted, undefined);
  });

  it("returns [] cleanly for missing or empty workspaces", async () => {
    const emptyRepo = makeTempRepo();
    fs.writeFileSync(path.join(emptyRepo, "requirements.txt"), "   \n# only comment\n", "utf8");
    assert.deepEqual(await parseWorkspaceDependencies(emptyRepo), []);

    const missingDir = path.join(emptyRepo, "does-not-exist");
    assert.deepEqual(await parseWorkspaceDependencies(missingDir), []);
  });
});

