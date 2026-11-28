import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { DepVacDatabase } from "../src/core/db.js";
import { type ParsedDependency } from "../src/scanners/lockfile-parser.js";
import { queryOsvBatch } from "../src/scanners/osv-client.js";

function makeDeps(count: number): ParsedDependency[] {
  return Array.from({ length: count }, (_, i) => ({
    ecosystem: i % 2 === 0 ? "npm" : "PyPI",
    name: `pkg-${i}`,
    version: `1.0.${i}`,
    sourceFile: i % 2 === 0 ? "package-lock.json" : "requirements.txt",
  }));
}

describe("Live Keyless OSV Batch Client", () => {
  it("chunks >1000 items, resolves per-query next_page_token pagination preserving original indices, and never sends purl", async () => {
    const deps = makeDeps(1005);
    const batchRequests: Array<{ queries: Array<Record<string, unknown>> }> = [];
    const vulnFetches: string[] = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();

      if (url === "https://api.osv.dev/v1/querybatch") {
        const body = JSON.parse(String(init?.body)) as {
          queries: Array<Record<string, unknown>>;
        };
        batchRequests.push(body);

        for (const q of body.queries) {
          assert.equal("purl" in q, false, "Must never send purl with package");
          assert.ok("package" in q);
        }

        // First chunk (1000 items): item 14 has vuln + next_page_token; item 900 has next_page_token
        if (batchRequests.length === 1) {
          const results = body.queries.map((_, idx) => {
            if (idx === 14) {
              return {
                vulns: [{ id: "GHSA-page1-14" }],
                next_page_token: "tok-14",
              };
            }
            if (idx === 900) {
              return {
                vulns: [],
                next_page_token: "tok-900",
              };
            }
            return { vulns: [] };
          });
          return new Response(JSON.stringify({ results }), { status: 200 });
        }

        // Pagination follow-up for chunk 1: should ONLY resend the 2 unfinished items (14 and 900)
        if (batchRequests.length === 2) {
          assert.equal(body.queries.length, 2);
          assert.equal(body.queries[0]?.page_token, "tok-14");
          assert.equal(body.queries[1]?.page_token, "tok-900");
          return new Response(
            JSON.stringify({
              results: [
                { vulns: [{ id: "GHSA-page2-14" }] },
                { vulns: [{ id: "PYSEC-page2-900" }] },
              ],
            }),
            { status: 200 },
          );
        }

        // Second chunk (remaining 5 items: indices 1000..1004)
        assert.equal(body.queries.length, 5);
        return new Response(
          JSON.stringify({
            results: body.queries.map((_, idx) =>
              idx === 3 ? { vulns: [{ id: "GHSA-chunk2-1003" }] } : { vulns: [] },
            ),
          }),
          { status: 200 },
        );
      }

      if (url.startsWith("https://api.osv.dev/v1/vulns/")) {
        const id = decodeURIComponent(url.slice("https://api.osv.dev/v1/vulns/".length));
        vulnFetches.push(id);
        return new Response(
          JSON.stringify({
            id,
            summary: `Advisory for ${id}`,
            database_specific: {
              severity: id === "PYSEC-page2-900" ? "CRITICAL" : "HIGH",
            },
          }),
          { status: 200 },
        );
      }

      throw new Error(`Unexpected URL: ${url}`);
    };

    const result = await queryOsvBatch(deps, { fetchImpl: mockFetch });
    assert.deepEqual(result.upstreamErrors, []);
    assert.equal(batchRequests.length, 3);
    assert.equal(vulnFetches.length, 4);

    const foundMap = new Map(
      result.findings.map((f) => [
        `${f.evidence.vuln_id}`,
        { id: f.id, severity: f.severity, block: f.deterministic_block },
      ]),
    );

    assert.deepEqual(foundMap.get("GHSA-page1-14"), {
      id: "npm:pkg-14@1.0.14",
      severity: "HIGH",
      block: true,
    });
    assert.deepEqual(foundMap.get("GHSA-page2-14"), {
      id: "npm:pkg-14@1.0.14",
      severity: "HIGH",
      block: true,
    });
    assert.deepEqual(foundMap.get("PYSEC-page2-900"), {
      id: "npm:pkg-900@1.0.900",
      severity: "CRITICAL",
      block: true,
    });
    assert.deepEqual(foundMap.get("GHSA-chunk2-1003"), {
      id: "PyPI:pkg-1003@1.0.1003",
      severity: "HIGH",
      block: true,
    });
  });

  it("uses SQLite 15-min cache to avoid duplicate GET /v1/vulns/{id} calls", async () => {
    const db = new DepVacDatabase(":memory:");
    try {
      let vulnGetCount = 0;
      const deps: ParsedDependency[] = [
        {
          ecosystem: "npm",
          name: "lodash",
          version: "4.17.20",
          sourceFile: "package-lock.json",
        },
      ];

      const mockFetch: typeof fetch = async (input) => {
        const url = String(input);
        if (url === "https://api.osv.dev/v1/querybatch") {
          return new Response(
            JSON.stringify({
              results: [{ vulns: [{ id: "GHSA-cached-1" }] }],
            }),
            { status: 200 },
          );
        }
        vulnGetCount += 1;
        return new Response(
          JSON.stringify({
            id: "GHSA-cached-1",
            summary: "Cached vuln",
            database_specific: { severity: "MEDIUM" },
          }),
          { status: 200 },
        );
      };

      const first = await queryOsvBatch(deps, { db, fetchImpl: mockFetch });
      const second = await queryOsvBatch(deps, { db, fetchImpl: mockFetch });

      assert.equal(vulnGetCount, 1);
      assert.equal(first.findings[0]?.severity, "MEDIUM");
      assert.equal(first.findings[0]?.deterministic_block, false);
      assert.equal(second.findings[0]?.severity, "MEDIUM");
    } finally {
      db.close();
    }
  });

  it("fails closed with SCAN_INCOMPLETE_UPSTREAM_ERROR on HTTP 503 or request timeout", async () => {
    const deps = makeDeps(2);

    const outageFetch: typeof fetch = async () =>
      new Response("Service Unavailable", { status: 503 });

    const outageResult = await queryOsvBatch(deps, { fetchImpl: outageFetch });
    assert.equal(outageResult.findings.length, 0);
    assert.equal(outageResult.upstreamErrors.length, 1);
    assert.ok(
      outageResult.upstreamErrors[0]?.includes("SCAN_INCOMPLETE_UPSTREAM_ERROR"),
    );

    const slowFetch: typeof fetch = (_input, init) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          reject(init.signal?.reason ?? new Error("Timed out"));
        });
      });

    const timeoutResult = await queryOsvBatch(deps, {
      fetchImpl: slowFetch,
      timeoutMs: 25,
    });
    assert.equal(timeoutResult.upstreamErrors.length, 1);
    assert.ok(
      timeoutResult.upstreamErrors[0]?.includes("SCAN_INCOMPLETE_UPSTREAM_ERROR"),
    );
  });

  it("aborts immediately when caller AbortSignal fires", async () => {
    const controller = new AbortController();
    const deps = makeDeps(1);

    const hangingFetch: typeof fetch = (_input, init) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          reject(init.signal?.reason ?? new DOMException("Aborted", "AbortError"));
        });
        setTimeout(() => controller.abort(new Error("KILL_SWITCH_ENGAGED")), 15);
      });

    await assert.rejects(
      () =>
        queryOsvBatch(deps, {
          fetchImpl: hangingFetch,
          signal: controller.signal,
          timeoutMs: 5_000,
        }),
      /KILL_SWITCH_ENGAGED|AbortError/i,
    );
  });
});

