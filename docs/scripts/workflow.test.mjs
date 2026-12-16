import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const workflowPath = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../.github/workflows/docs.yml",
);

test("docs.yml enforces read-only PR verification, serialized Pages publication, and main-only deployment", () => {
  const raw = fs.readFileSync(workflowPath, "utf8");

  // Full git history + least-privilege checkout
  assert.match(raw, /fetch-depth:\s*0/);
  assert.match(raw, /persist-credentials:\s*false/);

  // Top-level permissions must be read-only (no top-level pages: write)
  const beforeJobs = raw.split(/\njobs:\n/)[0];
  assert.match(beforeJobs, /permissions:\s*\n\s+contents:\s*read/);
  assert.doesNotMatch(beforeJobs, /pages:\s*write/);
  assert.doesNotMatch(beforeJobs, /contents:\s*write/);

  // Workflow-level concurrency keeps PRs isolated while serializing main/manual Pages runs end-to-end
  assert.match(beforeJobs, /concurrency:\s*\n\s+group:.*'pages'/);
  assert.match(beforeJobs, /cancel-in-progress:\s*\$\{\{\s*github\.event_name == 'pull_request'\s*\}\}/);

  // Trigger includes pull_request, main push only, and workflow_dispatch
  assert.match(beforeJobs, /pull_request:/);
  assert.match(beforeJobs, /branches:\s*\n\s+-\s*main/);
  assert.match(beforeJobs, /workflow_dispatch:/);

  // Verify job runs drift check, frozen install, build, check, lint, verify:dist, test
  assert.match(raw, /go run \.\/cmd\/docsgen --out docs --check/);
  assert.match(raw, /pnpm --dir docs install --frozen-lockfile/);
  assert.match(raw, /pnpm --dir docs run build/);
  assert.match(raw, /pnpm --dir docs run check/);
  assert.match(raw, /pnpm --dir docs run lint:docs/);
  assert.match(raw, /pnpm --dir docs run verify:dist/);
  assert.match(raw, /pnpm --dir docs run test/);

  // Deploy job depends on verify, runs only on main push or workflow_dispatch
  const deploySection = raw.split(/\n  deploy:\n/)[1];
  assert.ok(deploySection, "missing deploy job");
  assert.match(deploySection, /needs:\s*verify/);
  assert.match(
    deploySection,
    /if:\s*\(github\.event_name == 'push' && github\.ref == 'refs\/heads\/main'\) \|\| github\.event_name == 'workflow_dispatch'/,
  );
  assert.match(deploySection, /pages:\s*write/);
  assert.match(deploySection, /id-token:\s*write/);
  assert.match(deploySection, /actions\/deploy-pages@v5/);
});
