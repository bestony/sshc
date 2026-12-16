import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { verifyDist } from "./verify-dist.mjs";

const realDistDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../dist");

function copyDist(t) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sshc-verify-dist-"));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  fs.cpSync(realDistDir, tmp, { recursive: true });
  return tmp;
}

test("verifyDist passes on real built docs/dist", () => {
  const result = verifyDist({ distDir: realDistDir });
  assert.equal(result.ok, true, `unexpected errors: ${result.errors.join("\n")}`);
  assert.ok(result.stats.enPages >= 60);
  assert.equal(result.stats.enPages, result.stats.zhPages);
});

test("verifyDist fails when .nojekyll is missing", (t) => {
  const dir = copyDist(t);
  fs.rmSync(path.join(dir, ".nojekyll"));
  const result = verifyDist({ distDir: dir });
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.includes(".nojekyll")));
});

test("verifyDist fails when Pagefind search index is missing", (t) => {
  const dir = copyDist(t);
  fs.rmSync(path.join(dir, "pagefind"), { recursive: true, force: true });
  const result = verifyDist({ distDir: dir });
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.includes("pagefind")));
});

test("verifyDist fails on duplicate /sshc/sshc/ base prefix", (t) => {
  const dir = copyDist(t);
  const p = path.join(dir, "en/index.html");
  fs.writeFileSync(p, fs.readFileSync(p, "utf8") + '<a href="/sshc/sshc/en/">bad</a>');
  const result = verifyDist({ distDir: dir });
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.includes("/sshc/sshc/")));
});

test("verifyDist fails when hidden internal command token leaks", (t) => {
  const dir = copyDist(t);
  const p = path.join(dir, "llms.txt");
  fs.writeFileSync(p, fs.readFileSync(p, "utf8") + "\n- __askpass\n");
  const result = verifyDist({ distDir: dir });
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.includes("__askpass")));
});

test("verifyDist fails when zh-cn HTML lang attribute is wrong", (t) => {
  const dir = copyDist(t);
  const p = path.join(dir, "zh-cn/index.html");
  fs.writeFileSync(p, fs.readFileSync(p, "utf8").replace('<html lang="zh-CN"', '<html lang="en"'));
  const result = verifyDist({ distDir: dir });
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.includes('lang="zh-CN"')));
});
