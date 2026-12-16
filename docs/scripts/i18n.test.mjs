import assert from "node:assert/strict";
import test from "node:test";
import {
  detectLocaleFromPath,
  entryIdToLogicalRoute,
  normalizeLogicalPath,
  prefixWithBase,
  resolveLanguageSwitchPath,
} from "../src/lib/i18n.ts";

test("detectLocaleFromPath classifies /zh-cn/ vs /en/ and root", () => {
  assert.equal(detectLocaleFromPath("/"), "en");
  assert.equal(detectLocaleFromPath("/en/"), "en");
  assert.equal(detectLocaleFromPath("/en/guides/host-management/"), "en");
  assert.equal(detectLocaleFromPath("/zh-cn"), "zh-CN");
  assert.equal(detectLocaleFromPath("/zh-cn/"), "zh-CN");
  assert.equal(detectLocaleFromPath("/zh-cn/guides/host-management/"), "zh-CN");
});

test("normalizeLogicalPath strips deployment base cleanly", () => {
  assert.equal(normalizeLogicalPath("/sshc", "/sshc"), "/");
  assert.equal(normalizeLogicalPath("/sshc/", "/sshc"), "/");
  assert.equal(normalizeLogicalPath("/sshc/en/guides/host-management", "/sshc"), "/en/guides/host-management/");
  assert.equal(normalizeLogicalPath("/sshc/zh-cn/reference/cli/ls/", "/sshc/"), "/zh-cn/reference/cli/ls/");
  assert.equal(normalizeLogicalPath("/en/index/", "/"), "/en/index/");
});

test("entryIdToLogicalRoute normalizes index and nested docs", () => {
  assert.equal(entryIdToLogicalRoute("en"), "/en/");
  assert.equal(entryIdToLogicalRoute("en/index.mdx"), "/en/");
  assert.equal(entryIdToLogicalRoute("zh-cn/guides/host-management.mdx"), "/zh-cn/guides/host-management/");
  assert.equal(entryIdToLogicalRoute("en/reference/cli/index"), "/en/reference/cli/");
});

test("resolveLanguageSwitchPath switches symmetric routes and falls back safely", () => {
  const validRoutes = new Set([
    "/en/",
    "/zh-cn/",
    "/en/guides/host-management/",
    "/zh-cn/guides/host-management/",
    "/en/only-english/",
  ]);

  // Symmetric EN -> ZH and ZH -> EN
  assert.equal(
    resolveLanguageSwitchPath("/en/guides/host-management/", "zh-CN", validRoutes),
    "/zh-cn/guides/host-management/",
  );
  assert.equal(
    resolveLanguageSwitchPath("/zh-cn/guides/host-management/", "en", validRoutes),
    "/en/guides/host-management/",
  );

  // Missing symmetric translation falls back to target language home without 404
  assert.equal(
    resolveLanguageSwitchPath("/en/only-english/", "zh-CN", validRoutes),
    "/zh-cn/",
  );

  // Root landing page and unknown routes fall back to target language home
  assert.equal(resolveLanguageSwitchPath("/", "zh-CN", validRoutes), "/zh-cn/");
  assert.equal(resolveLanguageSwitchPath("/", "en", validRoutes), "/en/");
  assert.equal(resolveLanguageSwitchPath("/404/", "zh-CN", validRoutes), "/zh-cn/");
});

test("prefixWithBase prefixes once and never creates /sshc/sshc/", () => {
  assert.equal(prefixWithBase("/", "/sshc"), "/sshc/");
  assert.equal(prefixWithBase("/en/", "/sshc"), "/sshc/en/");
  assert.equal(prefixWithBase("/zh-cn/guides/host-management/", "/sshc"), "/sshc/zh-cn/guides/host-management/");
  assert.equal(prefixWithBase("/sshc/en/", "/sshc"), "/sshc/en/");
  assert.equal(prefixWithBase("/en/", "/"), "/en/");
  assert.equal(prefixWithBase("/zh-cn/", "/custom/sub"), "/custom/sub/zh-cn/");
});
