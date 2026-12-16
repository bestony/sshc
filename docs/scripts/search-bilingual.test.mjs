import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const distDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../dist");

const MIME = {
  ".js": "application/javascript",
  ".json": "application/json",
  ".html": "text/html",
  ".pf_meta": "application/octet-stream",
  ".pf_index": "application/octet-stream",
  ".pf_fragment": "application/octet-stream",
  ".pf_filter": "application/octet-stream",
  ".pagefind": "application/octet-stream",
};

test("bilingual Pagefind createInstance isolates current language and finds cross-language terms in both directions", async (t) => {
  const server = http.createServer((req, res) => {
    const urlPath = new URL(req.url, "http://127.0.0.1").pathname;
    if (!urlPath.startsWith("/sshc/")) {
      res.writeHead(404);
      res.end();
      return;
    }
    const rel = urlPath.slice("/sshc/".length);
    const filePath = path.join(distDir, rel);
    if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      res.writeHead(404);
      res.end();
      return;
    }
    res.writeHead(200, { "Content-Type": MIME[path.extname(filePath)] || "application/octet-stream" });
    fs.createReadStream(filePath).pipe(res);
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());

  const { port } = server.address();
  const origin = `http://127.0.0.1:${port}`;
  const bundleHref = `${origin}/sshc/pagefind/`;

  const origFetch = globalThis.fetch;
  const origWindow = globalThis.window;
  const origLocation = globalThis.location;
  const origDocument = globalThis.document;
  t.after(() => {
    globalThis.fetch = origFetch;
    globalThis.window = origWindow;
    globalThis.location = origLocation;
    globalThis.document = origDocument;
  });

  let htmlLang = "en";
  const htmlEl = {
    get lang() {
      return htmlLang;
    },
    getAttribute(attr) {
      return attr === "lang" ? htmlLang : null;
    },
    setAttribute(attr, val) {
      if (attr === "lang") htmlLang = val;
    },
    removeAttribute(attr) {
      if (attr === "lang") htmlLang = "";
    },
  };

  globalThis.window = { location: { origin, href: `${origin}/sshc/en/` } };
  globalThis.location = globalThis.window.location;
  globalThis.document = {
    currentScript: null,
    documentElement: htmlEl,
    querySelector: (sel) => (sel === "html" ? htmlEl : null),
  };
  globalThis.fetch = (input, init) => {
    const u = typeof input === "string" && input.startsWith("/") ? `${origin}${input}` : input;
    return origFetch(u, init);
  };

  const pfMod = await import(pathToFileURL(path.join(distDir, "pagefind/pagefind.js")).href);
  assert.equal(typeof pfMod.createInstance, "function", "Pagefind 1.6 must export createInstance");

  const createForLang = async (lang) => {
    const prev = htmlEl.getAttribute("lang");
    let inst;
    try {
      htmlEl.setAttribute("lang", lang);
      inst = pfMod.createInstance({ baseUrl: "/sshc/", basePath: bundleHref });
    } finally {
      htmlEl.setAttribute("lang", prev);
    }
    await inst.init();
    await inst.options({ baseUrl: "/sshc/" });
    return inst;
  };

  // Start on an English page (html lang="en") and create BOTH en and zh-cn instances from the SAME bundleHref
  const enInst = await createForLang("en");
  const zhInst = await createForLang("zh-cn");
  assert.equal(htmlEl.getAttribute("lang"), "en", "<html lang> must be restored immediately");

  // Direction 1 (from EN page): Chinese-only term ("端口敲门")
  const enForZhTerm = await enInst.search("端口敲门");
  const zhForZhTerm = await zhInst.search("端口敲门");
  assert.equal(enForZhTerm.results.length, 0, "EN-only scope must not match Chinese-only term");
  assert.ok(zhForZhTerm.results.length > 0, "All-languages / ZH instance must match Chinese-only term");
  const zhTop = await zhForZhTerm.results[0].data();
  assert.ok(zhTop.url.startsWith("/sshc/zh-cn/"), `unexpected ZH URL: ${zhTop.url}`);
  assert.ok(!zhTop.url.startsWith("/sshc/sshc/"), `double base in URL: ${zhTop.url}`);

  // Direction 2 (from ZH page): English-only term ("walkthrough")
  htmlEl.setAttribute("lang", "zh-CN");
  const zhForEnTerm = await zhInst.search("walkthrough");
  const enForEnTerm = await enInst.search("walkthrough");
  assert.equal(zhForEnTerm.results.length, 0, "ZH-only scope must not match English-only term");
  assert.ok(enForEnTerm.results.length > 0, "All-languages / EN instance must match English-only term");
  const enTop = await enForEnTerm.results[0].data();
  assert.ok(enTop.url.startsWith("/sshc/en/"), `unexpected EN URL: ${enTop.url}`);
  assert.ok(!enTop.url.startsWith("/sshc/sshc/"), `double base in URL: ${enTop.url}`);
});
