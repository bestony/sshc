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

  const baseFileHref = pathToFileURL(path.join(distDir, "pagefind/pagefind.js")).href;

  const createForLang = async (lang, runTag) => {
    // Load distinct ES module URL per language (matching providers/pagefind.ts `?lang=...`)
    // so each language gets its own WASM runtime and stemmer.
    const pfMod = await import(`${baseFileHref}?lang=${lang}&run=${runTag}`);
    assert.equal(typeof pfMod.createInstance, "function", "Pagefind 1.6 must export createInstance");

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

  // Cold-start Order A: initialize Chinese FIRST, then switch to English and run a stemmed English query.
  // Before per-language module isolation, initializing zh-cn first loaded wasm.unknown (no English stemmer)
  // into the shared module, causing English stemmed queries like "configuration" to return 0 results.
  htmlEl.setAttribute("lang", "zh-CN");
  const zhFirst = await createForLang("zh-cn", "zh-first");
  assert.equal(htmlEl.getAttribute("lang"), "zh-CN", "<html lang> must stay zh-CN");
  const enSecond = await createForLang("en", "zh-first");
  assert.equal(htmlEl.getAttribute("lang"), "zh-CN", "<html lang> must be restored after en init");

  const enStemmedAfterZh = await enSecond.search("configuration");
  assert.ok(
    enStemmedAfterZh.results.length > 0,
    "English stemmed query ('configuration') must still return results when zh-cn initialized first",
  );
  const enStemmedTop = await enStemmedAfterZh.results[0].data();
  assert.ok(enStemmedTop.url.startsWith("/sshc/en/"), `unexpected EN URL: ${enStemmedTop.url}`);
  assert.ok(!enStemmedTop.url.startsWith("/sshc/sshc/"), `double base in URL: ${enStemmedTop.url}`);

  const zhForEnTermA = await zhFirst.search("walkthrough");
  const enForEnTermA = await enSecond.search("walkthrough");
  assert.equal(zhForEnTermA.results.length, 0, "ZH-only scope must not match English-only term");
  assert.ok(enForEnTermA.results.length > 0, "All-languages / EN instance must match English-only term");

  const zhForZhTermA = await zhFirst.search("端口敲门");
  const enForZhTermA = await enSecond.search("端口敲门");
  assert.equal(enForZhTermA.results.length, 0, "EN-only scope must not match Chinese-only term");
  assert.ok(zhForZhTermA.results.length > 0, "ZH instance must match Chinese-only term");

  // Cold-start Order B: initialize English FIRST, then initialize Chinese.
  htmlEl.setAttribute("lang", "en");
  const enFirst = await createForLang("en", "en-first");
  const zhSecond = await createForLang("zh-cn", "en-first");
  assert.equal(htmlEl.getAttribute("lang"), "en", "<html lang> must be restored immediately");

  // Direction 1 (from EN page): Chinese-only term ("端口敲门")
  const enForZhTerm = await enFirst.search("端口敲门");
  const zhForZhTerm = await zhSecond.search("端口敲门");
  assert.equal(enForZhTerm.results.length, 0, "EN-only scope must not match Chinese-only term");
  assert.ok(zhForZhTerm.results.length > 0, "All-languages / ZH instance must match Chinese-only term");
  const zhTop = await zhForZhTerm.results[0].data();
  assert.ok(zhTop.url.startsWith("/sshc/zh-cn/"), `unexpected ZH URL: ${zhTop.url}`);
  assert.ok(!zhTop.url.startsWith("/sshc/sshc/"), `double base in URL: ${zhTop.url}`);

  // Direction 2 (from ZH page): English-only term ("walkthrough") + stemmed English term ("configuration")
  htmlEl.setAttribute("lang", "zh-CN");
  const zhForEnTerm = await zhSecond.search("walkthrough");
  const enForEnTerm = await enFirst.search("walkthrough");
  assert.equal(zhForEnTerm.results.length, 0, "ZH-only scope must not match English-only term");
  assert.ok(enForEnTerm.results.length > 0, "All-languages / EN instance must match English-only term");
  const enTop = await enForEnTerm.results[0].data();
  assert.ok(enTop.url.startsWith("/sshc/en/"), `unexpected EN URL: ${enTop.url}`);
  assert.ok(!enTop.url.startsWith("/sshc/sshc/"), `double base in URL: ${enTop.url}`);

  const enStemmedFirst = await enFirst.search("configuration");
  assert.equal(
    enStemmedAfterZh.results.length,
    enStemmedFirst.results.length,
    "English stemmed result count must match regardless of whether zh-cn or en initialized first",
  );
});
