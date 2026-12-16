import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

function normalizeSite(site) {
  return (site || "https://bestony.github.io").replace(/\/+$/, "");
}

function normalizeBase(base) {
  if (!base || base === "/") return "/";
  const trimmed = base.replace(/^\/+|\/+$/g, "");
  return trimmed ? `/${trimmed}` : "/";
}

function walkFiles(dir, rootDir = dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, rootDir, out);
    } else {
      out.push(path.relative(rootDir, full).split(path.sep).join("/"));
    }
  }
  return out;
}

export function verifyDist({
  distDir,
  site = process.env.DOCS_SITE ?? "https://bestony.github.io",
  base = process.env.DOCS_BASE ?? "/sshc",
  forbiddenSlugs = [],
} = {}) {
  const errors = [];
  const cleanSite = normalizeSite(site);
  const cleanBase = normalizeBase(base);
  const basePrefix = cleanBase === "/" ? "" : cleanBase;
  const fullOriginBase = `${cleanSite}${basePrefix}`;

  const fail = (msg) => errors.push(msg);
  const exists = (rel) => fs.existsSync(path.join(distDir, rel));
  const readText = (rel) => fs.readFileSync(path.join(distDir, rel), "utf8");

  if (!fs.existsSync(distDir)) {
    return { ok: false, errors: [`dist directory does not exist: ${distDir}`] };
  }

  // 1. Required static files and GitHub Pages markers
  for (const rel of [
    ".nojekyll",
    "robots.txt",
    "sitemap-index.xml",
    "sitemap-0.xml",
    "llms.txt",
    "en/llms.txt",
    "zh-cn/llms.txt",
    "llms-full.txt",
    "schema/v1.json",
    "index.html",
    "en/index.html",
    "zh-cn/index.html",
    "en/index.md",
    "zh-cn/index.md",
    "pagefind/pagefind.js",
    "pagefind/pagefind-entry.json",
  ]) {
    if (!exists(rel)) {
      fail(`missing required static artifact: ${rel}`);
    }
  }

  // Ensure pure static output (no server adapter artifacts)
  for (const serverArtifact of ["_worker.js", "wrangler.jsonc", "server/entry.mjs"]) {
    if (exists(serverArtifact)) {
      fail(`unexpected server-adapter artifact in static dist: ${serverArtifact}`);
    }
  }

  // 2. robots.txt & sitemap checks
  if (exists("robots.txt")) {
    const robots = readText("robots.txt");
    const expectedSitemap = `Sitemap: ${fullOriginBase}/sitemap-index.xml`;
    if (!robots.includes(expectedSitemap)) {
      fail(`robots.txt missing expected sitemap line: ${expectedSitemap}`);
    }
  }

  if (exists("sitemap-0.xml")) {
    const sitemap = readText("sitemap-0.xml");
    if (!sitemap.includes(`${fullOriginBase}/en/`) || !sitemap.includes(`${fullOriginBase}/zh-cn/`)) {
      fail(`sitemap-0.xml missing expected ${fullOriginBase}/en/ or /zh-cn/ entries`);
    }
    for (const slug of forbiddenSlugs) {
      if (sitemap.includes(slug)) {
        fail(`sitemap-0.xml must not include excluded slug: ${slug}`);
      }
    }
  }

  // 3. Static AI outputs (llms.txt, section llms.txt, llms-full.txt)
  if (exists("llms.txt")) {
    const llms = readText("llms.txt");
    for (const expectedUrl of [
      `${fullOriginBase}/llms-full.txt`,
      `${fullOriginBase}/en/llms.txt`,
      `${fullOriginBase}/zh-cn/llms.txt`,
    ]) {
      if (!llms.includes(expectedUrl)) {
        fail(`llms.txt missing expected URL: ${expectedUrl}`);
      }
    }
  }

  for (const sectionLlms of ["en/llms.txt", "zh-cn/llms.txt"]) {
    if (exists(sectionLlms)) {
      const content = readText(sectionLlms);
      if (!content.includes(`${fullOriginBase}/`)) {
        fail(`${sectionLlms} missing URLs rooted at ${fullOriginBase}/`);
      }
      for (const slug of forbiddenSlugs) {
        if (content.includes(slug)) {
          fail(`${sectionLlms} must not include excluded slug: ${slug}`);
        }
      }
    }
  }

  if (exists("llms-full.txt")) {
    const llmsFull = readText("llms-full.txt");
    if (llmsFull.trim().length < 1000) {
      fail("llms-full.txt is unexpectedly small");
    }
    for (const slug of forbiddenSlugs) {
      if (llmsFull.includes(slug)) {
        fail(`llms-full.txt must not include excluded slug: ${slug}`);
      }
    }
  }

  // 4. Machine-readable JSON Schema bundle
  if (exists("schema/v1.json")) {
    try {
      const parsed = JSON.parse(readText("schema/v1.json"));
      const count = Object.keys(parsed).length;
      if (count < 50) {
        fail(`schema/v1.json contains only ${count} command schemas (expected >= 50)`);
      }
    } catch (err) {
      fail(`schema/v1.json is invalid JSON: ${err.message}`);
    }
  }

  // 5. Pagefind bilingual index verification
  if (exists("pagefind/pagefind-entry.json")) {
    try {
      const entry = JSON.parse(readText("pagefind/pagefind-entry.json"));
      const enCount = entry?.languages?.en?.page_count ?? 0;
      const zhCount = entry?.languages?.["zh-cn"]?.page_count ?? 0;
      if (enCount <= 0 || zhCount <= 0) {
        fail(`pagefind-entry.json missing bilingual indexes: en=${enCount}, zh-cn=${zhCount}`);
      }
    } catch (err) {
      fail(`pagefind-entry.json is invalid JSON: ${err.message}`);
    }
    const pfIndexFiles = walkFiles(path.join(distDir, "pagefind/index"));
    const pfFragmentFiles = walkFiles(path.join(distDir, "pagefind/fragment"));
    if (pfIndexFiles.length === 0 || pfFragmentFiles.length === 0) {
      fail("pagefind index or fragment directories are empty");
    }
  }

  // 6. Walk all dist files for HTML lang, per-page index.md, sidebar isolation, base path integrity, and hidden command exclusion
  const allFiles = walkFiles(distDir);
  const enDocRoutes = new Set();
  const zhDocRoutes = new Set();
  const doubleBase = basePrefix ? `${basePrefix}${basePrefix}/` : null;
  const forbiddenEverywhere = ["__askpass", "__complete", "__completeNoDesc"];
  const hiddenRouteSegments = [
    "/reference/cli/proxy/",
    "/reference/cli/__askpass/",
    "/reference/cli/__complete/",
    "/reference/cli/__completeNoDesc/",
  ];

  for (const rel of allFiles) {
    for (const seg of hiddenRouteSegments) {
      if (`/${rel}`.includes(seg)) {
        fail(`hidden internal command page found in dist: ${rel}`);
      }
    }

    if (rel.endsWith(".html") || rel.endsWith(".md") || rel.endsWith(".txt") || rel.endsWith(".xml")) {
      const text = readText(rel);
      if (doubleBase && text.includes(doubleBase)) {
        fail(`duplicate base prefix "${doubleBase}" found in ${rel}`);
      }
      for (const token of forbiddenEverywhere) {
        if (text.includes(token)) {
          fail(`hidden internal command token "${token}" leaked in ${rel}`);
        }
      }
    }

    if (rel.startsWith("en/") && rel.endsWith("/index.html")) {
      const subRoute = rel.slice("en/".length, -"/index.html".length);
      enDocRoutes.add(subRoute);
      checkDocPage(rel, "en", basePrefix, readText, exists, fail);
    } else if (rel === "en/index.html") {
      enDocRoutes.add("");
      checkDocPage(rel, "en", basePrefix, readText, exists, fail);
    } else if (rel.startsWith("zh-cn/") && rel.endsWith("/index.html")) {
      const subRoute = rel.slice("zh-cn/".length, -"/index.html".length);
      zhDocRoutes.add(subRoute);
      checkDocPage(rel, "zh-CN", basePrefix, readText, exists, fail);
    } else if (rel === "zh-cn/index.html") {
      zhDocRoutes.add("");
      checkDocPage(rel, "zh-CN", basePrefix, readText, exists, fail);
    }
  }

  // Verify EN and ZH-CN documentation trees are symmetric
  for (const r of enDocRoutes) {
    if (!zhDocRoutes.has(r)) {
      fail(`missing zh-cn counterpart for en route: /en/${r}`);
    }
  }
  for (const r of zhDocRoutes) {
    if (!enDocRoutes.has(r)) {
      fail(`missing en counterpart for zh-cn route: /zh-cn/${r}`);
    }
  }

  // Verify root landing page assets use basePrefix
  if (exists("index.html") && basePrefix) {
    const rootHtml = readText("index.html");
    if (/(?:href|src)="\/_astro\//.test(rootHtml)) {
      fail(`index.html contains unbased /_astro/ asset reference (expected ${basePrefix}/_astro/)`);
    }
    if (!rootHtml.includes(`href="${basePrefix}/en/"`) || !rootHtml.includes(`href="${basePrefix}/zh-cn/"`)) {
      fail(`index.html missing language entry links (${basePrefix}/en/ and ${basePrefix}/zh-cn/)`);
    }
  }

  return {
    ok: errors.length === 0,
    errors,
    stats: {
      totalFiles: allFiles.length,
      enPages: enDocRoutes.size,
      zhPages: zhDocRoutes.size,
    },
  };
}

function checkDocPage(relHtml, expectedLang, basePrefix, readText, exists, fail) {
  const html = readText(relHtml);
  const langTag = `<html lang="${expectedLang}"`;
  if (!html.includes(langTag)) {
    fail(`${relHtml} missing expected ${langTag}`);
  }
  if (basePrefix && /(?:href|src)="\/_astro\//.test(html)) {
    fail(`${relHtml} contains unbased /_astro/ asset reference`);
  }

  // Verify sidebar language isolation
  const sidebarMatch = html.match(/<aside id="desktop-sidebar"[\s\S]*?<\/aside>/);
  if (sidebarMatch) {
    const otherLangPrefix = expectedLang === "en" ? `${basePrefix}/zh-cn/` : `${basePrefix}/en/`;
    if (sidebarMatch[0].includes(`href="${otherLangPrefix}`)) {
      fail(`${relHtml} sidebar leaked cross-language link (${otherLangPrefix})`);
    }
  }

  // Verify matching per-page static Markdown exists and has no layout chrome
  const relMd = relHtml.replace(/index\.html$/, "index.md");
  if (!exists(relMd)) {
    fail(`missing static Markdown counterpart for ${relHtml}: ${relMd}`);
  } else {
    const md = readText(relMd);
    if (md.includes("<aside id=\"desktop-sidebar\"") || md.includes("<header")) {
      fail(`${relMd} unexpectedly contains HTML layout chrome`);
    }
  }
}

// CLI execution
const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const args = process.argv.slice(2);
  let distDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../dist");
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--dist" && args[i + 1]) {
      distDir = path.resolve(args[++i]);
    }
  }
  const result = verifyDist({ distDir });
  if (!result.ok) {
    for (const err of result.errors) {
      console.error(`FAIL: ${err}`);
    }
    console.error(`verify-dist failed with ${result.errors.length} error(s).`);
    process.exit(1);
  }
  console.log(
    `verify-dist passed: ${result.stats.enPages} en pages, ${result.stats.zhPages} zh-cn pages, ${result.stats.totalFiles} static files verified.`,
  );
}
