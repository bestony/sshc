import { mergeSearchIndexes } from "@cloudflare/nimbus-docs/client";
import type { SearchProvider, SearchResult } from "@cloudflare/nimbus-docs/types";
import { config, searchIndex } from "virtual:nimbus/config";

interface PagefindSubResult {
  title?: string;
  url?: string;
}

interface PagefindResultData {
  url: string;
  excerpt?: string;
  meta?: { title?: string };
  sub_results?: PagefindSubResult[];
}

interface PagefindResultRef {
  id: string;
  score: number;
  data(): Promise<PagefindResultData>;
}

interface PagefindSearchResponse {
  results: PagefindResultRef[];
}

interface PagefindFilters {
  [key: string]: string | string[] | { none?: string | string[]; any?: string | string[] };
}

interface PagefindInstanceApi {
  init(): Promise<void>;
  options(options: { baseUrl?: string; basePath?: string }): Promise<void>;
  mergeIndex(indexPath: string, options?: { baseUrl?: string; language?: string }): Promise<void>;
  search(query: string, options?: { filters?: PagefindFilters }): Promise<PagefindSearchResponse>;
  filters(): Promise<Record<string, Record<string, number>>>;
}

interface PagefindModule extends PagefindInstanceApi {
  createInstance?(options?: { baseUrl?: string; basePath?: string }): PagefindInstanceApi;
}

export type SearchScope = "current" | "all";
type IndexLang = "en" | "zh-cn";

interface LoadedLangInstance {
  api: PagefindInstanceApi;
  indexedVersions: Set<string>;
}

const pagefindModulePromises = new Map<IndexLang, Promise<PagefindModule>>();
const instances = new Map<IndexLang, Promise<LoadedLangInstance>>();
let activeScope: SearchScope = "current";

const excludeDeprecated: PagefindFilters | undefined =
  config.versions && config.versions.deprecated && config.versions.deprecated.length > 0
    ? { status: { none: "deprecated" } }
    : undefined;

function activePageLang(): IndexLang {
  const raw = (document.documentElement.lang || "en").toLowerCase();
  return raw.startsWith("zh") ? "zh-cn" : "en";
}

function siblingLang(lang: IndexLang): IndexLang {
  return lang === "zh-cn" ? "en" : "zh-cn";
}

function normalizedBaseUrl(): string {
  return `${(import.meta.env.BASE_URL ?? "/").replace(/\/+$/, "")}/`;
}

function normalizeResultUrl(url: string, baseUrl: string): string {
  if (!url || baseUrl === "/") return url;
  const dup = `${baseUrl}${baseUrl.slice(1)}`;
  if (url.startsWith(dup)) {
    return url.slice(baseUrl.length - 1);
  }
  return url;
}

export function setSearchScope(scope: SearchScope): void {
  activeScope = scope;
}

function filtersForPage(indexedVersions: Set<string>): PagefindFilters | undefined {
  const deprecated = document.querySelector('[data-pagefind-filter="status:deprecated"]');
  const version = document
    .querySelector('[data-pagefind-filter^="version:"]')
    ?.getAttribute("data-pagefind-filter")
    ?.slice("version:".length);
  if (deprecated && version && indexedVersions.has(version)) return { version };
  return excludeDeprecated;
}

/**
 * Load an isolated Pagefind ES module instance per language (`?lang=en` vs `?lang=zh-cn`).
 * Pagefind 1.6 caches a single WebAssembly runtime (and its language stemmer) and Web Worker
 * per ES module instance; loading separate module URLs prevents Chinese (`wasm.unknown`) and
 * English (`wasm.en` stemmer) from sharing one WASM runtime across language switches or
 * all-languages searches regardless of initialization order.
 */
function loadPagefindModule(lang: IndexLang): Promise<PagefindModule> {
  const existing = pagefindModulePromises.get(lang);
  if (existing) return existing;

  const pagefindUrl = new URL(`${searchIndex.bundle}pagefind.js`, window.location.origin);
  pagefindUrl.searchParams.set("lang", lang);
  const task = (import(/* @vite-ignore */ pagefindUrl.href) as Promise<PagefindModule>).catch(
    (err) => {
      pagefindModulePromises.delete(lang);
      throw err;
    },
  );
  pagefindModulePromises.set(lang, task);
  return task;
}

/**
 * Instantiate an independent Pagefind instance locked to `lang`.
 * Pagefind 1.6's `createInstance()` captures `document.querySelector("html").getAttribute("lang")`
 * synchronously in its constructor and preserves it across both Web Worker and main-thread paths.
 */
function createLanguageInstance(
  mod: PagefindModule,
  lang: IndexLang,
  opts: { baseUrl: string; basePath: string },
): PagefindInstanceApi {
  if (typeof mod.createInstance !== "function") {
    return mod;
  }
  const htmlEl = document.documentElement;
  const prevLang = htmlEl.getAttribute("lang");
  try {
    htmlEl.setAttribute("lang", lang);
    return mod.createInstance(opts);
  } finally {
    if (prevLang === null) {
      htmlEl.removeAttribute("lang");
    } else {
      htmlEl.setAttribute("lang", prevLang);
    }
  }
}

function loadLanguageInstance(lang: IndexLang): Promise<LoadedLangInstance> {
  const existing = instances.get(lang);
  if (existing) return existing;

  const task = (async (): Promise<LoadedLangInstance> => {
    const mod = await loadPagefindModule(lang);
    const baseUrl = normalizedBaseUrl();
    const basePath = new URL(searchIndex.bundle, window.location.origin).href;
    const api = createLanguageInstance(mod, lang, { baseUrl, basePath });
    await api.init();
    await api.options({ baseUrl });
    await mergeSearchIndexes(api, searchIndex.merge, { baseUrl });
    const indexedVersions = new Set(
      Object.keys((await api.filters().catch(() => undefined))?.version ?? {}),
    );
    return { api, indexedVersions };
  })().catch((err) => {
    instances.delete(lang);
    throw err;
  });

  instances.set(lang, task);
  return task;
}

async function queryLanguage(
  lang: IndexLang,
  query: string,
): Promise<Array<{ ref: PagefindResultRef; lang: IndexLang }>> {
  const { api, indexedVersions } = await loadLanguageInstance(lang);
  const filters = filtersForPage(indexedVersions);
  const response = await api.search(query, filters ? { filters } : undefined);
  return response.results.slice(0, 10).map((ref) => ({ ref, lang }));
}

export const provider: SearchProvider = {
  async init() {
    const primary = activePageLang();
    await loadLanguageInstance(primary);
    if (activeScope === "all") {
      await loadLanguageInstance(siblingLang(primary));
    }
  },

  async search(query) {
    const primary = activePageLang();
    const baseUrl = normalizedBaseUrl();
    const langs: IndexLang[] =
      activeScope === "all" ? [primary, siblingLang(primary)] : [primary];

    const batches = await Promise.all(langs.map((lang) => queryLanguage(lang, query)));
    const combined = batches.flat().sort((a, b) => {
      if (b.ref.score !== a.ref.score) return b.ref.score - a.ref.score;
      if (a.lang === primary && b.lang !== primary) return -1;
      if (b.lang === primary && a.lang !== primary) return 1;
      return 0;
    });

    const top = combined.slice(0, 10);
    const hydrated = await Promise.all(top.map((item) => item.ref.data()));
    const seen = new Set<string>();
    const results: SearchResult[] = [];

    for (const result of hydrated) {
      const url = normalizeResultUrl(result.url, baseUrl);
      if (seen.has(url)) continue;
      seen.add(url);
      results.push({
        title: result.meta?.title ?? "Untitled",
        url,
        snippet: result.excerpt,
        subResults: result.sub_results
          ?.filter((sub): sub is Required<PagefindSubResult> => Boolean(sub.title && sub.url))
          .map((sub) => ({ title: sub.title, url: normalizeResultUrl(sub.url, baseUrl) })),
      });
    }
    return results;
  },
};
