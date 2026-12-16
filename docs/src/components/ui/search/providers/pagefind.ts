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

interface PagefindSearchResponse {
  results: Array<{ data(): Promise<PagefindResultData> }>;
}

interface PagefindFilters {
  [key: string]: string | string[] | { none?: string | string[]; any?: string | string[] };
}

interface PagefindApi {
  init(): Promise<void>;
  destroy?(): Promise<void>;
  options(options: { baseUrl?: string }): Promise<void>;
  mergeIndex(indexPath: string, options?: { baseUrl?: string; language?: string }): Promise<void>;
  search(query: string, options?: { filters?: PagefindFilters }): Promise<PagefindSearchResponse>;
  filters(): Promise<Record<string, Record<string, number>>>;
}

export type SearchScope = "current" | "all";

let pagefindModule: PagefindApi | undefined;
let loadedKey: string | undefined;
let activeScope: SearchScope = "current";
let indexedVersions = new Set<string>();

const excludeDeprecated: PagefindFilters | undefined =
  config.versions && config.versions.deprecated && config.versions.deprecated.length > 0
    ? { status: { none: "deprecated" } }
    : undefined;

function activePageLang(): "en" | "zh-cn" {
  const raw = (document.documentElement.lang || "en").toLowerCase();
  return raw.startsWith("zh") ? "zh-cn" : "en";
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

function filtersForPage(): PagefindFilters | undefined {
  const deprecated = document.querySelector('[data-pagefind-filter="status:deprecated"]');
  const version = document
    .querySelector('[data-pagefind-filter^="version:"]')
    ?.getAttribute("data-pagefind-filter")
    ?.slice("version:".length);
  if (deprecated && version && indexedVersions.has(version)) return { version };
  return excludeDeprecated;
}

async function ensureLanguageIndex(): Promise<PagefindApi> {
  const lang = activePageLang();
  const desiredKey = `${lang}:${activeScope}`;
  const baseUrl = normalizedBaseUrl();

  if (!pagefindModule) {
    const pagefindUrl = new URL(`${searchIndex.bundle}pagefind.js`, window.location.origin);
    pagefindModule = (await import(/* @vite-ignore */ pagefindUrl.href)) as PagefindApi;
  }

  if (loadedKey === desiredKey) {
    return pagefindModule;
  }

  if (loadedKey && typeof pagefindModule.destroy === "function") {
    await pagefindModule.destroy();
  }

  await pagefindModule.options({ baseUrl });
  await pagefindModule.init();

  if (activeScope === "all") {
    const otherLang = lang === "zh-cn" ? "en" : "zh-cn";
    const bundleHref = new URL(searchIndex.bundle, window.location.origin).href;
    await pagefindModule
      .mergeIndex(bundleHref, { baseUrl, language: otherLang })
      .catch(() => undefined);
  }

  await mergeSearchIndexes(pagefindModule, searchIndex.merge, { baseUrl });
  indexedVersions = new Set(
    Object.keys((await pagefindModule.filters().catch(() => undefined))?.version ?? {}),
  );
  loadedKey = desiredKey;
  return pagefindModule;
}

export const provider: SearchProvider = {
  async init() {
    await ensureLanguageIndex();
  },

  async search(query) {
    const loaded = await ensureLanguageIndex();
    const baseUrl = normalizedBaseUrl();
    const filters = filtersForPage();
    const search = await loaded.search(query, filters ? { filters } : undefined);
    const results = await Promise.all(search.results.slice(0, 10).map((result) => result.data()));
    return results.map((result): SearchResult => {
      const url = normalizeResultUrl(result.url, baseUrl);
      return {
        title: result.meta?.title ?? "Untitled",
        url,
        snippet: result.excerpt,
        subResults: result.sub_results
          ?.filter((sub): sub is Required<PagefindSubResult> => Boolean(sub.title && sub.url))
          .map((sub) => ({ title: sub.title, url: normalizeResultUrl(sub.url, baseUrl) })),
      };
    });
  },
};
