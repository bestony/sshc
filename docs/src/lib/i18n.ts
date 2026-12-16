export type DocLocale = "en" | "zh-CN";

export interface UIStrings {
  skipToContent: string;
  editThisPage: string;
  onThisPage: string;
  jumpToSection: string;
  overview: string;
  previous: string;
  next: string;
  openNavigation: string;
  closeSidebar: string;
  switchLanguageLabel: string;
  switchLanguageText: string;
  searchLabel: string;
  searchPlaceholder: string;
  searchTypePrompt: string;
  searchSearching: string;
  searchNoResults: string;
  searchUnavailable: string;
  searchDevNotice: string;
  searchScopeCurrent: string;
  searchScopeAll: string;
  navNavigate: string;
  navSelect: string;
  navClose: string;
}

const EN_STRINGS: UIStrings = {
  skipToContent: "Skip to content",
  editThisPage: "Edit this page",
  onThisPage: "On this page",
  jumpToSection: "Jump to section",
  overview: "Overview",
  previous: "Previous",
  next: "Next",
  openNavigation: "Open navigation",
  closeSidebar: "Close sidebar",
  switchLanguageLabel: "Switch to Simplified Chinese",
  switchLanguageText: "简体中文",
  searchLabel: "Search documentation",
  searchPlaceholder: "Search documentation…",
  searchTypePrompt: "Type to search…",
  searchSearching: "Searching…",
  searchNoResults: "No results found.",
  searchUnavailable: "Search is temporarily unavailable.",
  searchDevNotice: "Search is available after a production build.",
  searchScopeCurrent: "English",
  searchScopeAll: "All languages",
  navNavigate: "↑↓ navigate",
  navSelect: "↵ select",
  navClose: "Esc close",
};

const ZH_STRINGS: UIStrings = {
  skipToContent: "跳至正文",
  editThisPage: "编辑此页",
  onThisPage: "本页目录",
  jumpToSection: "跳转到章节",
  overview: "概览",
  previous: "上一页",
  next: "下一页",
  openNavigation: "打开导航",
  closeSidebar: "关闭侧边栏",
  switchLanguageLabel: "Switch to English",
  switchLanguageText: "English",
  searchLabel: "搜索文档",
  searchPlaceholder: "搜索文档…",
  searchTypePrompt: "输入关键词搜索…",
  searchSearching: "正在搜索…",
  searchNoResults: "未找到匹配结果。",
  searchUnavailable: "搜索暂不可用。",
  searchDevNotice: "生产构建后可使用离线搜索。",
  searchScopeCurrent: "简体中文",
  searchScopeAll: "全部语言",
  navNavigate: "↑↓ 切换",
  navSelect: "↵ 打开",
  navClose: "Esc 关闭",
};

export function getUIStrings(locale: DocLocale): UIStrings {
  return locale === "zh-CN" ? ZH_STRINGS : EN_STRINGS;
}

/**
 * Strip deployment base from a pathname and normalize to a logical route with leading slash
 * and trailing slash (except root "/").
 */
export function normalizeLogicalPath(pathname: string, base: string): string {
  const cleanBase = normalizeBase(base);
  let p = pathname || "/";
  if (!p.startsWith("/")) p = `/${p}`;
  if (cleanBase !== "/") {
    if (p === cleanBase || p === `${cleanBase}/`) {
      p = "/";
    } else if (p.startsWith(`${cleanBase}/`)) {
      p = p.slice(cleanBase.length);
    }
  }
  p = p.replace(/\/+/g, "/");
  if (p !== "/" && !p.endsWith("/")) {
    p = `${p}/`;
  }
  return p;
}

export function normalizeBase(base: string): string {
  if (!base || base === "/") return "/";
  const trimmed = base.replace(/^\/+|\/+$/g, "");
  return trimmed ? `/${trimmed}` : "/";
}

/**
 * Detect documentation locale from a logical route (without base prefix).
 */
export function detectLocaleFromPath(logicalPath: string): DocLocale {
  const normalized = logicalPath.startsWith("/") ? logicalPath : `/${logicalPath}`;
  if (normalized === "/zh-cn" || normalized.startsWith("/zh-cn/")) {
    return "zh-CN";
  }
  return "en";
}

/**
 * Convert an Astro content entry id (e.g. "en", "en/guides/host-management", "zh-cn/reference/cli/ls")
 * into its normalized logical route with leading and trailing slash.
 */
export function entryIdToLogicalRoute(entryId: string): string {
  const cleaned = entryId
    .replace(/\.(md|mdx)$/i, "")
    .replace(/(^|\/)index$/i, "")
    .replace(/^\/+|\/+$/g, "");
  return cleaned ? `/${cleaned}/` : "/";
}

/**
 * Resolve the target logical path when switching between English (/en/) and Simplified Chinese (/zh-cn/).
 * Falls back to the target language home ("/en/" or "/zh-cn/") when a symmetric route does not exist
 * or when switching from the root landing page.
 */
export function resolveLanguageSwitchPath(
  currentLogicalPath: string,
  targetLocale: DocLocale,
  validRoutes: ReadonlySet<string>,
): string {
  const normalized = normalizeLogicalPath(currentLogicalPath, "/");
  const targetPrefix = targetLocale === "zh-CN" ? "/zh-cn/" : "/en/";

  if (normalized === "/") {
    return targetPrefix;
  }

  let rest: string | null = null;
  if (normalized.startsWith("/en/")) {
    rest = normalized.slice("/en/".length);
  } else if (normalized.startsWith("/zh-cn/")) {
    rest = normalized.slice("/zh-cn/".length);
  }

  if (rest === null) {
    return targetPrefix;
  }

  const candidate = rest ? `${targetPrefix}${rest}` : targetPrefix;
  if (validRoutes.has(candidate)) {
    return candidate;
  }
  return targetPrefix;
}

/**
 * Prefix a logical path with deployment base without ever double-prefixing.
 */
export function prefixWithBase(logicalPath: string, base: string): string {
  const cleanBase = normalizeBase(base);
  const p = logicalPath.startsWith("/") ? logicalPath : `/${logicalPath}`;
  if (cleanBase === "/") {
    return p;
  }
  if (p === cleanBase || p.startsWith(`${cleanBase}/`)) {
    return p;
  }
  if (p === "/") {
    return `${cleanBase}/`;
  }
  return `${cleanBase}${p}`;
}
