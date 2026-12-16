import { defineConfig } from "astro/config";
import tailwindcss from "@tailwindcss/vite";
import nimbus, {
  defineConfig as defineNimbusConfig,
} from "@cloudflare/nimbus-docs";
import { tableScroll } from "@cloudflare/nimbus-docs/markdown";

const site = (process.env.DOCS_SITE ?? "https://bestony.github.io").replace(/\/+$/, "");
const rawBase = process.env.DOCS_BASE ?? "/sshc";
const base =
  rawBase === "/" || rawBase === ""
    ? "/"
    : `/${rawBase.replace(/^\/+|\/+$/g, "")}`;

const nimbusConfig = defineNimbusConfig({
  site,
  title: "sshc",
  description:
    "Lossless cross-platform SSH config manager CLI & TUI for Linux, macOS, and Windows.",
  locale: "en",
  homeLabel: "sshc",
  github: "https://github.com/bestony/sshc",
  editPattern: "https://github.com/bestony/sshc/edit/main/docs/{path}",
  socialImageAlt: "sshc documentation",
  agents: {
    mcp: false,
    discovery: false,
  },
  sidebar: {
    scope: "section",
    items: [
      {
        label: "English",
        segment: "/en",
        landing: "/en/",
        items: [
          "en",
          {
            label: "Getting Started",
            autogenerate: { directory: "en/getting-started" },
            collapsed: false,
          },
          {
            label: "Core Concepts",
            autogenerate: { directory: "en/concepts" },
            collapsed: false,
          },
          {
            label: "Guides",
            autogenerate: { directory: "en/guides" },
            collapsed: false,
          },
          {
            label: "Platform & Troubleshooting",
            autogenerate: { directory: "en/platform" },
            collapsed: false,
          },
          {
            label: "Reference",
            autogenerate: { directory: "en/reference" },
            collapsed: false,
          },
        ],
      },
      {
        label: "简体中文",
        segment: "/zh-cn",
        landing: "/zh-cn/",
        items: [
          "zh-cn",
          {
            label: "快速开始",
            autogenerate: { directory: "zh-cn/getting-started" },
            collapsed: false,
          },
          {
            label: "核心理念",
            autogenerate: { directory: "zh-cn/concepts" },
            collapsed: false,
          },
          {
            label: "使用指南",
            autogenerate: { directory: "zh-cn/guides" },
            collapsed: false,
          },
          {
            label: "跨平台与排障",
            autogenerate: { directory: "zh-cn/platform" },
            collapsed: false,
          },
          {
            label: "参考文档",
            autogenerate: { directory: "zh-cn/reference" },
            collapsed: false,
          },
        ],
      },
    ],
  },
});

export default defineConfig({
  site,
  base,
  output: "static",
  vite: {
    plugins: [tailwindcss()],
  },
  prefetch: {
    prefetchAll: true,
    defaultStrategy: "hover",
  },
  integrations: [
    nimbus(nimbusConfig, {
      rules: {
        "nimbus/frontmatter-shape": "error",
        "nimbus/internal-link": "error",
      },
      markdown: {
        hastPlugins: [tableScroll()],
        features: { headingAttributes: true },
      },
    }),
  ],
});
