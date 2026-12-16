import { getOgImagePages, getPageSection } from "@cloudflare/nimbus-docs/runtime";
import type { APIRoute, GetStaticPaths } from "astro";
import { renderPageCard } from "./_card";

export const prerender = true;

export const getStaticPaths = (async () =>
  Object.entries(await getOgImagePages()).map(([slug, page]) => ({ params: { slug }, props: { page, slug } }))) satisfies GetStaticPaths;

type Page = Awaited<ReturnType<typeof getOgImagePages>>[string];

function toCardAscii(text: string, fallback: string): string {
  // Bundled Inter TTF covers Latin glyphs; fall back to ASCII route label for CJK titles
  // so social cards render cleanly without missing-glyph tofu boxes.
  if (/[^\u0000-\u024F\u2000-\u206F]/.test(text)) {
    return fallback;
  }
  return text;
}

export const GET: APIRoute<{ page: Page; slug: string }> = async ({ props: { page, slug } }) => {
  const rawSection = await getPageSection(page);
  const routeLabel = slug
    .replace(/\.png$/i, "")
    .replace(/^zh-cn\/?/, "")
    .replace(/^en\/?/, "")
    .replace(/\//g, " / ") || "Documentation";
  const section = rawSection
    ? toCardAscii(rawSection, slug.startsWith("zh-cn") ? "sshc (zh-CN)" : "sshc")
    : slug.startsWith("zh-cn")
      ? "sshc (zh-CN)"
      : "sshc";
  const title = toCardAscii(page.title, `sshc — ${routeLabel}`);

  return new Response(await renderPageCard({ section, title }), {
    headers: { "Content-Type": "image/png" },
  });
};
