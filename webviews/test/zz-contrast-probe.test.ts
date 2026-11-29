// cmux-web-test-timeout: 900
// cmux-web-test-alone
// TEMPORARY probe (wrc-contrast-tail): which rule paints each failing control's ink. Not for merge.
import { afterAll, beforeAll, setDefaultTimeout, test } from "bun:test";
import path from "node:path";
import { chromium, type Browser, type Page } from "playwright";
import { loadEntrySources } from "../scripts/gallery/entries";
import { galleryStageServer, type GalleryStageServer } from "./support/galleryStageServer";

const Q = {
  dark: {},
  light: { colorScheme: "light" },
  llp: { colorScheme: "light", background: "light" },
  rpd: { theme: "Rose Pine Dawn", accent: "theme" },
} as Record<string, Record<string, string>>;

const TARGETS: [string, string, string, string][] = [
  ["agent-pane.new-tab-icon-column", "no-project", "rpd", ".acpmux-picker-button"],
  ["agent-pane.summary-motion", "opened", "rpd", ".acpmux-summary-attach"],
  ["new-tab.quick-model-menu", "provider-submenu", "rpd", ".acpmux-quick-rail-tab"],
  ["pages.icon-picker", "emoji", "rpd", ".icon-bar-actions-button"],
  ["settings.chief-contact", "balanced", "rpd", ".chief-contact-primary"],
  ["agent-pane.run-edit-counts", "before", "dark", ".cv-tool.is-run"],
  ["agent-pane.cmux-exec-rows", "before", "dark", ".cv-tool.is-strong"],
  ["agent-pane.question-card-html-preview", "framed", "llp", ".acpmux-question-skip"],
];

const VARS = [
  "--agent-text",
  "--agent-muted",
  "--agent-soft",
  "--agent-faint",
  "--cmux-text-secondary",
  "--cmux-text-tertiary",
  "--acpmux-composer-dim",
  "--page-text-2",
  "--page-text-3",
  "--cv-fg",
  "--cv-paper",
  "--muted-text",
  "--ds-glass-ink-secondary",
  "--cmux-glass-ink-secondary",
  "--glass-ink-secondary",
  "--glass-ink-text",
  "--cv-activity-text",
];

setDefaultTimeout(600_000);
if (process.env.CMUX_BROWSER_TESTS === "1") {
  const webviews = path.resolve(import.meta.dir, "..");
  let server: GalleryStageServer | undefined;
  let browser: Browser | undefined;
  beforeAll(async () => {
    browser = await chromium.launch({ headless: true });
    server = await galleryStageServer({ configFile: path.join(webviews, "vite.config.gallery-dev.ts") });
  });
  afterAll(async () => {
    await browser?.close();
    await server?.close();
  });
  test("probe", async () => {
    const sources = await loadEntrySources();
    const page: Page = await browser!.newPage({ viewport: { width: 760, height: 900 }, deviceScaleFactor: 2 });
    const cdp = await page.context().newCDPSession(page);
    for (const [entry, variant, scheme, selector] of TARGETS) {
      const source = sources.find((s) => s.entry.id === entry);
      if (!source) {
        console.log(`PROBE ${entry}: no entry`);
        continue;
      }
      const query = new URLSearchParams({
        entry,
        variant,
        entryPath: source.path,
        frame: "component",
        reducedMotion: "true",
        ...Q[scheme],
      });
      await page.goto(`${server!.origin}${server!.framePath}?${query}`);
      await page
        .waitForFunction(() => document.documentElement.dataset.galleryReady, undefined, { timeout: 60_000 })
        .catch(() => {});
      const info = await page.evaluate(
        ({ selector, vars }) => {
          const el = document.querySelector(selector) as HTMLElement | null;
          if (!el) return { missing: true };
          el.setAttribute("data-probe", "1");
          const cs = getComputedStyle(el);
          const chain: string[] = [];
          for (let n: HTMLElement | null = el; n; n = n.parentElement) {
            const s = getComputedStyle(n);
            if (
              s.opacity !== "1" ||
              s.filter !== "none" ||
              s.mixBlendMode !== "normal" ||
              s.backgroundColor !== "rgba(0, 0, 0, 0)"
            )
              chain.push(
                `${n.tagName}.${[...n.classList].join(".")}${n.dataset.mode ? `[mode=${n.dataset.mode}]` : ""} op=${s.opacity} f=${s.filter} bg=${s.backgroundColor}`,
              );
          }
          const kids = [...el.querySelectorAll("*")].slice(0, 6).map((k) => {
            const s = getComputedStyle(k);
            return `${k.tagName}.${[...k.classList].join(".")} color=${s.color} fill=${s.fill} stroke=${s.stroke} op=${s.opacity}`;
          });
          return {
            html: el.outerHTML.slice(0, 500),
            color: cs.color,
            bg: cs.backgroundColor,
            opacity: cs.opacity,
            disabled: (el as HTMLButtonElement).disabled,
            vars: Object.fromEntries(vars.map((v) => [v, cs.getPropertyValue(v).trim()])),
            rootVars: Object.fromEntries(
              vars.map((v) => [v, getComputedStyle(document.documentElement).getPropertyValue(v).trim()]),
            ),
            inline:
              document.documentElement.getAttribute("style")?.match(/--cmux-glass-ink-secondary[^;]*/)?.[0] ?? "none",
            chain,
            kids,
          };
        },
        { selector, vars: VARS },
      );
      console.log(`PROBE ${entry}/${variant}@${scheme} ${selector}\n${JSON.stringify(info, null, 1)}`);
      if ((info as { missing?: boolean }).missing) continue;
      await cdp.send("DOM.enable");
      await cdp.send("CSS.enable");
      const { root } = await cdp.send("DOM.getDocument", { depth: -1 });
      const { nodeId } = await cdp.send("DOM.querySelector", { nodeId: root.nodeId, selector: "[data-probe]" });
      const matched = await cdp.send("CSS.getMatchedStylesForNode", { nodeId });
      const headers = new Map<string, string>();
      const sheetOf = async (id?: string) => {
        if (!id) return "ua";
        if (!headers.has(id)) {
          const text = (await cdp.send("CSS.getStyleSheetText", { styleSheetId: id }).catch(() => ({ text: "" }))).text;
          const m = /\/\*# sourceURL=([^ ]+)|@vite-id ([^ ]+)/.exec(text);
          headers.set(id, m?.[1] ?? m?.[2] ?? `sheet:${text.slice(0, 60).replace(/\s+/g, " ")}`);
        }
        return headers.get(id)!;
      };
      const rules: string[] = [];
      for (const m of matched.matchedCSSRules ?? []) {
        const props = m.rule.style.cssProperties.filter(
          (p) =>
            /^(color|opacity|-webkit-text-fill-color|--agent-muted|--agent-soft|--agent-text)$/.test(p.name) && p.value,
        );
        if (!props.length) continue;
        rules.push(
          `  ${m.rule.selectorList.text} [${await sheetOf(m.rule.styleSheetId)} L${m.rule.style.range?.startLine ?? "?"}] ${props.map((p) => `${p.name}:${p.value}`).join("; ")}`,
        );
      }
      console.log(`RULES (low→high)\n${rules.join("\n")}`);
      const inherited: string[] = [];
      for (const [depth, inh] of (matched.inherited ?? []).entries()) {
        for (const m of inh.matchedCSSRules ?? []) {
          for (const p of m.rule.style.cssProperties) {
            if (
              !/^(color|--agent-muted|--agent-soft|--agent-text|--cmux-text-secondary|--acpmux-composer-dim|--ds-glass-ink-secondary|--glass-ink-secondary|--cmux-glass-ink-secondary|--glass-ink-text)$/.test(
                p.name,
              ) ||
              !p.value
            )
              continue;
            inherited.push(
              `  [up ${depth + 1}] ${m.rule.selectorList.text} [${await sheetOf(m.rule.styleSheetId)}] ${p.name}:${p.value}`,
            );
          }
        }
        if (inh.inlineStyle) {
          for (const p of inh.inlineStyle.cssProperties)
            if (/^(--agent-text|--cmux-text-secondary|--agent-muted|color)$/.test(p.name) && p.value)
              inherited.push(`  [up ${depth + 1}] inline ${p.name}:${p.value}`);
        }
      }
      console.log(`INHERITED (near→far)\n${inherited.slice(0, 50).join("\n")}`);
    }
  });
}
