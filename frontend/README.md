# Phishing Guard — Web Console

React 19 + TypeScript + Vite analyst console for the Phishing Guard Flask API. See the [root README](../README.md) for the API contract and how to run the full stack.

## Commands

| Command | Purpose |
|---|---|
| `npm run dev` | Dev server on http://localhost:5173 (proxies `/api` and `/health` to Flask) |
| `npm test` | Vitest suite (jsdom) |
| `npm run lint` | ESLint (typescript-eslint, React Hooks v7 rules) |
| `npm run build` | Type-check (`tsc -b`, tests included) and production build to `dist/` |
| `npm run preview` | Serve `dist/` with the same API proxy |

## Configuration

Copy `.env.example` to `.env.local` (git-ignored) to override:

- `VITE_API_BASE_URL`: public API origin. Leave it empty to use same-origin requests. **Every `VITE_*` value is compiled into the public bundle, so never put secrets here.**
- `PHISHGUARD_API_TARGET`: the dev/preview proxy target. It's read only by `vite.config.ts` (Node) and never reaches the browser.

## Architecture

```
src/
  app/          App root + routes; PreferencesProvider (localStorage, validated; language and theme set <html lang dir data-theme>);
                ApiStatusProvider (/health polling); SamplesProvider (synthetic samples from /api/samples, loaded on first use)
  i18n/         i18n.ts (t, msg, countLabel), ar.ts (Arabic dictionary), analysisText.ts (result text by backend code),
                backendText.ts (fixed backend strings the interface translates)
  pages/        One component per route; composes data hooks + components
  components/
    layout/     AppShell, Sidebar, connection indicator
    ui/         Design-system primitives (Card, Button, RiskBadge, ScoreMeter, StateViews, UntrustedText, UrlText…)
    charts/     Hand-built SVG/HTML charts (timeline, segmented risk bar, bar list)
    analysis/   Result views shared by Analyzer, Scanner and History
    history/    History table/detail
    demo/       Sample picker and labels, guided demo steps
  services/api/ client.ts (fetch wrapper: timeout, abort, request ID, error envelope); endpoints.ts; errors.ts (ApiError)
  hooks/        useApiQuery (keyed, abortable, optional polling), useApiMutation, useDebouncedValue
  types/api.ts  Types mirroring the Flask serializers. Update them when the backend contract changes.
  utils/        format, validation (mirrors backend rules; UX only), risk metadata, safe-text helpers
  styles/       tokens.css (design tokens, validated risk palette), base, layout, components
  test/         Suites, fixtures shaped like real API output, fetch mock, render helpers
```

### Rules for contributors

- **No fake data.** Pages render API data only. When a metric isn't available, show an explicit unavailable or empty state instead of a placeholder number.
- **Untrusted content** (messages, URLs, evidence, AI text) is rendered as React text only. Never use `dangerouslySetInnerHTML`, and never render an analyzed URL as `<a href>`. Use `UntrustedText` and `UrlText`.
- **Translate every interface string.** Wrap it in `t('English text')` where it is shown, or `msg('English text')` where a table defines it, and add the Arabic entry to `src/i18n/ar.ts`. `src/test/i18n.test.ts` fails on a missing entry or a lost `{placeholder}`. Counts go through `countLabel`. Use logical CSS properties (`margin-inline-start`, `inset-inline-end`, `text-align: start`) so right-to-left layouts work. Never translate untrusted content.
- **Samples are labelled, results are live.** A synthetic sample's label is what the text was written to represent; never show it as a result, and never analyse a sample except through the normal endpoints.
- **Never claim safety.** LOW means "no strong indicators" and is styled blue, not green. Pair every risk color with a text label and an icon.
- **All API calls go through `services/api`.** Components never call `fetch` directly.
- **Charts:** every chart has a legend or a single-series title, keyboard/hover detail, and a text or table alternative. The risk colors in `tokens.css` passed the CVD/contrast palette validator against the `#111a2b` surface; re-validate them if you change surfaces or colors.
