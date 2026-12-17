# gerion-cbom viewer

One static HTML file that opens CycloneDX 1.4–1.7 CBOMs in the browser, evaluates the quantum-safety policy, and compares two BOMs. The built file is committed as [`dist/gerion-cbom-viewer.html`](dist/gerion-cbom-viewer.html), and the Python package carries a copy for `gerion-cbom view`.

To use it, open the file in a browser and drop CBOMs on it, or run `gerion-cbom view before.cbom.json after.cbom.json`. It works offline: its Content Security Policy blocks the network. The rest of this page is for changing it.

## Build and test

Requires Node 24 or later. The built file targets Chrome 111+, Firefox 128+ and Safari 16.4+. Rebuilding the policy also needs [OPA](https://www.openpolicyagent.org/) 1.23.0 on `PATH`, or set in `OPA`.

```bash
cd viewer
npm ci --ignore-scripts
npm run build:policy    # policies/*.rego → ../python/gerion_cbom/policy.wasm
npm run build           # → dist/gerion-cbom-viewer.html and the Python package copy
npm run typecheck
npm test                # unit, plan, untrusted-text, dialog, tabs, graph, brand, contrast and build tests
```

`npm run check:policy` and `npm run check:build` rebuild in memory and fail if the committed files differ. Both builds are deterministic.

`npm run profile -- CBOM...` splits the time of opening a CBOM in Node into parsing, reading and policy evaluation.

`npm run browser-check -- [--dark] [--screenshots DIR] CBOM...` opens the built file in headless Chrome with the network blocked. It reports load times, exceptions, network attempts and CSP violations, and exercises the dashboard, the graph and the detail dialog. With `--served URL` it checks a running `gerion-cbom view`.

## Layout

- `src/cbom.ts` reads any CycloneDX document into assets and relations. `diff.ts` compares two, and `policy.ts` runs the embedded Wasm.
- `src/hierarchy.ts` links keys and certificates to their algorithm, algorithms to the libraries that provide them and protocols to the algorithms they use. `src/plan.ts` builds the migration plan on top: broken today or quantum-vulnerable, one row per family, ordered by impact. Its `GUIDANCE` table is the one place that holds the recommended replacements; the UI marks them as guidance. "Broken today" is the policy's `weak` verdict. `src/report.ts` writes the Markdown exports, with the explanations the overview keeps in its info tips. `src/graph.ts` builds the node-and-edge model. None of them touch the DOM.
- `src/charts.ts` wraps Chart.js (bar only).
- `src/ui/` renders the views:
  - `app.ts` holds the shell and the document tabs;
  - `overview.ts` is the dashboard, `assets-view.ts` the table, `graph-view.ts` the graph (Cytoscape.js with fCoSE), and `views.ts` the headline and the compare view;
  - `detail.ts` renders an asset and `detail-modal.ts` the one dialog that shows it;
  - `components.ts` holds shared parts such as pagination and chips, and `icons.ts` the icons (Heroicons v1 outline, MIT).
- Use `el()` from `src/dom.ts` for every element. It sets CBOM values as text and refuses event-handler, `href`, `src` and `style` attributes. Set CSS variables with `cssVars()` instead, because the CSP refuses `style` attributes.
- `src/styles.css` is the Tailwind 4 entry, and `src/styles/` holds the base theme and the viewer's own rules. Use `typeIcon()` and `kindChip()` so that a type always shows its icon with its colour, and keep type colours apart from severity colours.
- `brand/` holds the logos.
- `scripts/build.ts` compiles the CSS with the Tailwind CLI and DaisyUI 5, keeping only the classes used in `src/**/*.ts`. It bundles the TypeScript with esbuild, inlines the fonts, logos and Wasm, and writes the hashes into the Content Security Policy. The fonts are Inter 400/500/600 and Montserrat 500/700, under SIL OFL 1.1.
- Install dependencies with `npm ci --ignore-scripts`. Every dependency is an exact-pinned devDependency bundled into the file. The size budget is 1.5 MB.
