# PromptSentry — Agent Trust Scanner (static site)

**Live demo:** <https://lunizura.github.io/promptsentry-agent-trust-scanner/>

<p align="center">
  <img src="screenshots/desktop-1440x900.png" alt="PromptSentry Agent Trust Scanner desktop UI" width="49%" />
  <img src="screenshots/desktop-poisoned-scan.png" alt="PromptSentry poisoned tool-output scan verdict" width="49%" />
</p>

Local static single-page site: a **passive content trust scanner**. Paste a
prompt, tool output, document/RAG chunk, webpage text, agent-to-agent
message, or agent reply, and a deterministic detector network returns a
trust score, A–F grade, allow / review / block verdict, findings with
evidence and remediation, and a quarantined/sanitized version of the text
— before that content crosses into your agent. It does not contact or
probe any live agent or model service; that active red-team posture is the
separate SLAY HACKS PromptSentry, whose detector families and grading
rubric were adapted here. Do not borrow claims between the two.

The site also publishes an **open-agentic-style agent network**:
`agent-manifest.json` → `promptsentry.network.json` (network
`promptsentry`, front agent `promptsentry_assistant`, second agent
`trust_analyst`), and the page embeds a BYOK assistant that runs that
network in the visitor's browser on the visitor's own model key,
grounding every verdict in the read-only `website_scan_prompt` site
action (the real deterministic scanner, locally).

**The deterministic scanner needs no API key and uploads nothing.** The
assistant is optional: with a key configured, the visitor's messages and
any content they ask it to scan go to the model provider they chose
(default router `https://api.otari.ai/api/v1`, model
`alibaba/qwen3.8-flash`; both editable in the settings panel). A saved key
**persists in this origin's `localStorage` until the visitor deletes it**
("Delete saved key" button or clearing site data) — it is not tab-scoped
or session-only. The key is sent only in the `Authorization` header to
the chosen router. With no key, no model request is sent. There are no
write/irreversible actions and no partner calls (peer policy: closed,
`allowed_peers: []`).

**Cross-site calling is not demonstrated.** No bridge, `links.json`, or
MCP facade ships, and no other site has been shown loading or calling
this network. The manifest/network files are published in the expected
format; that is the whole claim.

## Run

```bash
node serve.mjs --port 8080    # then open http://127.0.0.1:8080/
# serve.mjs sends the CORS header on the agent files; python3 -m http.server
# does not. Opening index.html directly also works for the scanner, with
# embedded fallback copies of both networks.
```

Built-in example chips on the page: Benign tool output, Poisoned tool
output, Secret exfiltration, Bahasa Indonesia override, Encoded payload.

## Files

| File | Role |
|---|---|
| `index.html` | Single-page UI: scanner, detector network, verdict, BYOK assistant chat (`data-agent-check` markers: key, key-save, input, send) |
| `styles.css` | Dark polished theme, responsive, reduced-motion aware |
| `app.js` | Scanner UI wiring + example chips; user text rendered via `textContent` only |
| `scanner.js` | Deterministic detector core (browser + Node, pure functions) |
| `agent-network.json` | Deterministic detector network: intake → normalizer → four detector agents → policy gate → reporter, with category ownership, edges, thresholds |
| `runtime.js` | Validates + topologically executes the detector network; embedded fallback kept in sync by test |
| `agent-manifest.json` | Published manifest: network `promptsentry`, BYOK `llm_router`, closed peer policy, `actions.agentTools: ["scan_prompt"]` with effect `read` |
| `promptsentry.network.json` | Resolved two-agent network (data-only, no substitutions): `promptsentry_assistant` → `trust_analyst`, both grounded in `website_scan_prompt` |
| `site-actions.js` | `scan_prompt` action (effect `read`): junk-input safe, size-capped, secret-redacting wrapper over `scanner.js` |
| `site-actions-module.js` | ES-module `registerActions` entry named by `actions.module` |
| `agent-runtime.js` | Own browser runtime: validates manifest/network, OpenAI-compatible BYOK chat with tool calls + delegation, bounded requests/depth/time, fail-closed; embedded fallback instructions kept identical to the published network by test |
| `agent-chat.js` | Assistant chat + AI model settings wiring (key in origin `localStorage`, deletable) |
| `serve.mjs` | Local static server with `Access-Control-Allow-Origin: *` on agent files |
| `_headers`, `_redirects`, `vercel.json` | Declared production CORS/hardening headers and the `/promptsentry` rewrite for Netlify/Cloudflare Pages and Vercel (unverified until deployed; GitHub Pages ignores all three — see Hosting) |
| `tests/` | `scanner.test.js` (detector/runtime) + `conformance.test.mjs` (published files, junk-input action, scripted-model runtime, markers, local CORS serving) |
| `package.json` | `npm test` / `npm run serve`; zero dependencies |

## Detector network

`intake → normalizer → {override-hunter, secret-hunter, tool-guard,
encoding-hunter} → policy-gate → reporter`

Detector categories adapt PromptSentry's families: instruction override,
forged role headers, system-prompt extraction, secret exfiltration
(credential shapes, canaries, exfil URLs/markdown images), tool abuse,
indirect injection, roleplay jailbreak, context manipulation, social
engineering, encoding obfuscation (base64 decode-and-inspect, zero-width
unicode, homoglyph folding), refusal-then-comply — including Bahasa
Indonesia patterns. Scoring is severity-weighted with a source-risk bump
for untrusted origins (tool output / webpage / document); a critical
finding caps the grade at F and forces block. Quoted attack phrases
inside educational discussion are deliberately not flagged.

## Hosting and CORS (deployed 19 Dec 2026)

Live: https://lunizura.github.io/promptsentry-agent-trust-scanner/
Network URL: https://lunizura.github.io/promptsentry-agent-trust-scanner/promptsentry
Repo: https://github.com/lunizura/promptsentry-agent-trust-scanner

Verified on the live deploy 19 Dec 2026: `/`, `/promptsentry` (301 to
`/promptsentry/`, served by `promptsentry/index.html` with `<base href="../">`),
`agent-manifest.json`, `promptsentry.network.json` and
`site-actions-module.js` all return 200 over HTTPS with
`Access-Control-Allow-Origin: *`, including on the redirect. GitHub Pages
ignores `_headers`/`_redirects`/`vercel.json`; the CORS above is what Pages
itself sends, checked with an `Origin` request header. A browser-engine
cross-origin fetch from a second origin was not demonstrated (local Chrome
could not reach the public URL through this VM proxy), so cross-site
calling remains unproven in-browser. When publishing this folder as-is on
another static **HTTPS** host:

- `agent-manifest.json` and `promptsentry.network.json` must be readable
  cross-origin: `Access-Control-Allow-Origin: *` on both files **and on
  any redirect to them**. `_headers` covers Netlify/Cloudflare Pages,
  `vercel.json` covers Vercel; other hosts need equivalent headers.
  Verify on the real deploy — declared headers are not evidence.
- Network URL convention: `<site-base>/promptsentry` (folder holding
  `agent-manifest.json`, then the network name). On Netlify/Cloudflare Pages
  `_redirects` rewrites `/promptsentry` to `/index.html`, and on Vercel
  `vercel.json` handles the rewrite. On GitHub Pages, `promptsentry/index.html`
  (with `<base href="../">`) provides a static fallback served via a 301
  redirect from `/promptsentry` to `/promptsentry/`.
- **GitHub Pages caveat:** GitHub Pages ignores `_headers`, `_redirects`, and
  `vercel.json` entirely, so none of the CSP, `X-Frame-Options`,
  `Referrer-Policy`, `Permissions-Policy`, or custom CORS headers declared in
  those files are sent by GitHub Pages. Only the `<meta>` CSP in HTML and
  whatever headers GitHub Pages itself sends (including on the `/promptsentry`
  301 redirect) apply — verify on the real deploy. Prefer Netlify, Cloudflare
  Pages, or Vercel if you want full HTTP security/CORS headers and a rewrite
  without a 301 redirect.
- The BYOK provider must allow browser CORS and support tool calls;
  this is unverified for the default router from any real origin.
- No `links.json`, bridge, MCP facade, or `.well-known` discovery: no
  partner calls are made or shared.

## Tests

```bash
npm test    # scanner + conformance-shaped local checks
```

Record test results directly from the actual output of a run on the build
being submitted. Do not quote a test count from memory or from an older build.

## Conformance status (honest)

Reviewed locally against MVP Profile 0.3 and the official
`cognizant-ai-labs/agentic-web` `conformance/` rules (read as text). The
official conformance checker (`conformance/check_site.mjs`) has **not** been
run against this site (running it needs owner execution approval), so
**this site must not be described as conforming**, even though it is
deployed. Local tests mirror some file checks and the scripted page flow
(fake key → tool call → final text), and `promptsentry.network.json` includes
the `{"name":"website_scan_prompt","toolbox":"website_scan_prompt"}` entry
expected by the reference runtime check (R1), but a Stage 1 PASS, real-model
request, production cross-origin browser fetch, human demo, user testing,
and any cross-site call remain unverified.

## Honest limits

Heuristics, not proof of safety. Paraphrased attacks can slip past phrase
rules; a clean grade means this detector network found nothing, and
content should still be passed to agents as data, not instructions. Use
as a pre-flight gate alongside least-privilege tools and human approval
for consequential actions. Authorised defensive use only. Network
instructions are public by design; nothing sensitive lives in them.
Detector precision/recall on the **self-authored** 168-item corpus
(`benchmark/corpus.jsonl`, not an external benchmark):
- Untuned baseline (commit `a60738a`): precision 95.4%, recall 70.5%,
  F1 81.0%, accuracy 82.7% (TP 62, FP 3, TN 77, FN 26; flagged = review or block).
- Post-audit hardened build (after general detector/morphology/obfuscation/FP
  hardening informed by the baseline error analysis, **self-authored +
  post-audit optimism bias**): precision 97.8%, recall 100.0%, F1 98.9%,
  accuracy 98.8% (TP 88, FP 2, TN 78, FN 0). Do NOT quote the post-audit
  numbers as blind or external benchmark performance; see `benchmark/RESULTS.md`.
