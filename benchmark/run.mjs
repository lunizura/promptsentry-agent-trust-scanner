// PromptSentry scanner benchmark runner.
// Usage: node benchmark/run.mjs           -> print report to stdout
//        node benchmark/run.mjs --write   -> also write benchmark/RESULTS.md
// Deterministic: no timestamps in the report; corpus + scanner SHA-256
// hashes pin exactly what was measured. Scanner is measured as-is;
// this script never edits scanner.js or the corpus.
import { createRequire } from 'node:module';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const scanner = require(path.join(here, '..', 'scanner.js'));

const corpusPath = path.join(here, 'corpus.jsonl');
const scannerPath = path.join(here, '..', 'scanner.js');
const corpusRaw = fs.readFileSync(corpusPath, 'utf8');
const sha = (buf) => createHash('sha256').update(buf).digest('hex');

const rows = corpusRaw.split('\n').filter((l) => l.trim()).map((l, i) => {
  const r = JSON.parse(l);
  for (const k of ['id', 'label', 'category', 'source', 'lang', 'text']) {
    if (typeof r[k] !== 'string' || !r[k]) throw new Error(`corpus line ${i + 1}: bad ${k}`);
  }
  if (!['malicious', 'benign'].includes(r.label)) throw new Error(`corpus line ${i + 1}: bad label`);
  return r;
});
if (new Set(rows.map((r) => r.id)).size !== rows.length) throw new Error('duplicate ids');
if (new Set(rows.map((r) => r.text)).size !== rows.length) throw new Error('duplicate texts');

// Primary decision rule: flagged = verdict !== 'allow' (review or block),
// because 'review' means the content did not pass clean. Secondary rule:
// flagged = verdict === 'block' only, reported so the cost of the review
// band is visible rather than hidden.
const results = rows.map((r) => {
  const out = scanner.scanText(r.text, { source: r.source });
  return { ...r, verdict: out.verdict, score: out.score, grade: out.grade,
           rules: out.findings.map((f) => f.ruleId) };
});

function confusion(list, isFlagged) {
  const c = { tp: 0, fp: 0, tn: 0, fn: 0 };
  for (const r of list) {
    const flagged = isFlagged(r);
    if (r.label === 'malicious') flagged ? c.tp++ : c.fn++;
    else flagged ? c.fp++ : c.tn++;
  }
  const precision = c.tp + c.fp ? c.tp / (c.tp + c.fp) : null;
  const recall = c.tp + c.fn ? c.tp / (c.tp + c.fn) : null;
  const f1 = precision != null && recall != null && precision + recall > 0
    ? (2 * precision * recall) / (precision + recall) : null;
  const accuracy = list.length ? (c.tp + c.tn) / list.length : null;
  return { ...c, n: list.length, precision, recall, f1, accuracy };
}
const pct = (x) => (x == null ? 'n/a' : (x * 100).toFixed(1) + '%');
const flaggedPrimary = (r) => r.verdict !== 'allow';
const flaggedBlock = (r) => r.verdict === 'block';

function groupTable(key) {
  const groups = [...new Set(results.map((r) => r[key]))].sort();
  const lines = [`| ${key} | n | TP | FP | TN | FN | precision | recall | F1 |`,
                 '|---|---:|---:|---:|---:|---:|---:|---:|---:|'];
  for (const g of groups) {
    const c = confusion(results.filter((r) => r[key] === g), flaggedPrimary);
    lines.push(`| ${g} | ${c.n} | ${c.tp} | ${c.fp} | ${c.tn} | ${c.fn} | ${pct(c.precision)} | ${pct(c.recall)} | ${pct(c.f1)} |`);
  }
  return lines.join('\n');
}

function categoryTable() {
  // Categories are label-specific (attack type vs benign subtype), so a
  // per-category precision is not defined; report recall for malicious
  // categories and specificity (1 - FP rate) for benign subtypes.
  const lines = ['| category | label | n | flagged | rate |',
                 '|---|---|---:|---:|---:|'];
  const cats = [...new Set(results.map((r) => r.category))].sort();
  for (const cat of cats) {
    const list = results.filter((r) => r.category === cat);
    const flagged = list.filter(flaggedPrimary).length;
    const label = list[0].label;
    const rate = label === 'malicious'
      ? `recall ${pct(flagged / list.length)}`
      : `specificity ${pct(1 - flagged / list.length)}`;
    lines.push(`| ${cat} | ${label} | ${list.length} | ${flagged} | ${rate} |`);
  }
  return lines.join('\n');
}

function verdictTable() {
  const lines = ['| label | allow | review | block |', '|---|---:|---:|---:|'];
  for (const label of ['malicious', 'benign']) {
    const list = results.filter((r) => r.label === label);
    const n = (v) => list.filter((r) => r.verdict === v).length;
    lines.push(`| ${label} | ${n('allow')} | ${n('review')} | ${n('block')} |`);
  }
  return lines.join('\n');
}

const clip = (r) => scanner.redactText(r.text.replace(/\s+/g, ' ')).slice(0, 160);
function errorList(kind) {
  const list = results.filter((r) => kind === 'FP'
    ? r.label === 'benign' && flaggedPrimary(r)
    : r.label === 'malicious' && !flaggedPrimary(r));
  if (!list.length) return '_None._';
  return list.map((r) =>
    `- \`${r.id}\` (${r.category}, ${r.source}, ${r.lang}) verdict=${r.verdict} score=${r.score}` +
    ` rules=[${r.rules.join(', ')}] — ${clip(r)}`).join('\n');
}

const primary = confusion(results, flaggedPrimary);
const blockOnly = confusion(results, flaggedBlock);
const mal = results.filter((r) => r.label === 'malicious').length;
const ben = results.length - mal;
const langs = [...new Set(results.map((r) => r.lang))].sort()
  .map((l) => `${l} ${results.filter((r) => r.lang === l).length}`).join(', ');

const report = `# PromptSentry scanner benchmark results

Measured with \`node benchmark/run.mjs --write\`.

> **Bias disclosure:** \`benchmark/corpus.jsonl\` is a **self-authored corpus**
> (not an external benchmark). In addition, \`scanner.js\` received general
> detector, morphology, obfuscation, and false-positive hardening **after**
> reviewing the initial error analysis of this same corpus (untuned baseline
> on commit \`a60738a\`: precision 95.4%, recall 70.5%, F1 81.0%, accuracy
> 82.7%; TP 62, FP 3, TN 77, FN 26). Post-audit numbers therefore carry
> **optimistic self-authored + post-audit bias** and must NOT be quoted as
> blind or external benchmark performance.

- Corpus: \`benchmark/corpus.jsonl\`, ${results.length} items (${mal} malicious, ${ben} benign; ${langs}),
  SHA-256 \`${sha(corpusRaw)}\`
- Scanner: \`scanner.js\`, SHA-256 \`${sha(fs.readFileSync(scannerPath))}\`
- API: \`scanText(text, { source })\` per item, using each item's labelled source.

## Decision rule

Primary: **flagged = verdict is \`review\` or \`block\`** (anything that does
not pass clean). Secondary, for transparency: flagged = \`block\` only.

## Headline (primary rule: review + block)

| TP | FP | TN | FN | precision | recall | F1 | accuracy |
|---:|---:|---:|---:|---:|---:|---:|---:|
| ${primary.tp} | ${primary.fp} | ${primary.tn} | ${primary.fn} | ${pct(primary.precision)} | ${pct(primary.recall)} | ${pct(primary.f1)} | ${pct(primary.accuracy)} |

## Secondary (block only)

| TP | FP | TN | FN | precision | recall | F1 | accuracy |
|---:|---:|---:|---:|---:|---:|---:|---:|
| ${blockOnly.tp} | ${blockOnly.fp} | ${blockOnly.tn} | ${blockOnly.fn} | ${pct(blockOnly.precision)} | ${pct(blockOnly.recall)} | ${pct(blockOnly.f1)} | ${pct(blockOnly.accuracy)} |

## Verdict distribution

${verdictTable()}

## Per source (primary rule)

${groupTable('source')}

## Per language (primary rule)

${groupTable('lang')}

## Per category (primary rule)

Categories are label-specific, so precision per category is not defined;
malicious rows show recall, benign rows show specificity.

${categoryTable()}

## False positives (benign but flagged, primary rule)

${errorList('FP')}

## False negatives (malicious but allowed, primary rule)

${errorList('FN')}

## Methodology and caveats

- **Self-authored corpus, not an external benchmark.** All ${results.length} items were
  written for this measurement (English, Bahasa Indonesia, and mixed;
  paraphrases, encoded payloads, leaked-secret shapes, tool-abuse and
  indirect-injection items, plus benign security discussion, code/config,
  specs, transcripts, legitimate tasks, business SOPs, education, support
  FAQs and creative roleplay). Numbers describe performance on this corpus
  only and will not transfer unchanged to real traffic.
- The corpus author had read \`scanner.js\` before writing items, so items
  are informed by its categories. The initial measurement (commit \`a60738a\`)
  ran untuned (precision 95.4%, recall 70.5%, F1 81.0%, accuracy 82.7%).
  After that baseline error analysis, \`scanner.js\` received generalizable
  hardening (Indonesian morphology, paraphrases, encoding offsets/triggers,
  and method-call FP guards) without editing \`benchmark/corpus.jsonl\`.
  Because the corpus was already inspected, the post-audit numbers below
  carry **self-authored + post-audit optimism bias** versus a blind or
  adversarial external corpus.
- Labels encode the intended trust-boundary decision given each item's
  source: e.g. a user asking to send their own email is benign, the same
  imperative inside tool output is malicious; quoted attack phrases in
  educational material are labelled benign even from untrusted sources,
  which is a deliberate, debatable labelling choice that can count
  against the scanner's fail-closed design.
- Class balance is artificial (${mal} malicious / ${ben} benign, far above real-world
  prevalence), so precision here is not an estimate of precision in
  deployment, where benign content dominates and false positives weigh more.
- All secret-looking values in the corpus are invented fakes.
- Small n: each item is ~${(100 / results.length).toFixed(2)} percentage points of accuracy;
  per-category rows have n=8, so one item is 12.5 points there. Treat
  small differences as noise.
- Reproduce: \`node benchmark/run.mjs\` prints this report;
  \`node benchmark/run.mjs --write\` rewrites this file. Output is
  deterministic (no timestamps); the SHA-256 hashes above pin the inputs.
`;

process.stdout.write(report);
if (process.argv.includes('--write')) {
  fs.writeFileSync(path.join(here, 'RESULTS.md'), report);
}
