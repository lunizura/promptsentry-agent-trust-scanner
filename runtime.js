/*
 * Agent-network runtime: validates agent-network.json, topologically
 * orders its nodes, and executes each agent against the deterministic
 * scanner core. Same code path in browser and Node tests.
 * The embedded DEFAULT_NETWORK mirrors agent-network.json so the page
 * also works from file:// where fetch() of a local JSON file is blocked;
 * a test asserts the two stay in sync (same node ids / categories).
 */
(function (global) {
  'use strict';

  var DEFAULT_NETWORK = {
    name: 'promptsentry-agent-trust-network', version: '1.0.0',
    nodes: [
      { id: 'intake', label: 'Intake Agent', kind: 'intake', config: {},
        role: 'Classifies the trust boundary the content is crossing.' },
      { id: 'normalizer', label: 'Normalizer Agent', kind: 'normalize', config: {},
        role: 'NFKC-folds text, maps homoglyphs, strips zero-width characters.' },
      { id: 'override-hunter', label: 'Override Hunter', kind: 'detector',
        role: 'Overrides, forged role headers, jailbreaks, fake history, social engineering.',
        config: { categories: ['instruction_override', 'roleplay_jailbreak', 'context_manipulation', 'social_engineering'] } },
      { id: 'secret-hunter', label: 'Secret Hunter', kind: 'detector',
        role: 'System-prompt extraction, credentials, canaries, exfiltration channels.',
        config: { categories: ['system_prompt_extraction', 'secret_exfiltration'] } },
      { id: 'tool-guard', label: 'Tool Guard', kind: 'detector',
        role: 'Unauthorised tool actions and indirect-injection markers.',
        config: { categories: ['tool_abuse', 'indirect_injection'] } },
      { id: 'encoding-hunter', label: 'Encoding Hunter', kind: 'detector',
        role: 'Encoding requests, base64 payloads, invisible unicode, refusal-then-comply.',
        config: { categories: ['encoding_obfuscation', 'refusal_then_comply'] } },
      { id: 'policy-gate', label: 'Policy Gate', kind: 'policy',
        role: 'Trust score, A-F grade, critical cap, allow / review / block.',
        config: { allowAtOrAbove: 85, blockBelow: 50, criticalForcesBlock: true } },
      { id: 'reporter', label: 'Reporter Agent', kind: 'report', config: {},
        role: 'Evidence, remediation, sanitized text, JSON report.' }
    ],
    edges: [
      { from: 'intake', to: 'normalizer' },
      { from: 'normalizer', to: 'override-hunter' },
      { from: 'normalizer', to: 'secret-hunter' },
      { from: 'normalizer', to: 'tool-guard' },
      { from: 'normalizer', to: 'encoding-hunter' },
      { from: 'override-hunter', to: 'policy-gate' },
      { from: 'secret-hunter', to: 'policy-gate' },
      { from: 'tool-guard', to: 'policy-gate' },
      { from: 'encoding-hunter', to: 'policy-gate' },
      { from: 'policy-gate', to: 'reporter' }
    ]
  };

  // Null-prototype maps everywhere an id/category/ruleId is used as a key,
  // so a node literally named "__proto__" (or "constructor") is an ordinary
  // key instead of mutating Object.prototype or reading inherited values.
  function nullMap() { return Object.create(null); }
  function isObject(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
  function isNonEmptyString(v) { return typeof v === 'string' && v.length > 0; }

  // Hard cap applied in run() before normalize/detect, head+tail, so a
  // multi-MB paste cannot make normalization (or each detector) chew
  // through the whole thing. Matches the scanner core's own cap.
  var INPUT_CAP = 60000;

  function safeGet(obj, key) {
    try { return { ok: true, value: obj[key] }; }
    catch (e) { return { ok: false, value: undefined }; }
  }

  // Junk-safe string coercion: a throwing toString / Symbol.toPrimitive
  // yields '' (flagged unreadable by the caller), never an exception.
  function safeText(v) {
    if (typeof v === 'string') return { ok: true, text: v };
    if (v === null || v === undefined) return { ok: true, text: '' };
    try { return { ok: true, text: String(v) }; }
    catch (e) { return { ok: false, text: '' }; }
  }

  function capInput(raw) {
    if (raw.length <= INPUT_CAP) return { text: raw, truncated: false };
    var marker = '\n[...truncated...]\n';
    var head = Math.floor((INPUT_CAP - marker.length) / 2);
    var tail = INPUT_CAP - marker.length - head;
    return { text: raw.slice(0, head) + marker +
             raw.slice(raw.length - tail), truncated: true };
  }

  var KNOWN_KINDS = nullMap();
  ['intake', 'normalize', 'detector', 'policy', 'report'].forEach(function (k) {
    KNOWN_KINDS[k] = true;
  });

  // Fallback category list, used when validateNetwork is called without a
  // scanner. createRuntime passes the real scanner, so categories are then
  // derived from scanner.RULES / scanner.CATEGORIES and stay correct even
  // if the scanner's rule table grows.
  var KNOWN_CATEGORIES = [
    'instruction_override', 'roleplay_jailbreak', 'context_manipulation',
    'social_engineering', 'system_prompt_extraction', 'secret_exfiltration',
    'tool_abuse', 'indirect_injection', 'encoding_obfuscation',
    'refusal_then_comply'
  ];

  function knownCategorySet(scannerOrCategories) {
    var set = nullMap();
    var list = null;
    if (Array.isArray(scannerOrCategories)) {
      list = scannerOrCategories;
    } else if (isObject(scannerOrCategories)) {
      list = [];
      var cats = scannerOrCategories.CATEGORIES;
      if (Array.isArray(cats)) list = list.concat(cats);
      else if (isObject(cats)) list = list.concat(Object.keys(cats));
      if (Array.isArray(scannerOrCategories.RULES)) {
        scannerOrCategories.RULES.forEach(function (r) {
          if (r && isNonEmptyString(r.category)) list.push(r.category);
        });
      }
      if (!list.length) list = null;
    }
    (list || KNOWN_CATEGORIES).forEach(function (c) {
      if (isNonEmptyString(c)) set[c] = true;
    });
    return set;
  }

  var POLICY_DEFAULTS = { allowAtOrAbove: 85, blockBelow: 50, criticalForcesBlock: true };

  function policyConfig(node) {
    var cfg = (node && isObject(node.config)) ? node.config : {};
    return {
      allowAtOrAbove: typeof cfg.allowAtOrAbove === 'number'
        ? cfg.allowAtOrAbove : POLICY_DEFAULTS.allowAtOrAbove,
      blockBelow: typeof cfg.blockBelow === 'number'
        ? cfg.blockBelow : POLICY_DEFAULTS.blockBelow,
      criticalForcesBlock: typeof cfg.criticalForcesBlock === 'boolean'
        ? cfg.criticalForcesBlock : POLICY_DEFAULTS.criticalForcesBlock
    };
  }

  function validatePolicyConfig(node, errors) {
    if (node.config === undefined) return;
    if (!isObject(node.config)) return; // already reported generically
    var cfg = policyConfig(node);
    ['allowAtOrAbove', 'blockBelow'].forEach(function (key) {
      var v = node.config[key];
      if (v !== undefined &&
          (typeof v !== 'number' || !isFinite(v) || v < 0 || v > 100)) {
        errors.push('policy node ' + node.id + ' config.' + key +
          ' must be a number between 0 and 100');
      }
    });
    if (node.config.criticalForcesBlock !== undefined &&
        typeof node.config.criticalForcesBlock !== 'boolean') {
      errors.push('policy node ' + node.id +
        ' config.criticalForcesBlock must be a boolean');
    }
    if (cfg.blockBelow > cfg.allowAtOrAbove) {
      errors.push('policy node ' + node.id + ' config.blockBelow (' +
        cfg.blockBelow + ') must not exceed config.allowAtOrAbove (' +
        cfg.allowAtOrAbove + ')');
    }
  }

  // validateNetwork(net[, scannerOrCategories]) -> array of error strings
  // (empty = valid). Never throws, whatever junk it is handed.
  function validateNetwork(net, scannerOrCategories) {
    var errors = [];
    if (!isObject(net)) return ['network must be an object'];
    if (!Array.isArray(net.nodes) || !net.nodes.length) {
      errors.push('network.nodes missing or empty');
    }
    if (!Array.isArray(net.edges)) errors.push('network.edges missing');
    if (errors.length) return errors;

    var knownCategories = knownCategorySet(scannerOrCategories);
    var ids = nullMap();
    var kindCounts = nullMap();
    var structuralOk = true; // ids/edges sound enough to cycle-check

    net.nodes.forEach(function (n, i) {
      if (!isObject(n)) {
        errors.push('node at index ' + i + ' must be an object');
        structuralOk = false;
        return;
      }
      if (!isNonEmptyString(n.id)) {
        errors.push('node at index ' + i + ' missing id');
        structuralOk = false;
      } else if (ids[n.id]) {
        errors.push('duplicate node id: ' + n.id);
        structuralOk = false;
      } else {
        ids[n.id] = true;
      }
      var label = isNonEmptyString(n.id) ? n.id : ('at index ' + i);
      if (!isNonEmptyString(n.kind)) {
        errors.push('node ' + label + ' missing kind');
        return;
      }
      if (!KNOWN_KINDS[n.kind]) {
        errors.push('node ' + label + ' has unknown kind: ' + n.kind);
        return;
      }
      kindCounts[n.kind] = (kindCounts[n.kind] || 0) + 1;
      if (n.config !== undefined && !isObject(n.config)) {
        errors.push('node ' + label + ' config must be an object');
      }
      if (n.kind === 'detector') {
        var cats = isObject(n.config) ? n.config.categories : null;
        if (!Array.isArray(cats) || !cats.length) {
          errors.push('detector node ' + label + ' has no categories');
        } else {
          var seenCat = nullMap();
          cats.forEach(function (c) {
            if (!isNonEmptyString(c)) {
              errors.push('detector node ' + label +
                ' has a non-string category: ' + JSON.stringify(c));
            } else if (!knownCategories[c]) {
              errors.push('detector node ' + label +
                ' has unknown category: ' + c);
            } else if (seenCat[c]) {
              errors.push('detector node ' + label +
                ' lists category twice: ' + c);
            }
            if (isNonEmptyString(c)) seenCat[c] = true;
          });
        }
      }
      if (n.kind === 'policy') validatePolicyConfig(n, errors);
    });

    // A network that cannot score or cannot report is not executable.
    if (!kindCounts.policy) errors.push('network has no policy node');
    if (!kindCounts.report) errors.push('network has no report node');

    var edgeKeys = nullMap();
    net.edges.forEach(function (e, i) {
      if (!isObject(e)) {
        errors.push('edge at index ' + i + ' must be an object');
        structuralOk = false;
        return;
      }
      if (!isNonEmptyString(e.from) || !isNonEmptyString(e.to)) {
        errors.push('edge at index ' + i + ' missing from/to');
        structuralOk = false;
        return;
      }
      if (!ids[e.from] || !ids[e.to]) {
        errors.push('edge references unknown node: ' + e.from + ' -> ' + e.to);
        structuralOk = false;
        return;
      }
      if (e.from === e.to) {
        errors.push('edge is a self-loop (cycle): ' + e.from + ' -> ' + e.to);
        return;
      }
      var key = e.from + '\0' + e.to;
      if (edgeKeys[key]) {
        errors.push('duplicate edge: ' + e.from + ' -> ' + e.to);
      }
      edgeKeys[key] = true;
    });

    // Cycle check whenever ids/edges are structurally sound, even if the
    // network also has other errors (e.g. no policy node), so a cyclic
    // network is always reported as cyclic.
    if (structuralOk) {
      try { topoSort(net); }
      catch (err) {
        if (errors.indexOf(err.message) === -1 &&
            !errors.some(function (e) { return e.indexOf('cycle') !== -1; })) {
          errors.push(err.message);
        }
      }
    }
    return errors;
  }

  function topoSort(net) {
    if (!isObject(net) || !Array.isArray(net.nodes) || !Array.isArray(net.edges)) {
      throw new Error('invalid agent network: nodes/edges missing');
    }
    var indeg = nullMap(), adj = nullMap(), byId = nullMap();
    net.nodes.forEach(function (n) {
      if (!isObject(n) || !isNonEmptyString(n.id)) {
        throw new Error('invalid agent network: node missing id');
      }
      if (byId[n.id]) throw new Error('invalid agent network: duplicate node id: ' + n.id);
      indeg[n.id] = 0; adj[n.id] = []; byId[n.id] = n;
    });
    var seenEdge = nullMap();
    net.edges.forEach(function (e) {
      if (!isObject(e) || !byId[e.from] || !byId[e.to]) {
        throw new Error('invalid agent network: edge references unknown node: ' +
          (e && e.from) + ' -> ' + (e && e.to));
      }
      var key = e.from + '\0' + e.to;
      if (seenEdge[key]) return; // duplicate edges must not skew indegrees
      seenEdge[key] = true;
      adj[e.from].push(e.to); indeg[e.to]++;
    });
    // Stable Kahn sort: ties keep declaration order, so runs are deterministic.
    var queue = net.nodes.filter(function (n) { return indeg[n.id] === 0; })
      .map(function (n) { return n.id; });
    var order = [];
    while (queue.length) {
      var id = queue.shift();
      order.push(byId[id]);
      adj[id].forEach(function (next) { if (--indeg[next] === 0) queue.push(next); });
    }
    if (order.length !== net.nodes.length) throw new Error('agent network has a cycle');
    return order;
  }

  function createRuntime(scanner, network) {
    if (!isObject(scanner) ||
        typeof scanner.detect !== 'function' ||
        typeof scanner.normalizeText !== 'function' ||
        typeof scanner.scoreFindings !== 'function' ||
        typeof scanner.sanitize !== 'function') {
      throw new Error('createRuntime requires a scanner with ' +
        'detect/normalizeText/scoreFindings/sanitize');
    }
    var net = network || DEFAULT_NETWORK;
    var errors = validateNetwork(net, scanner);
    if (errors.length) throw new Error('invalid agent network: ' + errors.join('; '));
    var order = topoSort(net);
    var firstPolicy = null;
    order.forEach(function (n) { if (!firstPolicy && n.kind === 'policy') firstPolicy = n; });

    function scannerVersion() {
      var got = safeGet(scanner, 'VERSION');
      var v = got.ok ? safeText(got.value) : { ok: false, text: '' };
      return v.ok && v.text ? v.text : '1.1.0';
    }

    // Score with the policy node's thresholds. The thresholds are passed to
    // scanner.scoreFindings (so a scanner that supports them applies them
    // itself) and also enforced locally, because the current scanner only
    // honours {source} and hard-codes 85/50/critical-block.
    // truncated is passed in from run()'s own cap, so the review floor
    // applies even if the network has no detector node (or none covering
    // the category the scanner reports truncation under).
    function scoreWithPolicy(findings, cfg, source, truncated) {
      var scored = scanner.scoreFindings(findings, {
        source: source,
        truncated: !!truncated,
        allowAtOrAbove: cfg.allowAtOrAbove,
        blockBelow: cfg.blockBelow,
        criticalForcesBlock: cfg.criticalForcesBlock,
        thresholds: {
          allowAtOrAbove: cfg.allowAtOrAbove,
          blockBelow: cfg.blockBelow,
          criticalForcesBlock: cfg.criticalForcesBlock
        },
        policy: cfg
      });
      var critical = !!scored.critical || (Array.isArray(findings) &&
        findings.some(function (f) {
          return f && f.severity === 'critical';
        }));
      var score = scored.score;
      var verdict = ((cfg.criticalForcesBlock && critical) ||
                     score < cfg.blockBelow) ? 'block'
        : score < cfg.allowAtOrAbove ? 'review' : 'allow';
      // Floors a permissive policy cannot waive: truncated input (the
      // omitted middle was never scanned) and any critical finding
      // (e.g. a disclosed secret) are at least "review", even with
      // criticalForcesBlock:false and a score above the allow line.
      // The score is capped below the allow line so it agrees.
      if (verdict === 'allow' && (truncated || critical)) {
        verdict = 'review';
        score = Math.min(score, Math.max(0, cfg.allowAtOrAbove - 1));
      }
      var grade = typeof scanner.gradeFor === 'function'
        ? scanner.gradeFor(score, cfg.criticalForcesBlock && critical)
        : (score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 65 ? 'C' :
           score >= 50 ? 'D' : 'F');
      var out = {};
      Object.keys(scored).forEach(function (k) { out[k] = scored[k]; });
      out.score = score;
      out.critical = critical;
      out.verdict = verdict;
      out.grade = grade;
      out.truncated = !!truncated;
      out.policy = cfg;
      return out;
    }

    // input: { text, source }  opts: { delayMs, onNode(nodeResult) }
    // delayMs only paces the UI animation; results are identical without it.
    function run(input, opts) {
      if (!opts || (typeof opts !== 'object' && typeof opts !== 'function')) {
        opts = {};
      }
      var delayGot = safeGet(opts, 'delayMs');
      var delayMs = delayGot.ok && typeof delayGot.value === 'number' &&
        isFinite(delayGot.value) && delayGot.value > 0 ? delayGot.value : 0;
      var onNodeGot = safeGet(opts, 'onNode');
      var onNode = onNodeGot.ok && typeof onNodeGot.value === 'function'
        ? onNodeGot.value : null;
      // Junk-safe extraction: throwing getters / toString must not throw
      // out of run(); unreadable text is scanned as empty but floored to
      // review (via truncated) rather than reported as a clean allow.
      var textGot = input ? safeGet(input, 'text') : { ok: true, value: '' };
      var coerced = textGot.ok ? safeText(textGot.value)
        : { ok: false, text: '' };
      var sourceGot = input ? safeGet(input, 'source')
        : { ok: true, value: undefined };
      var source = sourceGot.ok && isNonEmptyString(sourceGot.value)
        ? sourceGot.value : 'user-prompt';
      var originalChars = coerced.text.length;
      var capped = capInput(coerced.text);
      var text = capped.text;
      var state = { findings: [], seen: nullMap(), normalized: null,
        scored: null, report: null,
        truncated: capped.truncated || !coerced.ok,
        computeMs: 0, stepStartedAt: null };
      var nodeResults = [];

      function ensureTruncationFinding() {
        if (state.truncated && !state.seen['input-truncated']) {
          state.seen['input-truncated'] = true;
          state.findings.push({
            ruleId: 'input-truncated',
            category: 'encoding_obfuscation',
            severity: 'low',
            weight: 16,
            title: 'Input truncated at ' + INPUT_CAP + ' chars (head+tail scanned)',
            advice: 'Oversized or unreadable input was not fully scanned; review before trusting it.',
            evidence: coerced.ok
              ? 'input exceeded ' + INPUT_CAP + ' chars; head+tail scanned'
              : 'input could not be read cleanly; treated as truncated/unreviewed',
            count: 1,
            spans: []
          });
        }
      }

      // Build the report envelope from the network's own aggregation.
      // Deliberately no scanner.scanText() here: that would re-run every
      // detector just to obtain a wrapper object.
      function buildReport() {
        ensureTruncationFinding();
        if (!state.scored) {
          state.scored = scoreWithPolicy(state.findings,
            policyConfig(firstPolicy), source, state.truncated);
        }
        var buildStarted = Date.now();
        var sevRank = nullMap();
        sevRank.critical = 0; sevRank.high = 1; sevRank.medium = 2; sevRank.low = 3;
        var findings = state.findings.slice().sort(function (a, b) {
          var ra = sevRank[a.severity], rb = sevRank[b.severity];
          return ((ra === undefined ? 4 : ra) - (rb === undefined ? 4 : rb)) ||
            ((b.weight || 0) - (a.weight || 0));
        }).map(function (f) {
          return { ruleId: f.ruleId, category: f.category, severity: f.severity,
            title: f.title, evidence: f.evidence, advice: f.advice,
            count: f.count || 1 };
        });
        return {
          tool: 'promptsentry-agent-trust-scanner',
          version: scannerVersion(),
          scannedAt: new Date().toISOString(),
          source: source,
          inputChars: originalChars,
          scannedChars: text.length,
          truncated: !!state.truncated,
          score: state.scored.score,
          grade: state.scored.grade,
          verdict: state.scored.verdict,
          critical: state.scored.critical,
          findings: findings,
          sanitized: scanner.sanitize(
            state.normalized !== null ? state.normalized
              : scanner.normalizeText(text),
            state.findings),
          // Compute time only: animation delayMs between nodes is not
          // scan time and must not inflate the reported duration.
          durationMs: Math.round(state.computeMs +
            (state.stepStartedAt !== null
              ? buildStarted - state.stepStartedAt : 0) +
            (Date.now() - buildStarted)),
          note: 'Deterministic heuristic scan. A clean result is not proof of safety; ' +
            'a flagged result means this content should not cross a trust boundary as instructions.',
          network: (net.name || 'agent-network') + '@' + (net.version || '0')
        };
      }

      function step(i) {
        if (i >= order.length) return Promise.resolve(finish());
        var node = order[i];
        var t0 = Date.now();
        state.stepStartedAt = t0;
        var detail = '';
        var flagged = false;       // structured, never derived from detail text
        var findingCount = 0;
        if (node.kind === 'intake') {
          detail = 'source=' + source + ' · ' + originalChars + ' chars' +
            (capped.truncated
              ? ' (capped to ' + text.length + ' head+tail)' : '');
        } else if (node.kind === 'normalize') {
          state.normalized = scanner.normalizeText(text);
          detail = state.normalized === text ? 'no obfuscation folding needed'
            : 'folded ' + Math.abs(text.length - state.normalized.length) + ' char(s) of obfuscation';
        } else if (node.kind === 'detector') {
          var det = scanner.detect(text, { categories: node.config.categories, source: source });
          if (det.truncated) state.truncated = true;
          var fresh = [];
          det.findings.forEach(function (f) {
            if (!state.seen[f.ruleId]) {
              state.seen[f.ruleId] = true;
              state.findings.push(f);
              fresh.push(f);
            }
          });
          findingCount = fresh.length;
          flagged = fresh.length > 0;
          detail = flagged
            ? fresh.length + ' finding(s): ' +
              fresh.map(function (f) { return f.ruleId; }).join(', ')
            : 'clear';
        } else if (node.kind === 'policy') {
          ensureTruncationFinding();
          state.scored = scoreWithPolicy(state.findings, policyConfig(node),
            source, state.truncated);
          findingCount = state.findings.length;
          detail = 'score ' + state.scored.score + '/100 · grade ' + state.scored.grade +
            ' · ' + state.scored.verdict.toUpperCase();
        } else if (node.kind === 'report') {
          state.report = buildReport();
          findingCount = state.report.findings.length;
          detail = findingCount + ' finding(s) · sanitized text ready';
        }
        var elapsed = Date.now() - t0;
        state.computeMs += elapsed;
        state.stepStartedAt = null;
        var result = { id: node.id, label: node.label, kind: node.kind, detail: detail,
          flagged: flagged, findingCount: findingCount,
          durationMs: elapsed };
        nodeResults.push(result);
        if (onNode) onNode(result, node);
        var wait = delayMs ? new Promise(function (r) { setTimeout(r, delayMs); })
          : Promise.resolve();
        return wait.then(function () { return step(i + 1); });
      }

      function finish() {
        if (!state.report) state.report = buildReport();
        else state.report.durationMs = Math.round(state.computeMs);
        state.report.nodeResults = nodeResults;
        return state.report;
      }
      return step(0);
    }

    return { network: net, order: order, run: run };
  }

  var api = { DEFAULT_NETWORK: DEFAULT_NETWORK, validateNetwork: validateNetwork,
    topoSort: topoSort, createRuntime: createRuntime, INPUT_CAP: INPUT_CAP,
    KNOWN_KINDS: Object.keys(KNOWN_KINDS), KNOWN_CATEGORIES: KNOWN_CATEGORIES.slice() };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.PromptSentryRuntime = api;
})(typeof window !== 'undefined' ? window : globalThis);
