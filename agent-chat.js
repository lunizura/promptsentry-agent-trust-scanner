/* Chat wiring for the open-agentic assistant.
 * Loads the published agent-manifest.json + network file on http(s) and
 * refuses to run the assistant if that load fails — the embedded
 * fallback copy is used only on file://, where fetching local JSON is
 * not possible. Manages the visitor's BYOK settings: a saved key is
 * bound to the router origin it was saved for, and sending or saving
 * it for a different origin needs an explicit confirm(). All message
 * text is inserted with textContent — never innerHTML — with bidi and
 * zero-width characters stripped so rendered text cannot disguise
 * itself. The key is stored only in this origin's localStorage, is
 * deletable, and is read from the field at send time so an unsaved key
 * still works for this tab. */
(function () {
  'use strict';
  var runtime = window.PromptSentryAgentRuntime;
  var $ = function (id) { return document.getElementById(id); };
  var STORAGE_KEY = 'promptsentry-byok-v1';
  var MAX_MANIFEST_CHARS = runtime.MAX_MANIFEST_CHARS || 64 * 1024;
  var MAX_MESSAGE_CHARS = runtime.MAX_MESSAGE_CHARS || 20000;
  var MAX_NETWORK_CHARS = runtime.MAX_NETWORK_CHARS || 256 * 1024;
  var LOAD_TIMEOUT_MS = 15000;

  var manifest = runtime.FALLBACK.manifest;
  var network = runtime.FALLBACK.network;
  var history = [];
  var busy = false;
  // 'loading' | 'ready' (published files) | 'fallback' (file:// only)
  // | 'failed' (http(s) load error: assistant refused)
  var publishedState = 'loading';
  var dirtyRouter = false;
  var dirtyModel = false;
  var savedBaseUrl = '';
  var savedModel = '';
  var savedKey = '';
  var boundOrigin = null;      // origin the saved key belongs to
  var pendingKeyOrigin = null; // origin shown when the key was first typed
  var prevKeyValue = '';       // key field value before the last input event

  function stripInvisible(text) {
    return String(text == null ? '' : text)
      .replace(/[\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/g, '');
  }
  function setStatus(text) { $('ai-status').textContent = stripInvisible(text); }
  function setChatStatus(text) {
    $('chat-status').textContent = stripInvisible(text);
  }
  function setAgentSource(text) {
    $('agent-source').textContent = stripInvisible(text);
  }
  function canSend() {
    return publishedState === 'ready' || publishedState === 'fallback';
  }
  function updateSendEnabled() {
    $('chat-send').disabled = busy || !canSend();
    var clr = $('chat-clear');
    if (clr) clr.disabled = busy;
  }
  function resetKeyVisibility() {
    var field = $('ai-key');
    var btn = $('ai-toggle-key');
    if (field) field.type = 'password';
    if (btn) {
      btn.textContent = 'Show';
      btn.setAttribute('aria-pressed', 'false');
    }
  }
  function updateChatCount() {
    var cc = $('chat-charcount');
    var inp = $('chat-input');
    if (!cc || !inp) return;
    var n = (inp.value || '').length;
    cc.className = 'muted small';
    var msg = n.toLocaleString('en-US') + ' / ' + MAX_MESSAGE_CHARS.toLocaleString('en-US') + ' chars';
    if (n > MAX_MESSAGE_CHARS) {
      cc.className = 'muted small limit';
      msg += ' — over limit (not sent)';
    } else if (n >= MAX_MESSAGE_CHARS * 0.9) {
      cc.className = 'muted small warn';
      msg += ' — approaching limit';
    }
    cc.textContent = msg;
  }
  function validateRouterForUi(baseUrl) {
    if (typeof runtime.validateRouterUrl === 'function') {
      return runtime.validateRouterUrl(baseUrl, 'Model router URL');
    }
    return originOf(baseUrl) ? null : 'Model router URL must be a valid http(s) URL';
  }
  function isValidApiKeyChars(key) {
    return !/[\x00-\x20\x7f-\uffff]/.test(key);
  }
  var INITIAL_GREETING = "Paste content and tell me where it came from, and I can run the deterministic PromptSentry scanner on it and explain the result. My explanation can be wrong — the scanner's grade and recommendation in step 3 are the part to rely on.";
  function originOf(value) {
    try {
      var url = new URL(String(value || '').trim());
      return (url.protocol === 'https:' || url.protocol === 'http:')
        ? url.origin : null;
    } catch (e) { return null; }
  }
  function confirmDialog(message) {
    if (typeof window.confirm !== 'function') return false;
    try { return !!window.confirm(message); } catch (e) { return false; }
  }

  // The origin a key is bound to: the saved origin for the saved key,
  // or the router origin that was showing when a fresh key was first
  // typed into an empty field. Editing a non-empty key never rebinds
  // it: changing the router and then touching the key field must not
  // silently move the binding to the new origin.
  // A key filled in programmatically (no typing) with no saved key is
  // not bound yet, so automated checks are not blocked by a dialog.
  function effectiveBoundOrigin(apiKey) {
    if (apiKey && savedKey && apiKey === savedKey) return boundOrigin;
    if (apiKey && pendingKeyOrigin) return pendingKeyOrigin;
    return null;
  }
  function originChangeWarning(apiKey) {
    var bound = effectiveBoundOrigin(apiKey);
    var current = originOf($('ai-base-url').value);
    if (!apiKey || !bound || !current || bound === current) return null;
    return 'This API key was saved/entered for ' + bound +
      ', but the model router is now ' + current +
      '. Sending would give the key to that different origin.';
  }

  function loadSettings() {
    var raw;
    try {
      raw = localStorage.getItem(STORAGE_KEY);
    } catch (e) {
      setStatus('Could not read saved settings from this browser; ' +
        'settings will not persist here.');
      return;
    }
    if (!raw) return;
    var saved;
    try { saved = JSON.parse(raw); } catch (e) {
      setStatus('Saved settings in this browser were unreadable and ' +
        'were ignored. Save again to replace them.');
      return;
    }
    if (!saved || typeof saved !== 'object') return;
    if (typeof saved.baseUrl === 'string' && saved.baseUrl) {
      savedBaseUrl = saved.baseUrl;
      $('ai-base-url').value = saved.baseUrl;
      dirtyRouter = true; // saved choice: published files must not replace it
    }
    if (typeof saved.model === 'string' && saved.model) {
      savedModel = saved.model;
      $('ai-model').value = saved.model;
      dirtyModel = true;
    }
    if (typeof saved.apiKey === 'string' && saved.apiKey) {
      savedKey = saved.apiKey;
      $('ai-key').value = saved.apiKey;
      prevKeyValue = saved.apiKey;
      boundOrigin = originOf(saved.routerOrigin) ||
        originOf(saved.baseUrl) || originOf($('ai-base-url').value);
      setStatus('Key saved in this browser, bound to ' +
        (boundOrigin || 'the saved router origin') + ' · model ' +
        $('ai-model').value + '. It is sent only to that origin; ' +
        'changing the router origin asks first. Delete it any time.');
    }
  }

  $('ai-base-url').addEventListener('input', function () {
    dirtyRouter = true;
  });
  $('ai-model').addEventListener('input', function () {
    dirtyModel = true;
  });
  $('ai-key').addEventListener('input', function () {
    var value = $('ai-key').value;
    if (!value) {
      pendingKeyOrigin = null;
    } else if (!prevKeyValue) {
      // Fresh key typed/pasted into an empty field: bind to the router
      // origin showing now. This is the only rebind point.
      pendingKeyOrigin = originOf($('ai-base-url').value);
    } else if (!pendingKeyOrigin && savedKey && boundOrigin) {
      // Editing the saved key keeps its saved binding, whatever router
      // origin is showing now.
      pendingKeyOrigin = boundOrigin;
    }
    // Otherwise keep the existing binding: editing a non-empty unsaved
    // key after changing the router must not rebind it silently.
    prevKeyValue = value;
  });

  $('ai-save').addEventListener('click', function () {
    var settings = { baseUrl: $('ai-base-url').value.trim(),
      model: $('ai-model').value.trim(), apiKey: $('ai-key').value.trim() };
    var urlError = settings.baseUrl ? validateRouterForUi(settings.baseUrl) : (settings.apiKey ? 'Model router URL is required.' : null);
    if (urlError) {
      setStatus('Not saved: ' + urlError + '.');
      return;
    }
    if (settings.apiKey && !isValidApiKeyChars(settings.apiKey)) {
      setStatus('Not saved: API key contains invalid whitespace, control, or non-ASCII characters.');
      return;
    }
    var origin = originOf(settings.baseUrl);
    if (settings.apiKey && !origin) {
      setStatus('Not saved: the model router address is not a valid ' +
        'http(s) URL, so the key cannot be bound to an origin.');
      return;
    }
    settings.routerOrigin = origin;
    var warning = originChangeWarning(settings.apiKey);
    if (warning && !confirmDialog(warning +
        '\n\nSave the key for the new origin instead?')) {
      setStatus('Not saved: the key is still bound to its previous origin.');
      return;
    }
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(settings));
      var readBack = JSON.parse(localStorage.getItem(STORAGE_KEY) || 'null');
      if (!readBack || readBack.apiKey !== settings.apiKey ||
          readBack.baseUrl !== settings.baseUrl) {
        throw new Error('saved settings did not read back');
      }
    } catch (e) {
      setStatus('Could not save settings in this browser — nothing was ' +
        'saved. The key in the field still works for this tab only, ' +
        'and any previously saved settings are unchanged.');
      return;
    }
    savedBaseUrl = settings.baseUrl;
    savedModel = settings.model;
    savedKey = settings.apiKey;
    boundOrigin = origin;
    pendingKeyOrigin = null;
    prevKeyValue = $('ai-key').value;
    resetKeyVisibility();
    setStatus(settings.apiKey
      ? 'Saved. Your key stays in this browser (this origin only), is ' +
        'bound to ' + origin + ', and is sent only there when you ' +
        'send a message.'
      : 'Saved router and model. Add your API key to run the assistant; ' +
        'no model request is sent without one.');
  });

  $('ai-delete').addEventListener('click', function () {
    var hadSaved = null;
    try {
      hadSaved = localStorage.getItem(STORAGE_KEY);
      localStorage.removeItem(STORAGE_KEY);
      if (localStorage.getItem(STORAGE_KEY) !== null) {
        throw new Error('saved settings still present after delete');
      }
    } catch (e) {
      $('ai-key').value = '';
      pendingKeyOrigin = null;
      prevKeyValue = '';
      resetKeyVisibility();
      setStatus('Could not delete the saved key from this browser. ' +
        'The field is cleared for this tab, but the saved copy may ' +
        'still be stored and reappear on reload.');
      return;
    }
    $('ai-key').value = '';
    savedBaseUrl = '';
    savedModel = '';
    savedKey = '';
    boundOrigin = null;
    pendingKeyOrigin = null;
    prevKeyValue = '';
    resetKeyVisibility();
    setStatus(hadSaved
      ? 'Saved key deleted from this browser.'
      : 'No saved key was stored in this browser; the field is cleared.');
  });

  function fetchJson(url, maxChars, label) {
    var controller = typeof AbortController !== 'undefined'
      ? new AbortController() : null;
    var timer = null;
    var timeout = new Promise(function (resolve, reject) {
      timer = setTimeout(function () {
        if (controller) {
          try { controller.abort(); } catch (e) { /* ignore */ }
        }
        reject(new Error(label + ' load timed out'));
      }, LOAD_TIMEOUT_MS);
    });
    var operation = Promise.resolve().then(function () {
      return window.fetch(url, {
        redirect: 'error',
        credentials: 'omit',
        referrerPolicy: 'no-referrer',
        cache: 'no-store',
        signal: controller ? controller.signal : undefined
      });
    }).then(function (r) {
      if (!r.ok) throw new Error(label + ' ' + r.status);
      var declared = null;
      try {
        declared = r.headers && typeof r.headers.get === 'function'
          ? Number(r.headers.get('content-length')) : null;
      } catch (e) { declared = null; }
      if (declared && declared > maxChars) {
        throw new Error(label + ' exceeds ' + maxChars + ' chars');
      }
      return r.text();
    }).then(function (text) {
      text = String(text == null ? '' : text);
      if (text.length > maxChars) {
        throw new Error(label + ' exceeds ' + maxChars + ' chars');
      }
      try { return JSON.parse(text); }
      catch (e) { throw new Error(label + ' is not valid JSON'); }
    });
    return Promise.race([operation, timeout]).then(function (value) {
      if (timer) clearTimeout(timer);
      return value;
    }, function (err) {
      if (timer) clearTimeout(timer);
      throw err;
    });
  }

  // Prefer the published files on http(s); the embedded copy is a
  // fallback for file:// only. Send stays disabled until the load
  // settles, and a load error on http(s) refuses the assistant rather
  // than silently running the embedded copy.
  function loadPublished() {
    var protocol = location.protocol;
    if (protocol === 'file:') {
      publishedState = 'fallback';
      setAgentSource('Using the embedded copy of the agent network ' +
        '(file:// cannot fetch agent-manifest.json).');
      updateSendEnabled();
      return Promise.resolve();
    }
    if (protocol !== 'http:' && protocol !== 'https:') {
      publishedState = 'failed';
      setAgentSource('Assistant unavailable: the published agent files ' +
        'can only be loaded over http(s), and the embedded copy is ' +
        'used only on file://. The deterministic scanner is unaffected.');
      setChatStatus('Assistant unavailable on this protocol. ' +
        'The deterministic scanner above still works.');
      updateSendEnabled();
      return Promise.resolve();
    }
    publishedState = 'loading';
    updateSendEnabled();
    setAgentSource('Loading agent-manifest.json…');
    if (!window.fetch) {
      publishedState = 'failed';
      setAgentSource('Could not load the published agent files ' +
        '(fetch is unavailable); the assistant is disabled rather ' +
        'than using the embedded copy. The deterministic scanner ' +
        'is unaffected.');
      updateSendEnabled();
      return Promise.resolve();
    }
    return fetchJson('agent-manifest.json', MAX_MANIFEST_CHARS, 'manifest')
      .then(function (loaded) {
        var manifestErrors = runtime.validateManifest(loaded);
        if (manifestErrors.length) {
          throw new Error(manifestErrors.join('; '));
        }
        var entry = loaded.networks[0];
        // validateManifest has already enforced a same-origin relative
        // *.network.json hocon before this fetch happens.
        return fetchJson(entry.hocon, MAX_NETWORK_CHARS, 'network')
          .then(function (loadedNetwork) {
            var errors = runtime.validateNetwork(
              loadedNetwork, loaded, entry.front_man);
            if (errors.length) throw new Error(errors.join('; '));
            manifest = loaded;
            network = loadedNetwork;
            var manifestRouter = loaded.llm_router &&
              (loaded.llm_router.byok_router || loaded.llm_router.base_url);
            var manifestOrigin = originOf(manifestRouter);
            var defaultRouter = runtime.FALLBACK.manifest.llm_router &&
              (runtime.FALLBACK.manifest.llm_router.byok_router ||
               runtime.FALLBACK.manifest.llm_router.base_url);
            var defaultOrigin = originOf(defaultRouter);
            var routerWarning = manifestOrigin && defaultOrigin &&
                manifestOrigin !== defaultOrigin
              ? ' Warning: the published manifest points the model ' +
                'router at ' + manifestOrigin + ', which differs from ' +
                'the default ' + defaultOrigin + '. Check that origin ' +
                'before entering or sending a key — a key sent there ' +
                'goes to whoever runs it.'
              : '';
            var adoptedRouter = false;
            // Never overwrite a router/model the visitor typed or saved.
            if (loaded.llm_router && loaded.llm_router.byok_router &&
                !dirtyRouter && !savedBaseUrl && !$('ai-key').value) {
              $('ai-base-url').value = loaded.llm_router.byok_router;
              adoptedRouter = true;
              if (!savedKey) {
                boundOrigin = originOf(loaded.llm_router.byok_router);
              }
            }
            if (loadedNetwork.llm_config &&
                loadedNetwork.llm_config.model_name &&
                !dirtyModel && !savedModel) {
              $('ai-model').value = loadedNetwork.llm_config.model_name;
            }
            publishedState = 'ready';
            setAgentSource('Loaded agent-manifest.json · network ' +
              entry.name + ' · front agent ' + entry.front_man + ' · ' +
              network.tools.filter(function (t) {
                return !t.toolbox && !t.class;
              }).length + ' agents · actions: ' +
              ((loaded.actions && loaded.actions.agentTools) || [])
                .join(', ') + ' (read-only)' + routerWarning);
            if (routerWarning && adoptedRouter && !savedKey &&
                !$('ai-key').value) {
              setStatus('Router set from the published manifest to ' +
                manifestOrigin + ', which differs from the default ' +
                defaultOrigin + '. Only enter a key if you trust ' +
                'that origin.');
            }
            updateSendEnabled();
          });
      }).catch(function (err) {
        publishedState = 'failed';
        setAgentSource('Could not load the published agent files (' +
          stripInvisible(err && err.message || err).slice(0, 300) +
          '); the assistant is disabled rather than using the ' +
          'embedded copy. The deterministic scanner is unaffected.');
        setChatStatus('Assistant unavailable: published agent files ' +
          'did not load. The deterministic scanner above still works.');
        updateSendEnabled();
      });
  }

  function addMessage(who, text, cls) {
    var p = document.createElement('p');
    p.className = 'chat-msg ' + (cls || who);
    var b = document.createElement('b');
    b.textContent = who === 'user' ? 'You: ' : 'Assistant: ';
    p.appendChild(b);
    p.appendChild(document.createTextNode(stripInvisible(text)));
    $('chat-log').appendChild(p);
    if (p.scrollIntoView) p.scrollIntoView({ block: 'nearest' });
    return p;
  }

  function addToolLine(text) {
    var p = document.createElement('p');
    p.className = 'chat-tool';
    p.textContent = stripInvisible(text);
    $('chat-log').appendChild(p);
  }

  // Local, pre-send secret check: the exact key in the message, plus
  // the deterministic scanner's secret findings / redactText when the
  // scanner core is available. Nothing leaves the browser for this.
  function secretWarning(message, apiKey) {
    var reasons = [];
    if (apiKey && message.indexOf(apiKey) !== -1) {
      reasons.push('it contains your API key');
    }
    var scanner = window.PromptSentryScanner;
    if (scanner && typeof scanner.scanText === 'function') {
      try {
        var report = scanner.scanText(message, { source: 'user-prompt' });
        var findings = report && Array.isArray(report.findings)
          ? report.findings : [];
        var secretFinding = findings.some(function (f) {
          return f && (/secret/i.test(String(f.category || '')) ||
            /secret/i.test(String(f.ruleId || '')) ||
            /secret|credential/i.test(String(f.title || '')));
        });
        if (secretFinding) {
          reasons.push('the local scanner found secret-shaped content');
        }
      } catch (e) { /* local check is advisory; do not block on it */ }
    }
    if (!reasons.length && scanner &&
        typeof scanner.redactText === 'function') {
      try {
        if (scanner.redactText(message) !== message) {
          reasons.push('the local scanner would redact part of it as ' +
            'secret-shaped');
        }
      } catch (e) { /* advisory only */ }
    }
    return reasons.length
      ? 'This message may contain a secret (' + reasons.join('; ') +
        '). Sending shares it with the model router. Remove the ' +
        'secret first unless you meant to share it for scanning.'
      : null;
  }

  function send() {
    if (busy) return;
    var input = $('chat-input');
    var rawInput = input.value;
    var message = rawInput.trim();
    if (!message) { setChatStatus('Type a message first.'); return; }
    if (message.length > MAX_MESSAGE_CHARS) {
      setChatStatus('Message is ' + message.length.toLocaleString('en-US') +
        ' characters; the assistant limit is ' +
        MAX_MESSAGE_CHARS.toLocaleString('en-US') +
        '. Nothing was sent and nothing was truncated silently — ' +
        'shorten it or split it into chunks. The deterministic ' +
        'scanner above accepts up to 60,000 characters.');
      return; // input left untouched
    }
    if (publishedState === 'loading') {
      setChatStatus('Still loading the published agent files…');
      return; // input left untouched
    }
    if (!canSend()) {
      setChatStatus('Assistant unavailable: the published agent files ' +
        'did not load, so the embedded copy is not used on http(s). ' +
        'The deterministic scanner above still works.');
      return; // input left untouched
    }
    var apiKey = $('ai-key').value.trim();
    if (apiKey) {
      var sendUrlError = validateRouterForUi($('ai-base-url').value.trim());
      if (sendUrlError) {
        setChatStatus(sendUrlError + '. Fix it in AI model settings; your message was not sent.');
        return; // input left untouched
      }
      if (!isValidApiKeyChars(apiKey)) {
        setChatStatus('API key contains invalid whitespace, control, or non-ASCII characters. Your message was not sent.');
        return; // input left untouched
      }
    }
    var warnings = [];
    var originWarning = originChangeWarning(apiKey);
    if (originWarning) warnings.push(originWarning);
    var secret = secretWarning(message, apiKey);
    if (secret) warnings.push(secret);
    if (warnings.length &&
        !confirmDialog(warnings.join('\n\n') + '\n\nSend anyway?')) {
      setChatStatus('Not sent. Your message is still in the box.');
      return; // input left untouched
    }
    busy = true;
    updateSendEnabled();
    input.value = '';
    updateChatCount();
    var displayMessage = apiKey && apiKey.length >= 4
      ? message.split(apiKey).join('[REDACTED]') : message;
    addMessage('user', displayMessage);
    setChatStatus('Running the agent network in your browser…');
    runtime.runChat({
      message: message,
      history: history,
      apiKey: $('ai-key').value,
      baseUrl: $('ai-base-url').value,
      model: $('ai-model').value,
      manifest: manifest,
      network: network,
      onEvent: function (event) {
        if (event.type === 'tool-call') {
          addToolLine('Tool call: ' + event.tool + ' (by ' + event.agent + ')');
        } else if (event.type === 'tool-result' && event.result &&
            event.result.action === 'scan_prompt') {
          addToolLine('website_scan_prompt → ' + event.result.verdict +
            ' · score ' + event.result.score + '/100 · grade ' +
            event.result.grade + ' · ' +
            (Array.isArray(event.result.findings)
              ? event.result.findings.length : 0) +
            ' finding(s), computed locally');
        } else if (event.type === 'finish-reason') {
          addToolLine(event.message ||
            ('Model finish_reason: ' + event.finishReason));
        } else if (event.type === 'tool-error' ||
            event.type === 'tool-limit') {
          addToolLine(event.message || event.type);
        }
      }
    }).then(function (result) {
      var text = stripInvisible(result.text || '(The model returned no text.)');
      addMessage('assistant', text);
      history.push({ role: 'user', content: message });
      history.push({ role: 'assistant', content: text });
      history = history.slice(-10);
      setChatStatus('Done · ' + result.modelRequests +
        ' model request(s) to ' +
        (originOf(result.endpoint) || 'the configured router') +
        ' · tools: ' + (result.toolCalls.join(', ') || 'none') +
        (result.finishReason
          ? ' · finish_reason: ' + stripInvisible(result.finishReason)
          : ''));
    }).catch(function (err) {
      addMessage('assistant', err.message, 'error');
      if (!input.value) { input.value = rawInput; updateChatCount(); } // restore for retry/edit
      setChatStatus('Assistant did not run; your message was restored. ' +
        'The deterministic scanner above still works.');
    }).finally(function () {
      busy = false;
      updateSendEnabled();
      input.focus();
    });
  }

  var toggleKeyBtn = $('ai-toggle-key');
  if (toggleKeyBtn) {
    toggleKeyBtn.addEventListener('click', function () {
      var field = $('ai-key');
      var showing = field.type === 'text';
      field.type = showing ? 'password' : 'text';
      toggleKeyBtn.textContent = showing ? 'Show' : 'Hide';
      toggleKeyBtn.setAttribute('aria-pressed', showing ? 'false' : 'true');
    });
  }
  var chatClearBtn = $('chat-clear');
  if (chatClearBtn) {
    chatClearBtn.addEventListener('click', function () {
      if (busy) return;
      history = [];
      var log = $('chat-log');
      log.textContent = '';
      addMessage('assistant', INITIAL_GREETING);
      setChatStatus('Conversation cleared.');
    });
  }
  $('chat-input').addEventListener('input', updateChatCount);
  $('chat-send').addEventListener('click', send);
  $('chat-input').addEventListener('keydown', function (event) {
    if (event.isComposing || event.keyCode === 229) return; // IME composition
    if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault();
      send();
    }
  });

  // Disable Send up front on http(s) until the published load settles.
  if (location.protocol === 'http:' || location.protocol === 'https:') {
    $('chat-send').disabled = true;
  }
  updateChatCount();
  loadSettings();
  loadPublished();
})();
