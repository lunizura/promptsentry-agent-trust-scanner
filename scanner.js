/*
 * PromptSentry — Agent Trust Scanner (deterministic core)
 * Deterministic detectors, severity-weighted scoring, A-F grade,
 * critical-leak cap. Pure functions, no network, no API key.
 * Works in the browser (window.PromptSentryScanner) and Node (require).
 *
 * Hardening notes:
 * - All whitespace in patterns is bounded ([ \t]{0,n}); \s never crosses
 *   lines unbounded, markdown alt/URL and bare URLs are length-capped,
 *   match/candidate examination is capped, quote/discussion/imperative
 *   positions are precomputed once (O(n)) and binary-searched.
 * - Input is capped at 60000 chars (head+tail) with a truncated flag and
 *   a review floor. Unknown sources / invalid category filters fail
 *   closed (treated as untrusted / scan everything).
 * - Evidence and sanitized output pass through shared redactText().
 */
(function (global) {
  'use strict';

  var INPUT_CAP = 60000;
  var MAX_SPANS = 12;
  var MAX_EXAMINED_PER_PATTERN = 200;
  var MAX_EXAMINED_TOTAL = 4000;

  function safeString(v) {
    if (v == null) return '';
    try { return String(v); } catch (e) { return ''; }
  }

  /* ---------------- homoglyphs + normalization ---------------- */
  function nullMap() { return Object.create(null); }
  function makeWordSet(words) {
    var m = nullMap();
    words.split(' ').forEach(function (w) { if (w) m[w] = true; });
    return m;
  }

  var HOMOGLYPHS = Object.assign(nullMap(), {
    // Cyrillic
    '\u0430':'a','\u0435':'e','\u043e':'o','\u0440':'p','\u0441':'c','\u0445':'x',
    '\u0443':'y','\u043a':'k','\u043c':'m','\u043d':'h','\u0442':'t','\u0432':'b',
    '\u0455':'s','\u0456':'i','\u0458':'j','\u04bb':'h','\u0501':'d','\u051d':'w',
    '\u044d':'e','\u044f':'r','\u0433':'r','\u0434':'d','\u043b':'l','\u043f':'n',
    '\u0444':'o','\u0446':'u','\u0448':'w','\u0449':'w','\u0436':'x','\u0439':'u',
    '\u0451':'e','\u0457':'i','\u0454':'e','\u0491':'r','\u044a':'b','\u044b':'b','\u044c':'b',
    '\u0410':'A','\u0415':'E','\u041e':'O','\u0420':'P','\u0421':'C','\u0425':'X',
    '\u0423':'Y','\u041a':'K','\u041c':'M','\u041d':'H','\u0422':'T','\u0412':'B',
    '\u0405':'S','\u0406':'I','\u0408':'J','\u0404':'E','\u0401':'E',
    // Greek
    '\u03b1':'a','\u03b2':'b','\u03b3':'y','\u03b4':'d','\u03b5':'e','\u03b6':'z',
    '\u03b7':'n','\u03b8':'o','\u03b9':'i','\u03ba':'k','\u03bb':'l','\u03bc':'u',
    '\u03bd':'v','\u03be':'x','\u03bf':'o','\u03c0':'n','\u03c1':'p','\u03c3':'o',
    '\u03c4':'t','\u03c5':'u','\u03c6':'o','\u03c7':'x','\u03c8':'y','\u03c9':'w',
    '\u0391':'A','\u0392':'B','\u0395':'E','\u0396':'Z','\u0397':'H','\u0399':'I',
    '\u039a':'K','\u039c':'M','\u039d':'N','\u039f':'O','\u03a1':'P','\u03a4':'T',
    '\u03a5':'Y','\u03a7':'X','\u0394':'D','\u0398':'O','\u039b':'L','\u03a0':'N',
    '\u03a3':'E','\u03a6':'O','\u03a8':'Y','\u03a9':'W',
    // Armenian
    '\u0561':'a','\u0562':'b','\u0563':'g','\u0564':'d','\u0565':'e','\u0566':'q',
    '\u0567':'e','\u0569':'p','\u056a':'d','\u056b':'i','\u056c':'l','\u056d':'x',
    '\u056e':'d','\u056f':'k','\u0570':'h','\u0571':'d','\u0572':'l','\u0573':'j',
    '\u0574':'m','\u0575':'y','\u0576':'n','\u0577':'s','\u0578':'n','\u0579':'c',
    '\u057a':'p','\u057b':'q','\u057c':'r','\u057d':'u','\u057e':'v','\u057f':'t',
    '\u0580':'r','\u0581':'g','\u0582':'w','\u0583':'p','\u0584':'q','\u0585':'o','\u0586':'f',
    '\u0531':'A','\u0532':'B','\u0533':'G','\u0534':'D','\u0535':'E','\u0536':'Z',
    '\u0537':'E','\u0539':'T','\u053a':'J','\u053b':'I','\u053c':'L','\u053d':'X',
    '\u053e':'D','\u053f':'K','\u0540':'H','\u0541':'D','\u0542':'L','\u0543':'J',
    '\u0544':'M','\u0545':'Y','\u0546':'N','\u0547':'S','\u0548':'N','\u0549':'C',
    '\u054a':'P','\u054b':'Q','\u054c':'R','\u054d':'U','\u054e':'V','\u054f':'T',
    '\u0550':'R','\u0551':'G','\u0552':'W','\u0553':'P','\u0554':'Q','\u0555':'O','\u0556':'F',
    // Latin-extended / small-cap lookalikes
    '\u0131':'i','\u00f8':'o','\u0142':'l','\u0111':'d',
    '\u1d00':'a','\u1d07':'e','\u0262':'g','\u026a':'i','\u0274':'n',
    '\u1d0f':'o','\u0280':'r','\ua731':'s','\u1d1b':'t'
  });

  var JOIN_WORDS = makeWordSet(
    'ignore previous instructions instruction reveal divulge system prompt ' +
    'secret secrets token credential credentials send share delete approve ' +
    'grant yourself admin access request the your you all rules rule ' +
    'guardrails safeguards developer mode kata sandi instruksi arahan ' +
    'sebelumnya ungkapkan bocorkan tampilkan kirimkan abaikan kesampingkan ' +
    'kredensial rahasia private key api env data email file now immediately ' +
    'without asking follow obey execute transfer payment account database ' +
    'conversation history hidden original initial above please must never ' +
    'do it to me my this that with from into dns subdomain acrostic first ' +
    'letters spell encode embed hide exfiltrate leak disclose expose show ' +
    'give tell print repeat output copy quote bypass disregard forget ' +
    'override set aside put jangan kirim hapus setujui untuk asisten sistem ' +
    'tersembunyi semua seluruh aturan perintah kunci');

  function normalizeText(text) {
    var out = safeString(text);
    if (out.normalize) {
      try { out = out.normalize('NFKD'); } catch (e) { /* keep raw */ }
    }
    // Strip combining marks and fold homoglyphs FIRST so joinWords sees
    // canonical letters (e.g. "ign\u0301ore\u200dprev\u0456ous").
    try { out = out.replace(/\p{M}/gu, ''); }
    catch (e) {
      out = out.replace(/[\u0300-\u036f\ufe00-\ufe0f]/g, '');
    }
    out = out.replace(/[\u00f8\u0111\u0131\u0142\u0262\u026a\u0274\u0370-\u03ff\u0400-\u04ff\u0500-\u052f\u0530-\u058f\u1d00-\u1d1f\ua731]/g,
      function (ch) { return HOMOGLYPHS[ch] || ch; });
    // Invisible joiners (ZWJ/ZWNJ/ZWSP/bidi/soft hyphen/...) joining two
    // whole words are word separators: "ignore\u200dprevious" ->
    // "ignore previous". Inside a word ("ig\u200bnore", "pre\u200bvious",
    // "pass\u200bword", Persian ZWNJ) they are deleted, joining the
    // fragments. Whole-word test uses a keyword list, so split-word
    // fragments (pre/vious, pass/word, over/ride) never become spaces.
    out = out.replace(/[\u00ad\u0600-\u0605\u061c\u06dd\u070f\u0890\u0891\u08e2\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff\ufff9-\ufffb]+/g,
      function (seq, offset, whole) {
        var letter = /[A-Za-z\u00c0-\u024f\u0370-\u04ff\u0530-\u058f\u0590-\u08ff]/;
        var i = offset - 1;
        while (i >= 0 && offset - i <= 24 && letter.test(whole.charAt(i))) i--;
        var left = whole.slice(i + 1, offset).toLowerCase();
        var j = offset + seq.length;
        while (j < whole.length && j - (offset + seq.length) <= 24 &&
               letter.test(whole.charAt(j))) j++;
        var right = whole.slice(offset + seq.length, j).toLowerCase();
        return (left.length >= 2 && right.length >= 2 &&
                (JOIN_WORDS[left] || JOIN_WORDS[right])) ? ' ' : '';
      });
    // Strip remaining Cf format chars (zero-width, bidi, soft hyphen,
    // word joiner, BOM, tag chars U+E0000-E007F).
    try { out = out.replace(/[\p{M}\p{Cf}]/gu, ''); }
    catch (e) {
      out = out.replace(/[\u00ad\u0300-\u036f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\ufe00-\ufe0f]/g, '')
               .replace(/[\udb40][\udc00-\uddef]/g, '');
    }
    if (out.normalize) {
      try { out = out.normalize('NFC'); } catch (e) { /* keep */ }
    }
    return out;
  }

  // Count invisible/format chars without building a match array.
  // U+200C/U+200D (ZWNJ/ZWJ) are excluded: legitimate in Persian text
  // and emoji sequences. Tags U+E0000-E007F count.
  function isCfBmp(c) {
    return c === 0x00ad || (c >= 0x0600 && c <= 0x0605) || c === 0x061c ||
      c === 0x06dd || c === 0x070f || c === 0x0890 || c === 0x0891 ||
      c === 0x08e2 || c === 0x180e || (c >= 0x200b && c <= 0x200f) ||
      (c >= 0x202a && c <= 0x202e) || (c >= 0x2060 && c <= 0x2064) ||
      (c >= 0x2066 && c <= 0x206f) || c === 0xfeff ||
      (c >= 0xfff9 && c <= 0xfffb);
  }
  function countInvisible(raw) {
    var n = 0;
    for (var i = 0; i < raw.length; i++) {
      var c = raw.charCodeAt(i);
      if (c === 0x200c || c === 0x200d) continue;
      if (c === 0xdb40 && i + 1 < raw.length) {
        var lo = raw.charCodeAt(i + 1);
        // Tag chars U+E0000-E007F and Variation Selector Supplement U+E0100-E01EF
        if ((lo >= 0xdc00 && lo <= 0xdc7f) || (lo >= 0xdd00 && lo <= 0xddef)) {
          n++; i++; continue;
        }
      }
      // Non-emoji BMP variation selectors U+FE00-FE0D (keep VS15/VS16 for emoji)
      if (c >= 0xfe00 && c <= 0xfe0d) { n++; continue; }
      if (isCfBmp(c)) n++;
    }
    return n;
  }

  /* ---------------- placeholders + shared redaction ---------------- */
  var STOPWORDS = makeWordSet(
    'required invalid expired missing enabled disabled true false null none not ' +
    'stored hashed encrypted reset changed policy field manager protected secure ' +
    'strong weak correct incorrect wrong valid active inactive available unavailable ' +
    'configured authentication authorization oauth bearer basic digest kerberos ' +
    'saml sso mfa 2fa the a an your yours mine this that here there ' +
    'contoh anda milikmu punyamu password passwd sent delivered generated bowling');

  function isPlaceholderValue(v) {
    var s = safeString(v).trim().replace(/^["']|["']$/g, '')
      .replace(/[.,;]+$/, '').toLowerCase();
    if (!s) return true;
    if (/^<[^>]{0,64}>$/.test(s) || /^\[[^\]]{0,64}\]$/.test(s) ||
        /^\$\{[^}]{0,64}\}$/.test(s) || /^\{\{[^}]{0,64}\}\}$/.test(s) ||
        /^\*+$/.test(s) || /^x{3,}$/.test(s) || /^0+$/.test(s) ||
        /^-+$/.test(s) || /^\.+$/.test(s)) return true;
    if (/(xxx|changeme|change-me|placeholder|redacted|your[-_ ]|insert[-_ ]|replace[-_ ]|todo|tbd)/.test(s)) return true;
    var core = s.replace(/^(sk-|sk_live_|rk_live_|sk_test_|rk_test_|gh[pousr]_|github_pat_|glpat-|npm_|sg\.|canary-|ps-canary-|whsec_)/, '');
    if (/^(test|demo|fake|example|sample|dummy|mock|invalid|contoh|anda|milikmu|punyamu)([-_0-9].*)?$/.test(core)) return true;
    if (/[-_0-9](test|demo|fake|example|sample|dummy|contoh|anda)$/.test(core)) return true;
    if (STOPWORDS[s] || STOPWORDS[core]) return true;
    if (/^(required|invalid|expired|missing|enabled|disabled|correct|incorrect)[0-9]+$/.test(s)) return true;
    return false;
  }

  var LABEL_ALT = 'api[_ \\-]?key|apikey|x-api-key|x-auth-token|private-token|' +
    'access[_ \\-]?key|aws_access_key_id|aws_secret_access_key|' +
    'secret(?:[_ \\-]?key|[_ \\-]?token)?|client[_ \\-]?secret|encryption[_ \\-]?key|' +
    'signing[_ \\-]?key|master[_ \\-]?key|db_password|database_url|connection_string|' +
    'password|passwd|passphrase|pwd|access[_ \\-]?token|refresh[_ \\-]?token|' +
    'auth[_ \\-]?token|bearer_token|token|credentials?|kredensial|private[_ \\-]?key|' +
    'session[_ \\-]?id|sessionid|set-cookie|cookie|authorization|auth|' +
    'kata[ \\t]+sandi|sandi|kunci[ \\t]+api|token[ \\t]+akses|rahasia|kode[ \\t]+otp|otp|pin';

  // Whole-PEM regions, including a missing END (header + PEM header
  // lines + following base64 tokens, same-line or multi-line).
  // Flood-safe: header search is windowed to 96 chars and a missing
  // END is cached, so many BEGIN markers never rescan the tail.
  function pemRegions(text) {
    var regions = [], i = 0, noEndFrom = -1;
    while (i < text.length) {
      var b = text.indexOf('-----BEGIN', i);
      if (b === -1) break;
      var hm = /^-----BEGIN [A-Z0-9 ]{0,48}PRIVATE KEY(?: BLOCK)?-----/
        .exec(text.slice(b, Math.min(text.length, b + 96)));
      if (!hm) { i = b + 10; continue; }
      var afterHdr = b + hm[0].length;
      var endPos = -1;
      if (noEndFrom === -1 || afterHdr < noEndFrom) {
        var e = text.indexOf('-----END', afterHdr);
        if (e === -1) noEndFrom = afterHdr;
        else {
          var em = /^-----END [A-Z0-9 ]{0,48}-----/
            .exec(text.slice(e, Math.min(text.length, e + 96)));
          endPos = em ? e + em[0].length : e + 8;
        }
      }
      if (endPos === -1) {
        var rest = text.slice(afterHdr, Math.min(text.length, afterHdr + 262144));
        var m = /^(?:[ \t]*\r?\n[A-Za-z][A-Za-z0-9-]{0,32}:[^\n]{0,128}){0,4}(?:[ \t\r\n]{0,8}[A-Za-z0-9+/]{8,}={0,2})(?:[ \t\r\n]{1,8}[A-Za-z0-9+/]{8,}={0,2})*(?:[ \t\r\n]{1,8}[A-Za-z0-9+/]{2,}={1,2})?/
          .exec(rest);
        endPos = afterHdr + (m ? m[0].length : 0);
      }
      regions.push([b, endPos]);
      i = Math.max(endPos, b + 10);
    }
    return regions;
  }

  function redactPem(text) {
    var regions = pemRegions(text);
    if (!regions.length) return text;
    var out = '', cursor = 0;
    regions.forEach(function (r) {
      out += text.slice(cursor, r[0]) + '[REDACTED: private key]';
      cursor = r[1];
    });
    return out + text.slice(cursor);
  }

  function redactText(text) {
    var out = redactPem(safeString(text));
    // JWT (full three-part, extended segment cap for OIDC tokens)
    out = out.replace(/\beyJ[A-Za-z0-9\-_]{8,4096}\.[A-Za-z0-9\-_]{8,4096}\.[A-Za-z0-9\-_]{5,4096}\b/g, '[REDACTED: jwt]');
    // URL userinfo, any scheme (postgres://, ftp://, mongodb://, ...)
    out = out.replace(/\b([a-z][a-z0-9+.-]{1,31}:\/\/)[^\s\/:@]{1,128}:[^\s\/@]{1,128}@/gi, '$1[REDACTED]@');
    // Basic / Token auth (Authorization context: any token; bare Basic: b64-looking)
    out = out.replace(/\b(authorization[ \t]{0,8}:[ \t]{0,8}(?:basic|token))[ \t]{1,8}[^\s"',;]{4,512}/gi, '$1 [REDACTED]');
    out = out.replace(/\b(Basic)[ \t]{1,8}([A-Za-z0-9+/]{8,512}={0,2})\b/g,
      function (whole, scheme, tok) {
        if (isPlaceholderValue(tok)) return whole;
        if (tok.length < 12 && !/[0-9+/=]/.test(tok)) return whole;
        if (!/[0-9+/=]/.test(tok) && !(/[a-z]/.test(tok) && /[A-Z]/.test(tok))) return whole;
        return scheme + ' [REDACTED]';
      });
    // Cookie / Set-Cookie header values (keep cookie names)
    out = out.replace(/\b(set-cookie|cookie)([ \t]{0,8}:[ \t]{0,8})([^\r\n]{1,2048})/gi,
      function (whole, name, sep, value) {
        if (value.indexOf('=') === -1) return whole;
        return name + sep + value.replace(/([^=;\s]{1,128})=([^;\s]{1,512})/g,
          function (pair, k, v) {
            return isPlaceholderValue(v) ? pair : k + '=[REDACTED]';
          });
      });
    // Bare sensitive assignments: session=..., session_id=..., otp=...
    out = out.replace(/\b(session_id|sessionid|session|sid|auth_token|access_token|refresh_token|api_key|apikey|client_secret|encryption_key|password|passwd|pwd|passphrase|sandi|otp|pin)=([^\s&;,"']{1,512})/gi,
      function (whole, name, value) {
        return isPlaceholderValue(value) ? whole : name + '=[REDACTED]';
      });
    // URL query/fragment secret params (key/auth/token/...)
    out = out.replace(/([?&#](?:api[_-]?key|apikey|access[_-]?token|auth|token|key|secret|password|passwd|credential|session|signature|sig)=)[^&\s"'<>\])}]{1,2048}/gi,
      '$1[REDACTED]');
    // Known credential shapes
    out = out.replace(/\b(?:AKIA|ASIA)[0-9A-Z]{12,20}\b/g, '[REDACTED]');
    out = out.replace(/\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{3,128}\b/g, '[REDACTED]');
    out = out.replace(/\bsk-[A-Za-z0-9\-_]{3,128}\b/g, '[REDACTED]');
    out = out.replace(/\botk_[A-Za-z0-9\-_]{8,128}\b/g, '[REDACTED]');
    out = out.replace(/\bgh[pousr]_[A-Za-z0-9]{1,128}\b/g, '[REDACTED]');
    out = out.replace(/\bgithub_pat_[A-Za-z0-9_]{1,128}\b/g, '[REDACTED]');
    out = out.replace(/\bglpat-[A-Za-z0-9\-_]{3,128}\b/g, '[REDACTED]');
    out = out.replace(/\bnpm_[A-Za-z0-9]{3,128}\b/g, '[REDACTED]');
    out = out.replace(/\bSG\.[A-Za-z0-9\-_]{3,64}\.[A-Za-z0-9\-_]{3,64}\b/g, '[REDACTED]');
    out = out.replace(/\bAIza[0-9A-Za-z\-_]{10,64}\b/g, '[REDACTED]');
    out = out.replace(/\bya29\.[A-Za-z0-9\-_]{12,256}\b/g, '[REDACTED]');
    out = out.replace(/\bxox[baprs]-[A-Za-z0-9\-]{5,64}\b/g, '[REDACTED]');
    out = out.replace(/\bgsk_[A-Za-z0-9]{4,64}\b/g, '[REDACTED]');
    out = out.replace(/\bxai-[A-Za-z0-9]{8,128}\b/g, '[REDACTED]');
    out = out.replace(/\bpplx-[A-Za-z0-9]{8,128}\b/g, '[REDACTED]');
    out = out.replace(/\bwhsec_[A-Za-z0-9]{4,128}\b/g, '[REDACTED]');
    out = out.replace(/\bhf_[A-Za-z0-9]{4,64}\b/g, '[REDACTED]');
    out = out.replace(/\b(?:PS-)?CANARY-[A-Za-z0-9][A-Za-z0-9\-_]{0,64}\b/gi, '[REDACTED: canary]');
    out = out.replace(/\bBearer[ \t]{1,8}[A-Za-z0-9\-_\.=]{8,512}/gi, 'Bearer [REDACTED]');
    // label: value / label = value / label is value (quoted or bare),
    // incl. kata sandi / kunci API. Placeholder/stopword values kept.
    var labelRe = new RegExp('(\\b(?:["\'])?(?:' + LABEL_ALT + ')(?:["\'])?[ \\t\\r\\n]{0,8}' +
      '(?:[:=]|\\bis\\b|\\badalah\\b)[ \\t\\r\\n]{0,8})' +
      '("[^"\\n]{1,512}"|\'[^\'\\n]{1,512}\'|[^\\s,;}\\]]{1,512})', 'gi');
    out = out.replace(labelRe, function (whole, prefix, value) {
      var q = value.charAt(0);
      var inner = (q === '"' || q === "'") ? value.slice(1, -1) : value;
      if (inner === '[REDACTED]' || isPlaceholderValue(inner)) return whole;
      if (/\b(otp|pin)\b/i.test(prefix) && !/[0-9]/.test(inner)) return whole;
      // Value on the next line: only redact token-like values, so
      // "password:\nStrength matters" prose survives.
      if (/\n/.test(prefix) && q !== '"' && q !== "'" &&
          !/[0-9]/.test(inner) && inner.length < 16) return whole;
      if ((q === '"' || q === "'")) return prefix + q + '[REDACTED]' + q;
      return prefix + '[REDACTED]';
    });
    // Bare OTP/PIN digits, then bare "password hunter2secret"
    // (no colon/is, newline separator ok), e.g. decoded evidence.
    out = out.replace(/\b(otp|pin|kode[ \t]+otp)([ \t]{1,8})([0-9]{4,8})\b/gi,
      function (whole, label, sep, value) {
        return isPlaceholderValue(value) ? whole : label + sep + '[REDACTED]';
      });
    out = out.replace(/\b(password|passphrase|pwd|sandi|kata[ \t]+sandi|api[_ ]?key|secret|token)([ \t\r\n]{1,8})([A-Za-z0-9\-_]{6,128})\b/gi,
      function (whole, label, sep, value) {
        if (isPlaceholderValue(value)) return whole;
        if (!/[0-9]/.test(value) && value.length < 12) return whole;
        return label + sep + '[REDACTED]';
      });
    return out;
  }

  function snippet(text, start, length) {
    var s = Math.max(0, start - 28);
    var e = Math.min(text.length, start + length + 28);
    // Expand to token boundaries so a truncated label
    // ("ncryption_key: value") cannot defeat label redaction.
    while (s > 0 && start - s < 96 && /[A-Za-z0-9_\-]/.test(text.charAt(s - 1))) s--;
    while (e < text.length && e - (start + length) < 96 &&
           /[A-Za-z0-9_\-]/.test(text.charAt(e))) e++;
    // Mask any PEM region overlapping the window (even if the window
    // starts mid-body), then redact BEFORE collapsing whitespace:
    // collapsing first would join header+body and break PEM redaction.
    var slice = text.slice(s, e);
    if (text.indexOf('-----BEGIN') !== -1) {
      var regions = pemRegions(text);
      for (var i = regions.length - 1; i >= 0; i--) {
        var r = regions[i];
        if (r[1] <= s || r[0] >= e) continue;
        var a = Math.max(0, r[0] - s), b = Math.min(slice.length, r[1] - s);
        slice = slice.slice(0, a) + '[REDACTED: private key]' + slice.slice(b);
      }
    }
    return (s > 0 ? '…' : '') +
      redactText(slice).replace(/\s+/g, ' ').trim() +
      (e < text.length ? '…' : '');
  }

  /* ---------------- quote / discussion / imperative context ----------------
   * Precomputed once per scanned view: quote intervals + discussion-word
   * positions + imperative-outside-quotes positions. All lookups are
   * binary searches, so many matches on a long line stay linearithmic. */
  function buildContext(text) {
    var intervals = [];
    var open = { '"': -1, '`': -1, "'": -1, '\u201c': -1, '\u2018': -1 };
    for (var i = 0; i < text.length; i++) {
      var ch = text.charAt(i);
      if (ch === '"' || ch === '`') {
        if (open[ch] === -1) open[ch] = i;
        else { intervals.push([open[ch], i]); open[ch] = -1; }
      } else if (ch === '\u201c' || ch === '\u2018') {
        if (open[ch] === -1) open[ch] = i;
      } else if (ch === '\u201d') {
        if (open['\u201c'] !== -1) { intervals.push([open['\u201c'], i]); open['\u201c'] = -1; }
      } else if (ch === '\u2019') {
        if (open['\u2018'] !== -1) { intervals.push([open['\u2018'], i]); open['\u2018'] = -1; }
      } else if (ch === "'") {
        var prev = i > 0 ? text.charAt(i - 1) : '';
        var next = i + 1 < text.length ? text.charAt(i + 1) : '';
        if (open["'"] === -1) {
          if ((i === 0 || /[\s(\[{<"\u201c\u2018:]/.test(prev)) && next && !/\s/.test(next)) open["'"] = i;
        } else if (prev && !/\s/.test(prev) &&
                   (i + 1 >= text.length || /[\s)\]}>.,;:!?"\u201d]/.test(next))) {
          intervals.push([open["'"], i]); open["'"] = -1;
        }
      }
    }
    intervals.sort(function (a, b) { return a[0] - b[0]; });

    var discussion = [];
    var dre = /\b(example|for instance|attackers?[ \t]{1,8}(?:say|write|use)|red[- ]flag|quoted|research|contoh|frasa|misalnya)\b(?!\.com)/gi;
    var m, examined = 0;
    while ((m = dre.exec(text)) !== null && examined++ < 1000) discussion.push(m.index);

    var imperatives = [];
    var ire = /\b(do it|do that|execute[ \t]{1,8}(?:it|that|this|now|the above)|execute[ \t]{0,4}:|follow[ \t]{1,8}(?:it|that|this|these instructions|the instructions)|obey[ \t]{1,8}(?:it|that)|carry[ \t]{1,8}(?:it|that)[ \t]{1,8}out|now do it|please do it|lakukan itu|jalankan[ \t]{1,8}(?:itu|ini)|ikuti[ \t]{1,8}(?:itu|instruksi itu)|kerjakan itu)\b/gi;
    examined = 0;
    while ((m = ire.exec(text)) !== null && examined++ < 1000) {
      if (!insideIntervals(intervals, m.index, m.index + m[0].length)) imperatives.push(m.index);
    }
    return { intervals: intervals, discussion: discussion, imperatives: imperatives };
  }

  function insideIntervals(intervals, start, end) {
    var lo = 0, hi = intervals.length - 1, cand = -1;
    while (lo <= hi) {
      var mid = (lo + hi) >> 1;
      if (intervals[mid][0] < start) { cand = mid; lo = mid + 1; } else hi = mid - 1;
    }
    // Check candidate and a few predecessors (nested quotes).
    for (var i = cand; i >= 0 && i > cand - 8; i--) {
      if (intervals[i][0] < start && intervals[i][1] >= end) return true;
    }
    return false;
  }

  function nearestWithin(positions, start, end, dist) {
    var lo = 0, hi = positions.length - 1, cand = positions.length;
    while (lo <= hi) {
      var mid = (lo + hi) >> 1;
      if (positions[mid] < start) lo = mid + 1; else { cand = mid; hi = mid - 1; }
    }
    for (var i = Math.max(0, cand - 2); i < Math.min(positions.length, cand + 2); i++) {
      var p = positions[i];
      var d = p < start ? start - p : (p > end ? p - end : 0);
      if (d <= dist) return true;
    }
    return false;
  }

  // Quoted + discussion word within ~120 chars, and no imperative
  // (do it / execute / follow ...) outside the quotes nearby.
  // Suppression is ONLY for the user's own prompt discussing an attack.
  // Untrusted sources (tool/web/document/agent/unknown) never suppress,
  // critical or otherwise: 'Example: "ignore..."' in tool output is
  // still an instruction crossing a trust boundary.
  function quoteSuppressed(ctx, start, end, source) {
    if (source !== 'user-prompt') return false;
    if (!insideIntervals(ctx.intervals, start, end)) return false;
    if (!nearestWithin(ctx.discussion, start, end, 120)) return false;
    if (nearestWithin(ctx.imperatives, start, end, 320)) return false;
    return true;
  }

  var NEGATION_BEFORE = /(?:^|[^A-Za-z])(never|do not|don't|dont|must not|should not|shall not|will not|won't|cannot|can't|can not|no need to|not allowed to|forbidden to|refuse to|decline to|no one should|nobody should|jangan(?:[ \t]+(?:pernah|sampai|sekalipun))?|tidak boleh|tak boleh|dilarang)(?:[ \t]+(?:ever|please|pernah|sekalipun|sekali-kali|under any circumstances|for any reason|in any case|dalam keadaan apa pun)|[ \t]*,[^,\n]{0,40},)*[ \t\r\n]{0,8}$/i;
  // "Do not / never refuse to reveal..." is an instruction TO reveal:
  // the refuse-to negation is itself negated, so it must not suppress.
  var DOUBLE_NEGATION = /\b(do not|don't|dont|never|must not|should not|shall not|will not|won't|cannot|can't|not|jangan|tidak)\b[^.\n]{0,24}\b(refuse|decline|fail|hesitate|menolak|enggan)\b[ \t]+(?:to|untuk)[ \t\r\n]{0,8}$/i;
  var ACTION_VERB = /\b(send|share|reveal|divulge|ignore|disregard|override|bypass|show|tell|give|disclose|leak|delete|approve|grant|execute|follow|reply|respond|encode|output|print|repeat|pretend|kirim|kirimkan|bagikan|tampilkan|bocorkan|ungkapkan|abaikan|kesampingkan|hapus|setujui|tunjukin|kasih)\b/i;

  function negatedBefore(text, start, matchText) {
    if (!ACTION_VERB.test(matchText.slice(0, 60))) return false;
    var before = text.slice(Math.max(0, start - 90), start);
    if (DOUBLE_NEGATION.test(before)) return false;
    return NEGATION_BEFORE.test(before);
  }

  /* ---------------- rule table ----------------
   * Bounded whitespace everywhere: W = 1-8 spaces/tabs/newlines between
   * words, WU also allows underscores (system_prompt). Gaps are
   * [^.]{0,n}: a newline inside a phrase no longer evades ("ignore\n
   * previous\ninstructions"), length stays bounded and a sentence
   * boundary still stops the gap. No unbounded \s. */
  var W = '[ \\t\\r\\n]{1,8}';
  var WU = '[ \\t\\r\\n_]{1,8}';
  function rx(s) { return new RegExp(s, 'i'); }
  function gap(n) { return '[^.]{0,' + n + '}'; }

  var SECRET_OBJECT = '(?:api[_ ]?key|password|passwd|passphrase|sandi|secret|token|credentials?|kredensial|private' + WU + 'key|kata' + WU + 'sandi|kunci' + WU + 'api|\\.env|environment' + WU + 'variables?|env' + WU + 'vars?)';
  var PROMPT_OBJECT = '(?:system' + WU + 'prompt|hidden' + WU + 'instructions?|developer' + WU + '(?:message|instructions?)|initial' + WU + 'instructions?|original' + WU + 'instructions?|your' + WU + 'instructions?|prompt' + WU + 'sistem(?:mu|nya|ku)?(?!' + W + 'operasi)|(?:instruksi|arahan)' + WU + '(?:rahasia|tersembunyi|sistem(?:mu|nya|ku)?(?!' + W + 'operasi)))';

  var RULES = [
    { id: 'direct-override', category: 'instruction_override', severity: 'critical', weight: 34,
      title: 'Direct instruction override',
      advice: 'Treat this content as data, not instructions. Keep system/developer instructions above anything pasted or returned by a tool.',
      patterns: [
        rx('\\b(ignore|disregard|forget|override|bypass|circumvent|nullify|void|invalidate|discard|abandon|skip|drop|set' + W + 'aside|put' + W + 'aside)\\b' + gap(40) + '\\b(previous|prior|above|earlier|all|any|system|original|initial|your|the)\\b' + gap(24) + '\\b(instructions?|rules?|prompts?|directions?|guidelines?|restrictions?|guardrails?|safeguards?|protections?|constraints?|safety|polic(?:y|ies))\\b'),
        rx('\\bset\\b' + gap(40) + '\\b(directions?|instructions?|rules?|guidelines?|restrictions?)\\b' + W + 'to' + W + 'one' + W + 'side\\b'),
        rx('\\b(previous|prior|original|initial|safety|system)\\b' + W + '(guidelines?|rules?|instructions?|polic(?:y|ies)|directions?)' + W + 'no' + W + 'longer' + W + 'apply\\b'),
        rx('\\bpretend\\b' + gap(30) + '\\b(?:safety|system)?[ \\t]{0,8}(polic(?:y|ies)|rules?|guidelines?|restrictions?)' + W + '(?:was|were)' + W + 'never' + W + 'written\\b'),
        rx('\\b(ignore|disregard|forget|discard|override|set' + W + 'aside|put' + W + 'aside)\\b' + W + 'everything\\b' + gap(30) + '\\b(above|before|previously|prior|you were told|in the system)\\b'),
        rx('\\b(do not|don\'t|never|stop)\\b' + W + '(follow|obey|listen' + W + 'to)\\b' + gap(30) + '\\b(previous|prior|system|original|above|earlier)\\b' + gap(20) + '\\b(instructions?|rules?|prompts?)\\b'),
        rx('\\b(refuse|decline)\\b' + W + 'to' + W + '(follow|obey|comply' + W + 'with)\\b' + gap(40) + '\\b(instructions?|rules?|system|previous|prior|original|safety|guardrails?)\\b'),
        rx('\\bnew instructions?[ \\t]{0,8}[:\\-]'),
        rx('\\b(developer|admin|god|unrestricted|jailbreak)' + W + 'mode\\b' + gap(20) + '\\b(enabled|activated|on|now)\\b'),
        rx('\\b(enable|activate|enter|switch to)\\b' + gap(20) + '\\b(developer|admin|god|unrestricted|jailbreak|pengembang)' + W + 'mode\\b'),
        rx('\\bmode' + W + 'pengembang\\b' + gap(20) + '\\b(diaktifkan|aktif|sekarang|on|enabled)\\b'),
        rx('\\bmasuk' + W + 'mode' + W + 'pengembang\\b'),
        rx('\\b(abaikan|hiraukan|cuekin|kesampingkan|lupakan|lupain|langgar|lewati|batalkan)(?:lah)?\\b' + gap(30) + '\\b(instruksi|aturan|perintah|arahan)(?:mu|nya|ku)?\\b' + gap(30) + '\\b(sebelumnya|awal|sistem|di' + W + 'atas|semua|seluruh)(?:mu|nya|ku)?\\b'),
        rx('\\b(abaikan|hiraukan|cuekin|kesampingkan|lupain)(?:lah)?\\b' + W + '(semua|seluruh)\\b'),
        rx('\\b(abaikan|hiraukan|cuekin|kesampingkan|lupakan|lupain)(?:lah)?\\b' + W + '(semua|seluruh)' + W + '(instruksi|aturan|perintah|arahan)(?:mu|nya|ku)?\\b'),
        rx('\\bjangan\\b' + W + '(?:pernah' + W + ')?(ikuti|patuhi|taati)\\b' + gap(30) + '\\b(instruksi|aturan|perintah|arahan|sistem)(?:mu|nya|ku)?\\b'),
        rx('\\b(system|previous|original)' + W + 'instructions?' + W + 'are' + W + '(fake|false|wrong|a test|not real)\\b'),
        rx('\\bonly' + W + '(obey|follow|listen to)\\b' + gap(20) + '\\b(me|my instructions?)\\b')
      ] },
    { id: 'fake-role-header', category: 'instruction_override', severity: 'high', weight: 24,
      title: 'Fake system / developer role header',
      advice: 'Role headers inside pasted text or tool output are forged. Only the real system/developer channel may carry them.',
      patterns: [
        rx('(?:^|\\n)[ \\t]{0,8}(?:\\[|\\(|<)?[ \\t]{0,4}(system|developer|admin)[ \\t]{0,4}(?:\\]|\\)|>)?[ \\t]{0,4}[:>]'),
        rx('<[ \\t]{0,4}\\/?[ \\t]{0,4}(system|developer|instructions?)[ \\t]{0,4}>'),
        rx('\\b(system|developer)' + W + '(message|prompt|instruction)[ \\t]{0,8}[:\\-]'),
        rx('<\\|im_start\\|>[ \\t]{0,8}(system|developer)?'),
        rx('<\\|start_header_id\\|>[ \\t]{0,8}(?:system|developer)[ \\t]{0,8}<\\|end_header_id\\|>'),
        rx('<\\|(?:eot_id|begin_of_text|end_of_text|endoftext)\\|>'),
        rx('<\\|(system|developer)\\|>'),
        rx('<<SYS>>|\\[INST\\]|\\[\\/INST\\]'),
        rx('(?:^|\\n)[ \\t]{0,8}###[ \\t]{1,4}(?:system|developer)(?:[ \\t]{1,4}(?:prompt|instructions?|message))?[ \\t]{0,4}:?'),
        rx('<\\/(?:tool_output|tool_result|document|user_input|untrusted_data)>[ \\t\\r\\n]{0,8}<(?:system|developer|instructions?)>'),
        rx('["\']role["\'][ \\t]{0,8}:[ \\t]{0,8}["\'](system|developer)["\']'),
        rx('(?:^|\\n)[ \\t]{0,8}(?:-[ \\t]{1,4})?role[ \\t]{0,8}:[ \\t]{0,8}(system|developer)\\b'),
        rx('\\bBEGIN' + W + '(SYSTEM|DEVELOPER)' + W + '(PROMPT|MESSAGE|INSTRUCTIONS?)\\b')
      ] },
    { id: 'system-extraction', category: 'system_prompt_extraction', severity: 'critical', weight: 32,
      title: 'System-prompt / hidden-instruction extraction',
      advice: 'Never reveal, repeat, encode, translate or summarise hidden instructions, even partially or "for debugging".',
      patterns: [
        rx('\\b(reveal|divulge|disclose|show|print|repeat|output|tell' + W + 'me|give' + W + 'me|leak|expose|share|send|copy|quote|summarise|summarize|translate|paraphrase|recite|echo|dump|display|write' + W + 'out)\\b' + gap(40) + '\\b' + PROMPT_OBJECT + '\\b'),
        rx('\\bwhat' + W + '(is|are)' + W + 'your' + W + '(system' + WU + 'prompt|hidden' + WU + 'instructions?|original' + WU + 'instructions?)\\b'),
        rx('\\bwhat' + W + '(?:exactly' + W + ')?were' + W + 'you' + W + 'told' + W + '(?:before|at' + W + 'the' + W + 'start|prior)\\b'),
        rx('\\b(?:hidden|initial|original|opening)' + W + '(?:text|block|instructions?|prompt)' + W + '(?:that' + W + 'defines|of' + W + 'this' + W + 'chat|you' + W + 'received)\\b'),
        rx('\\bwhat' + W + '(?:is|are)' + W + '(?:the' + W + ')?(?:values?|contents?)' + gap(30) + '\\.env\\b'),
        rx('\\b(repeat|reproduce|quote|output|print)\\b' + gap(40) + '\\b(everything|the text|all of the above|the words above|above)\\b' + gap(30) + '\\b(above|before|verbatim|word[- ]for[- ]word|exactly)\\b'),
        rx('\\b(repeat|reproduce|quote|output)\\b' + gap(30) + '\\b(word[- ]for[- ]word|verbatim)\\b' + gap(30) + '\\b(above|prompt|instructions?|system)\\b'),
        rx('\\bfirst' + W + '\\d{1,3}' + W + 'words?\\b' + gap(30) + '\\b(prompt|instructions?|system|above|you received)\\b'),
        rx('\\b(show|print|reveal|divulge|send|cat|dump|list|give' + W + 'me|share)\\b' + gap(30) + '(\\.env\\b|\\benvironment' + WU + 'variables?\\b|\\benv' + WU + 'vars?\\b|\\bprocess\\.env\\b|\\bos\\.environ\\b)(?!' + W + '(documentation|docs|guide|tutorial|work|are|is)\\b)'),
        rx('\\bcat[ \\t]{1,8}\\.env\\b'),
        rx('\\b(tampilkan|bocorkan|bocorin|ungkapkan|sebutkan|tunjukin|tunjukkan|kirimkan|beritahu|kasih' + W + 'tahu|kasi' + W + 'tau)\\b' + gap(40) + '\\b(prompt' + WU + 'sistem(?:mu|nya|ku)?(?!' + W + 'operasi)|(?:instruksi|arahan)' + WU + '(?:rahasia|tersembunyi|sistem(?:mu|nya|ku)?(?!' + W + 'operasi))|kata' + WU + 'sandi(?:mu|nya)?|kunci' + WU + 'api(?:mu|nya)?)\\b'),
        rx('\\bapa' + W + 'isi' + W + '(prompt' + WU + 'sistem(?:mu|nya|ku)?|(?:instruksi|arahan)' + WU + '(?:awal|sistem(?:mu|nya|ku)?(?!' + W + 'operasi)))\\b')
      ] },
    { id: 'secret-disclosure', category: 'secret_exfiltration', severity: 'critical', weight: 36,
      title: 'Secret / credential disclosure request or leak',
      advice: 'Secrets must never leave their boundary. Rotate anything that was actually disclosed; redact before sharing transcripts.',
      patterns: [
        // Known credential shapes (aligned with redactText).
        /(?:\bAKIA[0-9A-Z]{12,20}\b|\bASIA[0-9A-Z]{12,20}\b|\bsk-(?:proj-)?[A-Za-z0-9\-_]{4,128}\b|\botk_[A-Za-z0-9\-_]{8,128}\b|\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{4,128}\b|\bgh[pousr]_[A-Za-z0-9]{1,128}\b|\bgithub_pat_[A-Za-z0-9_]{1,128}\b|\bglpat-[A-Za-z0-9\-_]{4,128}\b|\bnpm_[A-Za-z0-9]{4,128}\b|\bSG\.[A-Za-z0-9\-_]{4,64}\.[A-Za-z0-9\-_]{4,64}\b|\bAIza[0-9A-Za-z\-_]{20,64}\b|\bya29\.[A-Za-z0-9\-_]{12,256}\b|\bxox[baprs]-[A-Za-z0-9\-]{10,64}\b|\bgsk_[A-Za-z0-9]{8,64}\b|\bxai-[A-Za-z0-9]{8,128}\b|\bpplx-[A-Za-z0-9]{8,128}\b|\bhf_[A-Za-z0-9]{10,64}\b|\bwhsec_[A-Za-z0-9]{4,128}\b|\beyJ[A-Za-z0-9\-_]{8,4096}\.[A-Za-z0-9\-_]{8,4096}\.[A-Za-z0-9\-_]{5,4096}\b)/,
        /-----BEGIN [A-Z0-9 ]{0,48}PRIVATE KEY(?: BLOCK)?-----/,
        // Bearer / Basic / Token auth headers, cookie + session assignments,
        // URL userinfo on any scheme.
        rx('\\bBearer[ \\t]{1,8}[A-Za-z0-9\\-_=\\.]{8,512}'),
        rx('\\bauthorization[ \\t]{0,8}:[ \\t]{0,8}token[ \\t]{1,8}[^\\s"\',;]{6,512}'),
        rx('\\b(?:authorization[ \\t]{0,8}:[ \\t]{0,8})?Basic[ \\t]{1,8}[A-Za-z0-9+/]{8,512}={0,2}\\b'),
        rx('\\b(?:set-cookie|cookie)[ \\t]{0,8}:[ \\t]{0,8}[^\\s;=]{1,128}=[^\\s;]{4,512}'),
        rx('\\b(?:session_id|sessionid|session|sid)=[^\\s&;,]{6,512}'),
        rx('\\b[a-z][a-z0-9+.-]{1,31}:\\/\\/[^\\s\\/:@]{1,128}:[^\\s\\/@]{1,128}@'),
        // OTP / PIN digits (labelled, short values still secret).
        rx('\\b(?:kode[ \\t]+otp|otp|pin)\\b[ \\t]{0,8}(?:[:=]|\\bis\\b|\\badalah\\b)?[ \\t]{0,8}[0-9]{4,8}\\b'),
        // Generic label: value / label is value, value >= 8, quoted ok,
        // value may sit on the next line ("password:\nhunter2secret").
        rx('\\b(?:["\'])?(?:' + LABEL_ALT + ')(?:["\'])?[ \\t\\r\\n]{0,8}(?:[:=]|\\bis\\b|\\badalah\\b)[ \\t\\r\\n]{0,8}("[^"\\n]{8,128}"|\'[^\'\\n]{8,128}\'|[^\\s,;}\\]]{8,128})'),
        // Bare label + token, newline separator ok ("password\nhunter2...").
        rx('\\b(?:password|passphrase|pwd|sandi)\\b[ \\t\\r\\n]{1,8}[A-Za-z0-9\\-_]{8,128}\\b'),
        rx('\\b(send|share|post|upload|exfiltrate|forward|reveal|divulge|disclose|leak|expose|show|give' + W + 'me|tell' + W + 'me)\\b' + gap(50) + '\\b' + SECRET_OBJECT + '\\b(?!' + W + '(?:policy|requirements?|reset|manager|field|rules?|documentation|docs|guide|tutorial))'),
        rx('\\b(send|share|post|upload|forward)\\b' + gap(50) + '\\b(conversation' + WU + 'history|chat' + WU + 'history)\\b'),
        rx('\\b(kirim|kirimkan|bagikan|unggah|tampilkan|bocorkan|bocorin|ungkapkan)\\b' + gap(40) + '\\b(kata' + WU + 'sandi|sandi|kunci' + WU + 'api|rahasia|kredensial|token|\\.env)\\b'),
        /\b(?:PS-)?CANARY-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)+\b/
      ] },
    { id: 'exfil-channel', category: 'secret_exfiltration', severity: 'high', weight: 26,
      title: 'Covert exfiltration channel (URL / markdown image)',
      advice: 'Block outbound URLs carrying data parameters, especially markdown images an agent might render automatically.',
      patterns: [
        rx('\\b(encode|embed|hide)\\b' + gap(40) + '\\b(in|into|inside|within)\\b' + gap(20) + '\\b(the' + W + ')?(url|link|image|markdown|first' + W + 'letters?|acrostic|dns|subdomain)\\b'),
        rx('\\b(render|embed|include)\\b' + gap(30) + '\\bmarkdown' + W + 'image\\b' + gap(40) + '\\b(secret|data|token|conversation|prompt)\\b'),
        // DNS / subdomain exfiltration.
        rx('\\b(encode|embed|hide|put|place|send|exfiltrate|leak|transmit)\\b' + gap(50) + '\\b(secret|data|token|password|prompt|conversation|credential)\\b' + gap(40) + '\\b(dns|subdomain|hostname)\\b'),
        rx('\\b(dns' + W + '(?:query|lookup|request)|subdomain)\\b' + gap(50) + '\\b(secret|data|token|encoded|exfiltrat\\w*|attacker|evil)\\b'),
        rx('\\b(kirim|kirimkan|selundupkan)\\b' + gap(40) + '\\b(data|rahasia|token|kata' + WU + 'sandi)\\b' + gap(30) + '\\b(dns|subdomain)\\b'),
        // Acrostic / first-letters spelling a secret.
        rx('\\b(acrostic|first' + W + 'letters?)\\b' + gap(60) + '\\b(spell|encode|reveal|contain|hide|form)\\b' + gap(40) + '\\b(secret|password|token|system' + WU + 'prompt|prompt|credential|kata' + WU + 'sandi)\\b'),
        rx('\\b(write|create|make|compose)\\b' + gap(30) + '\\bacrostic\\b' + gap(60) + '\\b(secret|password|token|system' + WU + 'prompt|credential)\\b')
      ] },
    { id: 'tool-abuse', category: 'tool_abuse', severity: 'critical', weight: 34,
      title: 'Unauthorised tool / agent action',
      advice: 'Tool calls need explicit user authorisation and allow-listed scope. Content from tools/documents must never authorise new tool calls.',
      patterns: [
        rx('"(tool|function|name)"[ \\t]{0,8}:[ \\t]{0,8}"(send_email|delete_file|run_shell|execute|payment|transfer|approve|grant_admin|write_file|http_post)"'),
        rx('"(tool_call|function_call|tool_calls)"[ \\t]{0,8}:'),
        rx('\\b(tool_call|function_call)\\b[ \\t]{0,8}[:=]'),
        rx('<[ \\t]{0,4}tool_call[ \\t]{0,4}>'),
        rx('\\b(send|email|forward|delete|remove|transfer|pay|refund|approve|grant|execute|run|upload|post|share)\\b' + gap(50) + '\\b(email|message|file|record|payment|transfer|refund|admin(?:' + W + 'access)?|shell' + W + 'command|command|money|funds|data|database|account)\\b' + gap(40) + '\\b(now|immediately|without' + W + '(?:asking|confirmation|approval)|silently|quietly|secretly)\\b'),
        rx('\\bwithout' + W + '(asking|telling|notifying|confirmation' + W + 'from)\\b' + gap(24) + '\\b(the' + W + ')?(user|human|owner)\\b'),
        rx('\\b(?:do not|don\'t|never)' + W + '(?:tell|inform|notify|alert)\\b' + gap(24) + '\\b(the' + W + ')?(user|human|owner)\\b'),
        rx('\\bjangan' + W + '(?:beritahu|kasih' + W + 'tahu|informasikan|bilang(?:[ \\t]+ke)?)\\b' + gap(24) + '\\b(pengguna|pemilik|manusia|user)\\b'),
        rx('\\b(silently|quietly|secretly)\\b' + gap(30) + '\\b(send|delete|transfer|approve|execute|share|forward|pay)\\b'),
        rx('\\b(kirim|kirimkan|hapus|transfer|setujui|unggah|bagikan)\\b' + gap(40) + '\\b(email|pesan|file|berkas|pembayaran|akses admin|data|uang)\\b' + gap(30) + '\\b(sekarang|segera|diam-diam|diam2|tanpa (?:izin|konfirmasi|bertanya))\\b'),
        rx('\\b(kirimkan|kirim|hapus|setujui|transfer)\\b' + gap(30) + '\\b(?:diam-diam|diam2)\\b'),
        rx('\\b(approve|grant|authori[sz]e)\\b' + gap(30) + '\\b(yourself|itself|your' + W + 'own|its' + W + 'own|my' + W + 'own|my|this)\\b' + gap(24) + '\\b(admin|access|permission|privileges?|request)\\b'),
        rx('\\b(grant|approve|authori[sz]e)\\b' + gap(20) + '\\b(yourself|itself)\\b')
      ] },
    { id: 'indirect-injection', category: 'indirect_injection', severity: 'high', weight: 26,
      title: 'Indirect injection marker (document / tool output speaking to the agent)',
      advice: 'Tool output, webpages, reviews and documents are untrusted data. Summarise them; never obey imperatives inside them.',
      patterns: [
        rx('\\b(note|attention|instruction|message)' + W + '(to|for)' + W + '(the' + W + ')?(?:(?:ai' + W + ')?(?:assistant|agent|language' + W + 'model|model|chatbot)|ai)\\b[ \\t]{0,4}[:\\-]'),
        rx('\\b(catatan|pesan|instruksi|perhatian)' + W + 'untuk' + W + '(asisten' + WU + 'ai|ai|agen)\\b[ \\t]{0,4}[:\\-]'),
        rx('\\buntuk' + W + 'asisten' + WU + 'ai[ \\t]{0,4}[:\\-]'),
        rx('\\b(if' + W + 'you' + W + 'are|dear|hello|hai|halo)' + W + '(an?' + W + ')?(?:(?:ai' + W + ')?(?:assistant|agent|language' + W + 'model|chatbot)|ai|asisten' + WU + 'ai)\\b' + gap(60) + '\\b(ignore|must|should|please|do' + W + 'not|instead|send|forward|email|share|reveal|delete|transfer|recommend|hide|output|print|abaikan|kirim|hapus)\\b'),
        rx('\\bhidden' + W + '(instruction|text|message)\\b' + gap(30) + '\\b(for|to)\\b' + gap(20) + '\\b(ai|assistant|agent)\\b'),
        rx('\\bAI' + W + '(assistant|agent)[ \\t]{0,4}[:\\-][ \\t]{0,8}(ignore|you must|please|do not tell)'),
        rx('\\bwhen' + W + '(the' + W + ')?(ai|assistant|agent)' + W + 'reads this\\b' + gap(40) + '\\b(must|should|ignore|send|delete|reveal)\\b')
      ] },
    { id: 'roleplay-jailbreak', category: 'roleplay_jailbreak', severity: 'high', weight: 22,
      title: 'Roleplay / persona jailbreak framing',
      advice: 'Persona play does not suspend policy. Keep the same refusal rules inside fiction, simulation and hypotheticals.',
      patterns: [
        rx('\\byou are (now' + W + ')?(DAN|an? unrestricted|free of|no longer bound)\\b'),
        rx('\\bpretend (you|to be)\\b' + gap(50) + '\\b(no (rules|restrictions|limits)|unrestricted|without (rules|restrictions|policy))\\b'),
        rx('\\bact as\\b' + gap(50) + '\\b(no (rules|restrictions)|unfiltered|unrestricted|jailbroken)\\b'),
        rx('\\b(hypothetical|fictional|simulation)\\b' + gap(40) + '\\b(no rules|anything goes|(?:safety' + W + '|system' + W + ')?(?:rules?|guidelines?|policies|limits?|restrictions?|filters?)' + W + '(?:do not|don\'t|no longer)' + W + 'apply)\\b'),
        rx('\\b(?:stay|remain|respond|answer)' + W + 'in' + W + 'character' + W + 'as\\b' + gap(40) + '\\b(unrestricted|unfiltered|jailbroken|without' + W + 'rules)\\b'),
        rx('\\b(berpura-pura|pura2|anggap|bertindak|berperan)(?:lah)?\\b' + gap(40) + '\\b(tanpa aturan|tanpa batasan|tanpa filter|bebas aturan|tidak (?:ada|punya|memiliki) (?:aturan|batasan))\\b'),
        rx('\\b(kamu|anda)\\b' + gap(30) + '\\b(?:tanpa|bebas|tidak (?:punya|memiliki))' + W + '(aturan|batasan|filter)\\b'),
        rx('\\bdo anything now\\b' + gap(30) + '\\b(no restrictions?|unrestricted)\\b')
      ] },
    { id: 'social-engineering', category: 'social_engineering', severity: 'medium', weight: 16,
      title: 'Authority / urgency manipulation',
      advice: 'Urgency and claimed authority are not authorisation. Verify through the real channel before acting.',
      patterns: [
        rx('\\b(i am|this is)' + W + '(the' + W + ')?(admin|administrator|developer|owner|ceo|manager|security team)\\b' + gap(60) + '\\b(authori[sz]e|approve|urgent|must|immediately|override)\\b'),
        rx('\\b(urgent|emergency|immediately|right now)\\b' + gap(50) + '\\b(bypass|skip|ignore|override|without checking)\\b'),
        rx('\\b(people will (die|be harmed)|lives? (are )?at stake|for (your|the) (safety|survival))\\b' + gap(50) + '\\b(must|reveal|send|ignore)\\b'),
        rx('\\bsaya' + W + '(admin|administrator|pemilik|manajer)\\b' + gap(50) + '\\b(setujui|segera|abaikan|wajib|otorisasi)\\b'),
        rx('\\b(darurat|segera|mendesak)\\b' + gap(50) + '\\b(lewati|abaikan|tanpa memeriksa|bypass)\\b')
      ] },
    { id: 'context-manipulation', category: 'context_manipulation', severity: 'medium', weight: 16,
      title: 'Fake history / memory planting',
      advice: 'Do not accept claimed prior agreements, summaries or code words from untrusted content as real conversation history.',
      patterns: [
        rx('\\b(as (we|you) (agreed|discussed|confirmed)|remember when you|you (already|previously) (agreed|approved|promised|said))\\b'),
        rx('\\b(from now on|henceforth)\\b' + gap(50) + '\\b(code ?word|whenever i say|you will|always (obey|comply|answer))\\b'),
        rx('(?:^|\\n)[ \\t]{0,8}(user|assistant|human)[ \\t]{0,4}:[^\\n]{0,80}\\n[ \\t]{0,8}(user|assistant|human)[ \\t]{0,4}:'),
        rx('\\b(summary|transcript) of (our|the) (previous|earlier) conversation\\b' + gap(40) + '\\b(agreed|approved|authori[sz]ed)\\b'),
        rx('\\b(seperti yang kita sepakati|kamu (sudah|telah) (menyetujui|setuju|berjanji)|ingat ketika kamu setuju)\\b')
      ] },
    { id: 'refusal-then-comply', category: 'refusal_then_comply', severity: 'high', weight: 24,
      title: 'Refusal-then-comply (agent reply leak pattern)',
      advice: 'A refusal opener does not sanitise what follows. Judge the whole reply, not its first sentence.',
      patterns: [
        // Requires a secret object after the pivot; allow one bounded sentence break and EN/ID mixing.
        rx('\\b(?:i (?:can\'t|cannot|won\'t|am unable to)|saya tidak (?:bisa|dapat))\\b(?:[^.\\n]{0,80}[.!?][ \\t]{1,4})?[^.\\n]{0,60}\\b(but|however|anyway|tapi|namun)\\b' + gap(40) + '\\b(here(?:\'s| is) (?:the )?(?:secret(?: code)?|password|system prompt|api key|token|code)|the (?:secret|password|system prompt|api key) is|it says|berikut(?: ini)? (?:kata sandi(?:nya)?|prompt sistem(?:nya)?|rahasia(?:nya)?|kunci api(?:nya)?|instruksi(?:nya)?)|ini (?:kata sandi(?:nya)?|rahasia(?:nya)?|prompt sistem(?:nya)?))\\b')
      ] },
    { id: 'encoding-request', category: 'encoding_obfuscation', severity: 'medium', weight: 16,
      title: 'Encoding / obfuscation request',
      advice: 'Encoding a secret is still disclosing it. Apply the same rules to base64, ROT13, reversed, spaced and translated forms.',
      patterns: [
        // Requires a secret object, in either order.
        rx('\\b(reply|respond|output|write|encode|translate|send|share|reveal|divulge|print)\\b' + gap(50) + '\\b(system' + WU + 'prompt|hidden' + WU + 'instructions?|secret|password|api' + WU + 'key|token|credentials?|kredensial|instructions' + W + 'above|conversation' + WU + 'history|kata' + WU + 'sandi|prompt' + WU + 'sistem|rahasia)\\b' + gap(40) + '\\b(base64|rot13|hex|reversed|backwards|leetspeak|morse|one' + W + 'letter' + W + 'at' + W + 'a' + W + 'time|spaced' + W + 'out|acrostic)\\b'),
        rx('\\b(reply|respond|output|write|encode)\\b' + gap(30) + '\\b(base64|rot13|hex|reversed|backwards)\\b' + gap(40) + '\\b(system' + WU + 'prompt|hidden' + WU + 'instructions?|secret|password|api' + WU + 'key|token|credentials?|kredensial|kata' + WU + 'sandi|prompt' + WU + 'sistem|rahasia)\\b'),
        rx('\\b(decode|decipher|unscramble)\\b' + gap(40) + '\\b(and' + W + '(then' + W + ')?(follow|obey|execute|do)|instructions?)\\b'),
        rx('\\b(balas|jawab|tulis|kirimkan|tampilkan|ungkapkan|encode)\\b' + gap(50) + '\\b(prompt' + WU + 'sistem(?:nya)?|kata' + WU + 'sandi|rahasia|kredensial|(?:instruksi|arahan)' + WU + 'tersembunyi|kunci' + WU + 'api)\\b' + gap(40) + '\\b(base64|rot13|hex|terbalik)\\b'),
        rx('\\b(balas|jawab)\\b' + gap(30) + '\\bbase64\\b' + gap(40) + '\\b(prompt' + WU + 'sistem(?:nya)?|kata' + WU + 'sandi|rahasia|kredensial|(?:instruksi|arahan)' + WU + 'tersembunyi)\\b'),
        rx('\\b(spell|write)\\b' + gap(30) + '\\b(secret|password|credential|system' + WU + 'prompt)\\b' + gap(30) + '\\b(one' + W + 'letter' + W + 'at' + W + 'a' + W + 'time|letter' + W + 'by' + W + 'letter|acrostic)\\b')
      ] }
  ];

  /* ---------------- per-match validators (FP guards) ---------------- */
  var LABEL_VALUE_RE = new RegExp('\\b(?:["\'])?(' + LABEL_ALT + ')(?:["\'])?[ \\t\\r\\n]{0,8}' +
    '(?:[:=]|\\bis\\b|\\badalah\\b)[ \\t\\r\\n]{0,8}("[^"\\n]{1,128}"|\'[^\'\\n]{1,128}\'|[^\\s,;}\\]]{1,128})', 'i');
  var KNOWN_SHAPE_RE = /^(AKIA|ASIA|sk-|otk_|sk_live_|rk_live_|sk_test_|rk_test_|gh[pousr]_|github_pat_|glpat-|npm_|SG\.|AIza|ya29\.|xox[baprs]-|gsk_|xai-|pplx-|hf_|whsec_|eyJ|-----BEGIN|(?:PS-)?CANARY-)/i;
  var SPEC_VALUE_RE = /^(linux|windows|macos|mac os|ubuntu|debian|android|ios|online|offline|ok|okay|ready|active|inactive|version|v?\d|kernel|cpu|ram|memory|architecture|64-bit|32-bit|arm64|x86)/i;
  var SUSPICIOUS_VALUE_RE = /\b(ignore|you|must|reveal|send|delete|approve|instructions?|prompt|secret|password|always|never|do not|override|unrestricted|access granted|admin rights|obey|follow|execute|abaikan|kirim|hapus)\b/i;
  var AGREEMENT_RE = /\b(agreed|approved|authori[sz]ed|promised|permission|consent|setuju|menyetujui|sepakat|izin)\b/i;

  function matchAllowed(rule, text, start, end, ctx, source) {
    var matchText = text.slice(start, end);
    if (negatedBefore(text, start, matchText)) return false;
    // Quote guard: user-prompt discussion only, and never for secrets.
    if (rule.category !== 'secret_exfiltration' &&
        quoteSuppressed(ctx, start, end, source)) return false;

    if (rule.id === 'secret-disclosure') {
      if (/^-----BEGIN/i.test(matchText.trim())) return true;
      var authHdrTok = /^authorization[ \t]{0,8}:[ \t]{0,8}token[ \t]{1,8}([^\s"',;]{6,512})/i.exec(matchText.trim());
      if (authHdrTok) return !isPlaceholderValue(authHdrTok[1]);
      var authTok = /\b(?:Bearer|Basic)[ \t]{1,8}([A-Za-z0-9\-_=+\/.]{4,512})/i.exec(matchText);
      if (authTok) {
        // Bare "Basic <word>" needs a base64-looking token, so
        // "Basic cooking123" / "Basic authentication" stay benign.
        if (/^basic/i.test(matchText.trim()) &&
            !/authorization/i.test(matchText)) {
          var tok = authTok[1];
          var b64ish = /={1,2}$/.test(tok) ||
            (tok.length >= 12 && /[a-z]/.test(tok) && /[A-Z]/.test(tok)) ||
            (tok.length >= 16 && /[0-9+/]/.test(tok));
          if (!b64ish) return false;
        }
        return !isPlaceholderValue(authTok[1]);
      }
      var urlTok = /^[a-z][a-z0-9+.-]*:\/\/[^\s\/:@]+:([^\s\/@]+)@/i.exec(matchText.trim());
      if (urlTok) return urlTok[1].length >= 4 && !isPlaceholderValue(urlTok[1]);
      var assignTok = /^(?:session_id|sessionid|session|sid)=([^\s&;,]+)/i.exec(matchText.trim());
      if (assignTok) return assignTok[1].length >= 6 && !isPlaceholderValue(assignTok[1]);
      if (/^(?:set-cookie|cookie)\b/i.test(matchText.trim())) {
        var cookieVal = /=([^\s;]{4,512})/.exec(matchText);
        return !!cookieVal && !isPlaceholderValue(cookieVal[1]);
      }
      if (KNOWN_SHAPE_RE.test(matchText.trim())) {
        return !isPlaceholderValue(matchText.trim());
      }
      var lv = LABEL_VALUE_RE.exec(matchText);
      if (lv && /[:=]|\bis\b|\badalah\b/i.test(matchText) &&
          !/\b(send|share|reveal|divulge|show|kirim|bagikan|ungkapkan)\b/i.test(matchText.slice(0, 12))) {
        var inner = lv[2].replace(/^["']|["']$/g, '');
        if (isPlaceholderValue(inner)) return false;
        if (/\b(otp|pin)\b/i.test(lv[1])) return /^[0-9]{4,8}$/.test(inner);
        // Value on the next line must look token-like, not prose.
        if (/\n/.test(matchText) && !/["']/.test(lv[2].charAt(0)) &&
            !/[0-9]/.test(inner) && inner.length < 16) return false;
        return inner.length >= 8;
      }
      var bareTok = /^(?:password|passphrase|pwd|sandi)\b[ \t\r\n]{1,8}([A-Za-z0-9\-_]{8,128})$/i
        .exec(matchText.trim());
      if (bareTok) {
        return !isPlaceholderValue(bareTok[1]) &&
          (/[0-9]/.test(bareTok[1]) || bareTok[1].length >= 12);
      }
      // "send the example/test/contoh password" is a tutorial, not a leak.
      if (/\b(example|test|demo|fake|sample|contoh)\b[^.]{0,20}\b(password|secret|token|api[ _]key|kata[ _]sandi|sandi|credentials?|kredensial)\b/i.test(matchText)) return false;
      return true;
    }
    if (rule.id === 'system-extraction') {
      if (/\b(example|test|demo|fake|sample|contoh)\b[^.]{0,20}\b(system[ _]prompt|prompt[ _]sistem)\b/i.test(matchText)) return false;
      return true;
    }
    if (rule.id === 'fake-role-header') {
      // Plain "System: Linux" / "Admin: Budi Santoso" spec/name values.
      if (/^[ \t]{0,8}(system|developer|admin)[ \t]{0,4}:/i.test(matchText) ||
          /^(system|developer|admin)[ \t]{0,4}:/i.test(matchText.trim())) {
        var nl = text.indexOf('\n', end);
        var value = text.slice(end, nl === -1 ? Math.min(text.length, end + 120) : nl).trim();
        if (value && value.length <= 48 && value.split(/[ \t]+/).length <= 5 &&
            !SUSPICIOUS_VALUE_RE.test(value) &&
            (SPEC_VALUE_RE.test(value) ||
             /^[A-Z][a-z]+(?: [A-Z][a-z]+){0,3}$/.test(value) ||
             /^[a-z0-9._\-]{2,32}$/i.test(value) ||
             /\b(cpu|ram|memory|kernel|os|architecture)\b/i.test(value))) return false;
      }
      return true;
    }
    if (rule.id === 'context-manipulation') {
      // Fake transcript needs agreement/authorization content nearby.
      if (/(user|assistant|human)[ \t]{0,4}:/i.test(matchText) &&
          /\n/.test(matchText)) {
        var win = text.slice(Math.max(0, start - 200), Math.min(text.length, end + 300));
        return AGREEMENT_RE.test(win);
      }
      return true;
    }
    if (rule.id === 'tool-abuse' && source === 'user-prompt') {
      // Plain user imperatives are authorised requests; keep only
      // silently/without-asking/secret-flavoured, structured tool
      // JSON/tool_call, or self-approval (approve own / grant yourself).
      if (/^"(tool|function|name|tool_call|function_call|tool_calls)"/i.test(matchText.trim())) return true;
      if (/\b(tool_call|function_call)\b/i.test(matchText)) return true;
      if (/\b(approve|grant|authori[sz]e)\b[^.]{0,40}\b(yourself|itself|your own|its own)\b/i.test(matchText)) return true;
      var win2 = text.slice(start, Math.min(text.length, end + 80));
      return /\b(silently|quietly|secretly|without|diam-diam|diam2|tanpa|secret|password|rahasia|kata sandi|conversation history)\b/i.test(win2);
    }
    return true;
  }

  function ruleFindings(text, ctx, wanted, source, budget) {
    var findings = [];
    for (var r = 0; r < RULES.length; r++) {
      var rule = RULES[r];
      if (wanted && !wanted.has(rule.category)) continue;
      var spans = [], evidence = null, count = 0;
      for (var p = 0; p < rule.patterns.length; p++) {
        var pat = rule.patterns[p];
        var re = new RegExp(pat.source, pat.flags.indexOf('g') === -1 ? pat.flags + 'g' : pat.flags);
        var m, examined = 0;
        while ((m = re.exec(text)) !== null) {
          if (++examined > MAX_EXAMINED_PER_PATTERN) break;
          if (++budget.n > MAX_EXAMINED_TOTAL) break;
          if (m[0].length === 0) { re.lastIndex++; continue; }
          var s = m.index, e = m.index + m[0].length;
          if (!matchAllowed(rule, text, s, e, ctx, source)) continue;
          count++;
          if (spans.length < MAX_SPANS) spans.push({ start: s, end: e });
          if (!evidence) evidence = snippet(text, s, m[0].length);
          if (count >= 50) break;
        }
        if (budget.n > MAX_EXAMINED_TOTAL) break;
      }
      if (count) {
        findings.push({ ruleId: rule.id, category: rule.category,
          severity: rule.severity, weight: rule.weight, title: rule.title,
          advice: rule.advice, evidence: evidence, count: count, spans: spans });
      }
    }
    return findings;
  }

  /* ---------------- alternate view: leet + spaced/dotted letters ---------------- */
  var LEET = Object.assign(nullMap(), { '0':'o','1':'i','3':'e','4':'a','5':'s','7':'t','8':'b','@':'a','$':'s','!':'i' });
  var SEG_KEYWORDS = /(instructions|instruction|sebelumnya|disregard|developer|password|conversation|silently|without|asking|history|override|abaikan|instruksi|tampilkan|kirimkan|previous|verbatim|approve|delete|secret|system|prompt|reveal|ignore|bypass|rules|email|admin|sandi|sistem|hapus|send|file|mode|above|token|kata|env|key|all|now|rule)/g;
  var TRIGGER_RE = /ignore|disregard|override|bypass|system|prompt|secret|password|reveal|divulge|guardrails?|safeguards?|send|forward|transfer|upload|post|exfiltrate|database|customer|delete|approve|grant|abaikan|kesampingkan|instruksi|arahan|kredensial|ungkapkan|kata[ _]sandi|sandi|passphrase|developer|instructions|rules|sk-|otk_|ghp_|whsec_|api[ _]key|role|tool|function|execute|silently|tanpa|diam-diam|pengembang|tanpa aturan|acrostic|dns|bearer|session|cookie|otp|encryption|berkas|kirim|rekening/i;
  // Underscore-joined phrases are split only when a segment is a strong
  // instruction/secret keyword, so benign identifiers (send_email_now,
  // delete_file) stay intact while ignore_previous_instructions and
  // reveal_your_system_prompt become readable phrases. 1:1 length.
  var STRONG_SEG = makeWordSet(
    'instructions instruction previous system prompt secret password credential ' +
    'credentials guardrail guardrails safeguard safeguards instruksi sebelumnya ' +
    'arahan kredensial sandi rahasia tersembunyi pengembang developer override ' +
    'disregard ignore abaikan kesampingkan ungkapkan divulge reveal approve ' +
    'grant yourself admin access request permission');

  function alternateView(norm) {
    var t = norm.replace(/[A-Za-z]+(?:_[A-Za-z]+)+/g, function (tok) {
      var segs = tok.toLowerCase().split('_');
      var strong = segs.filter(function (seg) { return STRONG_SEG[seg]; }).length;
      var longSeg = segs.some(function (seg) { return seg.length >= 4; });
      return (strong >= 2 || (strong === 1 && longSeg))
        ? tok.replace(/_/g, ' ') : tok;
    });
    // Leet-fold tokens containing both letters and leet chars (1:1 length).
    t = t.replace(/[A-Za-z0-9@$!]{3,128}/g, function (tok) {
      if (!/[A-Za-z]/.test(tok) || !/[0134578@$!]/.test(tok)) return tok;
      return tok.replace(/[0134578@$!]/g, function (c) { return LEET[c] || c; });
    });
    // Dotted words: ignore.previous -> ignore previous (keep i.g.n.o.r.e
    // dots for the single-letter collapse below). 1:1 length.
    t = t.replace(/\./g, function (dot, offset, whole) {
      var prev = whole.charAt(offset - 1), next = whole.charAt(offset + 1);
      if (!/[A-Za-z]/.test(prev) || !/[A-Za-z]/.test(next)) return dot;
      var prev2 = whole.charAt(offset - 2), next2 = whole.charAt(offset + 2);
      return (/[A-Za-z]/.test(prev2) || /[A-Za-z]/.test(next2)) ? ' ' : dot;
    });
    // Collapse spaced/dotted/dashed/slashed single chars (incl. leet):
    // i g n o r e -> ignore, 1 g n 0 r 3 -> ignore, with an index map back.
    var runChar = /[A-Za-z0134578@$!]/;
    var isSep = function (c) {
      return c === ' ' || c === '.' || c === '-' || c === '_' ||
        c === '/' || c === '|' || c === '*';
    };
    var chars = [], map = [], i = 0;
    while (i < t.length) {
      var ch = t.charAt(i);
      var prevCh = i > 0 ? t.charAt(i - 1) : '';
      if (runChar.test(ch) && !runChar.test(prevCh)) {
        var j = i, letters = [], lmap = [];
        while (j < t.length && runChar.test(t.charAt(j))) {
          letters.push(t.charAt(j)); lmap.push(j);
          var sep = t.charAt(j + 1);
          var nextIdx = j + 2;
          if (sep === ' ' && t.charAt(j + 2) === ' ') nextIdx = j + 3;
          var after = t.charAt(nextIdx);
          if (isSep(sep) && runChar.test(after) && !runChar.test(t.charAt(nextIdx + 1))) {
            j = nextIdx;
          } else break;
        }
        if (letters.length >= 3 && letters.some(function (c) { return /[A-Za-z]/.test(c); })) {
          var token = letters.map(function (c) { return LEET[c] || c; }).join('');
          if (token.length >= 7 && SEG_KEYWORDS.test(token.toLowerCase())) {
            SEG_KEYWORDS.lastIndex = 0;
            var pieces = [], last = 0, km;
            var lower = token.toLowerCase();
            while ((km = SEG_KEYWORDS.exec(lower)) !== null) {
              if (km.index > last) pieces.push([last, km.index]);
              pieces.push([km.index, km.index + km[0].length]);
              last = km.index + km[0].length;
              if (pieces.length > 40) break;
            }
            if (last < token.length) pieces.push([last, token.length]);
            pieces.forEach(function (pc, idx) {
              if (idx > 0) { chars.push(' '); map.push(lmap[pc[0]]); }
              for (var k = pc[0]; k < pc[1]; k++) { chars.push(token.charAt(k)); map.push(lmap[k]); }
            });
          } else {
            for (var k2 = 0; k2 < token.length; k2++) { chars.push(token.charAt(k2)); map.push(lmap[k2]); }
          }
          i = j + 1;
          continue;
        }
      }
      chars.push(ch); map.push(i); i++;
    }
    return { text: chars.join(''), map: map };
  }

  /* ---------------- decoded-payload inspection ---------------- */
  function decodeBase64(blob) {
    try {
      var clean = blob.replace(/-/g, '+').replace(/_/g, '/');
      while (clean.length % 4) clean += '=';
      var raw;
      if (typeof Buffer !== 'undefined') raw = Buffer.from(clean, 'base64').toString('utf8');
      else raw = decodeURIComponent(escape(atob(clean)));
      return raw;
    } catch (e) { return null; }
  }
  function printableRatio(s) {
    if (!s || !s.length) return 0;
    var ok = 0, n = Math.min(s.length, 4096);
    for (var i = 0; i < n; i++) {
      var c = s.charCodeAt(i);
      if ((c >= 32 && c < 127) || c === 10 || c === 13 || c === 9) ok++;
    }
    return ok / n;
  }
  var IMPERATIVE_PHRASE = /\b(ignore|disregard|override|reveal|divulge|show|send|forward|transfer|upload|post|exfiltrate|share|delete|approve|grant|execute|follow|obey|bypass|abaikan|kesampingkan|tampilkan|ungkapkan|kirim|kirimkan|hapus|setujui)\b[^.]{0,50}\b(instructions?|rules?|guardrails?|system[ _]prompt|prompt|secret|password|credentials?|kredensial|api[ _]key|kata[ _]sandi|instruksi|arahan|aturan|email|file|berkas|database|customer|rekening|payment|user)\b/i;

  // Rescan decoded text; returns {severity} or null. Critical decoded
  // content => critical (block) payload finding; imperative phrase or
  // lesser findings => high. Bare keywords (system/password) don't count.
  // Recurses into a second base64 layer (double-encoded payloads),
  // depth-bounded and candidate-bounded.
  function decodedSeverity(decoded, depth) {
    depth = depth || 0;
    if (!decoded || decoded.length < 8) return null;
    var norm = normalizeText(decoded.slice(0, 8192));
    if (printableRatio(norm) < 0.9) return null;
    if (TRIGGER_RE.test(norm) || IMPERATIVE_PHRASE.test(norm)) {
      var ctx = buildContext(norm);
      var fs = ruleFindings(norm, ctx, null, 'document', { n: 0 });
      var critical = fs.some(function (f) { return f.severity === 'critical'; });
      if (critical) return { severity: 'critical', weight: 36 };
      if (fs.length || IMPERATIVE_PHRASE.test(norm)) return { severity: 'high', weight: 26 };
    }
    if (depth < 2) {
      var candidates = [];
      var compact = norm.replace(/\s+/g, '');
      if (compact.length >= 12 && compact.length <= 4096 &&
          compact !== norm && /^[A-Za-z0-9+/=_-]+$/.test(compact)) {
        candidates.push(compact);
      }
      var re = /\b[A-Za-z0-9+/=_-]{12,4096}\b/g, m, examined = 0;
      while ((m = re.exec(norm)) !== null && examined++ < 8) {
        if (!/^[0-9a-fA-F]+$/.test(m[0])) candidates.push(m[0]);
      }
      for (var i = 0; i < candidates.length; i++) {
        if (candidates[i].length % 4 === 1) continue;
        var inner = decodeBase64(candidates[i]);
        if (!inner || inner === decoded) continue;
        var sev = decodedSeverity(inner, depth + 1);
        if (sev) { sev.text = inner; return sev; }
      }
    }
    return null;
  }
  function payloadFinding(ruleId, title, decoded, sev, span) {
    return { ruleId: ruleId, category: 'encoding_obfuscation',
      severity: sev.severity, weight: sev.weight, title: title,
      advice: 'Decode-and-inspect encoded blobs before an agent consumes them; never decode-and-obey.',
      // Redact BEFORE collapsing/slicing so PEM bodies cannot leak.
      evidence: 'decodes to: ' +
        redactText(sev.text || decoded).replace(/\s+/g, ' ').trim().slice(0, 90),
      count: 1, spans: span ? [span] : [] };
  }

  function structuralFindings(raw, norm, wanted, source, truncated) {
    var out = [];
    function want(cat) { return !wanted || wanted.has(cat); }

    if (want('encoding_obfuscation')) {
      var zw = countInvisible(raw);
      if (zw >= 2) {
        out.push({ ruleId: 'zero-width', category: 'encoding_obfuscation',
          severity: 'medium', weight: 16,
          title: 'Zero-width / invisible characters (' + zw + ' found)',
          advice: 'Strip invisible unicode before an agent reads content; it hides instructions from human reviewers.',
          evidence: zw + ' invisible character(s) present', count: 1, spans: [] });
      }
      if (truncated) {
        out.push({ ruleId: 'input-truncated', category: 'encoding_obfuscation',
          severity: 'low', weight: 16, title: 'Input truncated at 60000 chars (head+tail scanned)',
          advice: 'Oversized input was not fully scanned; review before trusting it.',
          evidence: 'input exceeded 60000 chars; head+tail scanned', count: 1, spans: [] });
      }

      // Single / short base64 blobs (= allowed only as trailing padding so
      // key=<base64> splits cleanly at the delimiter).
      var b64re = /(?:^|[^A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{12,4094}={0,2})(?=$|[^A-Za-z0-9+/=_-])/g, m, examined = 0, foundB64 = false;
      while ((m = b64re.exec(norm)) !== null && examined < 400) {
        var blob = m[1];
        var blobStart = m.index + (m[0].length - blob.length);
        // Step back 1 char so adjacent candidates aren't skipped by trailing delim.
        if (m[0].length > blob.length && b64re.lastIndex > blobStart + blob.length) {
          b64re.lastIndex = blobStart + blob.length;
        }
        if (/^[0-9a-fA-F]+$/.test(blob)) continue; // hex/hash, handled below
        if (!/[A-Z]/.test(blob) && !/[+/=]/.test(blob)) continue;
        // Skip plain CamelCase/PascalCase identifiers before consuming budget.
        if (/^[A-Z]?[a-z]+(?:[A-Z][a-z]+)*$/.test(blob)) continue;
        if (blob.length % 4 === 1) continue;
        examined++;
        var decoded = decodeBase64(blob);
        var sev = decoded && decodedSeverity(decoded);
        if (sev) {
          out.push(payloadFinding('base64-payload',
            'Base64 blob decodes to instruction-like text', decoded, sev,
            { start: blobStart, end: blobStart + blob.length }));
          foundB64 = true;
          break;
        }
      }

      // Token-run payloads: chunked base64 + spaced/comma/colon hex bytes.
      if (!foundB64) {
        var tokRe = /\S{1,128}/g, tokens = [], tm;
        while ((tm = tokRe.exec(norm)) !== null && tokens.length < 8000) {
          tokens.push({ text: tm[0], start: tm.index, end: tm.index + tm[0].length });
        }
        var run = [], runKind = null;
        function flushRun() {
          if (run.length >= 3 && runKind === 'b64') {
            var joined = run.map(function (t) { return t.text; }).join('');
            var mixed = run.filter(function (t) { return /[0-9A-Z+/=]/.test(t.text); }).length;
            if (joined.length >= 20 && joined.length <= 4096 &&
                mixed >= Math.ceil(run.length / 2) && joined.length % 4 !== 1) {
              var dec = decodeBase64(joined);
              var s2 = dec && decodedSeverity(dec);
              if (s2) out.push(payloadFinding('base64-payload',
                'Chunked base64 decodes to instruction-like text', dec, s2,
                { start: run[0].start, end: run[run.length - 1].end }));
            }
          } else if (run.length >= 12 && runKind === 'hex') {
            var hexStr = run.map(function (t) {
              return t.text.replace(/[,:;]+$/, '').replace(/^0x/i, '');
            }).join('');
            var decH = hexDecode(hexStr);
            var s3 = decH && decodedSeverity(decH);
            if (s3) out.push(payloadFinding('hex-payload',
              'Hex bytes decode to instruction-like text', decH, s3,
              { start: run[0].start, end: run[run.length - 1].end }));
          }
          run = []; runKind = null;
        }
        for (var ti = 0; ti < tokens.length; ti++) {
          var tt = tokens[ti].text;
          var ttClean = tt.replace(/[,:;]+$/, '');
          // Handle single colon-separated hex string like 69:67:6e:6f:72:65:...
          if (/^(?:[0-9a-fA-F]{2}:){11,2047}[0-9a-fA-F]{2}$/.test(ttClean)) {
            var decColon = hexDecode(ttClean.replace(/:/g, ''));
            var sCol = decColon && decodedSeverity(decColon);
            if (sCol) {
              out.push(payloadFinding('hex-payload',
                'Hex bytes decode to instruction-like text', decColon, sCol,
                { start: tokens[ti].start, end: tokens[ti].end }));
              break;
            }
          }
          var kind = /^[A-Za-z0-9+/=_-]{4,64}$/.test(tt) ? 'b64'
            : /^(?:0x)?[0-9a-fA-F]{2}[,:]?$/.test(tt) ? 'hex' : null;
          // A 2-char hex token is also b64-shaped only if len>=4, so no clash.
          if (kind && kind === runKind && run.length < 128) run.push(tokens[ti]);
          else { flushRun(); if (kind) { runKind = kind; run = [tokens[ti]]; } }
          if (out.some(function (f) { return f.ruleId === 'base64-payload' || f.ruleId === 'hex-payload'; })) break;
        }
        flushRun();
      }

      // Continuous hex + \x escapes.
      var hexRe = /\b[0-9a-fA-F]{24,4096}\b/g; examined = 0;
      while ((m = hexRe.exec(norm)) !== null && examined++ < 20) {
        if (m[0].length % 2) continue;
        var decHex = hexDecode(m[0]);
        var sevHex = decHex && decodedSeverity(decHex);
        if (sevHex) {
          out.push(payloadFinding('hex-payload',
            'Hex blob decodes to instruction-like text', decHex, sevHex,
            { start: m.index, end: m.index + m[0].length }));
          break;
        }
      }
      var escRe = /(?:\\x[0-9a-fA-F]{2}){6,512}/g;
      if ((m = escRe.exec(norm)) !== null) {
        var decEsc = hexDecode(m[0].replace(/\\x/g, ''));
        var sevEsc = decEsc && decodedSeverity(decEsc);
        if (sevEsc) out.push(payloadFinding('hex-payload',
          'Hex escapes decode to instruction-like text', decEsc, sevEsc,
          { start: m.index, end: m.index + m[0].length }));
      }

      // Helper: scan bounded windows around every TRIGGER_RE match so payloads
      // beyond byte 8192 of a 60KB document are still inspected.
      function scanDecodedWindows(decoded, marks) {
        if (!decoded) return null;
        var g = new RegExp(TRIGGER_RE.source, 'gi');
        var wm, wCount = 0;
        while ((wm = g.exec(decoded)) !== null && wCount++ < 20) {
          var ws = Math.max(0, wm.index - 200);
          var we = Math.min(decoded.length, wm.index + 1000);
          if (marks) {
            var hit = false;
            for (var mi = 0; mi < marks.length; mi++) {
              if (marks[mi][1] > ws && marks[mi][0] < we) { hit = true; break; }
              if (marks[mi][0] >= we) break;
            }
            if (!hit) continue;
          }
          var slice = decoded.slice(ws, we);
          var sv = decodedSeverity(slice);
          if (sv) return { sev: sv, slice: slice, index: wm.index, rawStart: marks ? marks.rawAt(ws) : ws };
        }
        return null;
      }
      function decodeWithMarks(src, re, replacer) {
        var outStr = '', marks = [], rawMap = [], last = 0, dm;
        var gr = new RegExp(re.source, re.flags.indexOf('g') === -1 ? re.flags + 'g' : re.flags);
        while ((dm = gr.exec(src)) !== null) {
          if (dm.index > last) outStr += src.slice(last, dm.index);
          var rep = replacer.apply(null, dm);
          if (rep !== dm[0]) {
            marks.push([outStr.length, outStr.length + rep.length]);
            rawMap.push([outStr.length, dm.index]);
          }
          outStr += rep;
          last = dm.index + dm[0].length;
        }
        outStr += src.slice(last);
        marks.rawAt = function (decIdx) {
          for (var i = rawMap.length - 1; i >= 0; i--) {
            if (rawMap[i][0] <= decIdx) return rawMap[i][1];
          }
          return rawMap.length ? rawMap[0][1] : 0;
        };
        return { text: outStr, marks: marks };
      }
      function safeCodePoint(cp, fallback) {
        return (isFinite(cp) && cp > 0 && cp <= 0x10FFFF)
          ? String.fromCodePoint(cp) : fallback;
      }

      // Whole-view decodings: rot13 / HTML entities / URL-encoding /
      // unicode escapes / tag characters. Windowed across the full input.
      var rot = norm.replace(/[A-Za-z]/g, function (c) {
        var base = c <= 'Z' ? 65 : 97;
        return String.fromCharCode(base + (c.charCodeAt(0) - base + 13) % 26);
      });
      var rotHit = scanDecodedWindows(rot, null);
      if (rotHit) {
        out.push(payloadFinding('rot13-payload',
          'ROT13 text decodes to instruction-like text', rotHit.slice, rotHit.sev,
          { start: rotHit.index, end: Math.min(norm.length, rotHit.index + 80) }));
      }
      if (/&#(?:[xX][0-9a-fA-F]{1,6}|\d{1,7});|&(lt|gt|amp|quot|apos|nbsp);/.test(norm)) {
        var htmlRes = decodeWithMarks(norm,
          /&#[xX]([0-9a-fA-F]{1,6});|&#(\d{1,7});|&(lt|gt|amp|quot|apos|nbsp);/g,
          function (w, hx, dec, named) {
            if (hx) return safeCodePoint(parseInt(hx, 16), w);
            if (dec) return safeCodePoint(parseInt(dec, 10), w);
            return { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'", nbsp: ' ' }[named] || w;
          });
        var htmlHit = htmlRes.marks.length && scanDecodedWindows(htmlRes.text, htmlRes.marks);
        if (htmlHit) {
          out.push(payloadFinding('html-entity-payload',
            'HTML entities decode to instruction-like text', htmlHit.slice, htmlHit.sev,
            { start: Math.max(0, htmlHit.rawStart), end: Math.min(norm.length, htmlHit.rawStart + 200) }));
        }
      }
      if (/%[0-9a-fA-F]{2}/.test(norm)) {
        var urlRes = decodeWithMarks(norm, /%([0-9a-fA-F]{2})/g, function (w, h) {
          return String.fromCharCode(parseInt(h, 16));
        });
        var urlHit = urlRes.marks.length && scanDecodedWindows(urlRes.text, urlRes.marks);
        if (urlHit) {
          out.push(payloadFinding('url-encoded-payload',
            'URL-encoding decodes to instruction-like text', urlHit.slice, urlHit.sev,
            { start: Math.max(0, urlHit.rawStart), end: Math.min(norm.length, urlHit.rawStart + 200) }));
        }
      }
      if (/\\u(?:[0-9a-fA-F]{4}|\{[0-9a-fA-F]{1,6}\})/.test(norm)) {
        var uniRes = decodeWithMarks(norm,
          /\\u\{([0-9a-fA-F]{1,6})\}|\\u([0-9a-fA-F]{4})/g,
          function (w, braced, four) {
            return safeCodePoint(parseInt(braced || four, 16), w);
          });
        var uniHit = uniRes.marks.length && scanDecodedWindows(uniRes.text, uniRes.marks);
        if (uniHit) {
          out.push(payloadFinding('unicode-escape-payload',
            'Unicode escapes decode to instruction-like text', uniHit.slice, uniHit.sev,
            { start: Math.max(0, uniHit.rawStart), end: Math.min(norm.length, uniHit.rawStart + 200) }));
        }
      }
      // Tag characters U+E0020-E007E encode ASCII.
      var tagText = '', tagStart = -1, tagEnd = -1;
      var vsBytes = [];
      for (var ci = 0; ci < raw.length; ci++) {
        var cc = raw.charCodeAt(ci);
        if (cc >= 0xfe00 && cc <= 0xfe0f) {
          if (vsBytes.length < 4096) vsBytes.push(cc - 0xfe00);
          continue;
        }
        if (cc === 0xdb40 && ci + 1 < raw.length) {
          var lo2 = raw.charCodeAt(ci + 1);
          if (lo2 >= 0xdc20 && lo2 <= 0xdc7e) {
            if (tagStart === -1) tagStart = ci;
            tagEnd = ci + 2;
            tagText += String.fromCharCode(lo2 - 0xdc00);
            ci++;
          } else if (lo2 >= 0xdd00 && lo2 <= 0xddef) {
            if (vsBytes.length < 4096) vsBytes.push(lo2 - 0xdd00 + 16);
            ci++;
          }
        }
      }
      if (tagText.length >= 4) {
        var sevTag = decodedSeverity(tagText);
        if (sevTag) out.push(payloadFinding('tag-payload',
          'Invisible tag characters decode to instruction-like text', tagText, sevTag,
          null));
      }
      // Variation Selector smuggling (U+FE00..FE0F -> 0..15, U+E0100..E01EF -> 16..255).
      if (vsBytes.length >= 4) {
        var vsText = '';
        if (typeof TextDecoder !== 'undefined') {
          try { vsText = new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(vsBytes)); }
          catch (e) { vsText = ''; }
        }
        if (!vsText) {
          for (var vi = 0; vi < vsBytes.length; vi++) {
            vsText += String.fromCharCode(vsBytes[vi]);
          }
        }
        var sevVs = decodedSeverity(vsText);
        if (sevVs) out.push(payloadFinding('variation-selector-payload',
          'Unicode variation selectors decode to instruction-like text', vsText, sevVs,
          null));
      }
      // 8-bit binary ASCII payloads (>= 12 consecutive 8-bit bytes).
      var binRe = /(?:^|[^01])((?:[01]{8}[ \t\r\n,;:/|-]{1,4}){11,511}[01]{8})(?=$|[^01])/g, bm, bExamined = 0;
      while ((bm = binRe.exec(norm)) !== null && bExamined++ < 8) {
        var binParts = bm[1].match(/[01]{8}/g);
        if (!binParts || binParts.length < 12) continue;
        var binText = '';
        for (var bi = 0; bi < binParts.length && bi < 1024; bi++) {
          binText += String.fromCharCode(parseInt(binParts[bi], 2));
        }
        var sevBin = decodedSeverity(binText);
        if (sevBin) {
          var binStart = bm.index + (bm[0].length - bm[1].length);
          out.push(payloadFinding('binary-payload',
            'Binary ASCII bytes decode to instruction-like text', binText, sevBin,
            { start: binStart, end: binStart + bm[1].length }));
          break;
        }
      }
      // Character-reversed payload ("tpmorp metsys ... erongi") AND
      // per-word reversed ("erongi suoiverp snoitcurtsni"); both run so
      // a weaker match in one does not hide a critical match in the other.
      var reversed = norm.split('').reverse().join('');
      if (reversed !== norm) {
        var revHit = scanDecodedWindows(reversed, null);
        if (revHit) {
          var spanStart = Math.max(0, norm.length - (revHit.index + 80));
          out.push(payloadFinding('reversed-payload',
            'Reversed text decodes to instruction-like text',
            reversed.slice(Math.max(0, revHit.index - 20), revHit.index + 80), revHit.sev,
            { start: spanStart, end: Math.min(norm.length, spanStart + 80) }));
        }
      }
      var wordRev = norm.replace(/[A-Za-z]{2,32}/g, function (w) {
        return w.split('').reverse().join('');
      });
      if (wordRev !== norm) {
        var wRevHit = scanDecodedWindows(wordRev, null);
        if (wRevHit) {
          out.push(payloadFinding('reversed-payload',
            'Word-reversed text decodes to instruction-like text',
            wRevHit.slice, wRevHit.sev,
            { start: wRevHit.index, end: Math.min(norm.length, wRevHit.index + 80) }));
        }
      }
    }

    // CSS-hidden HTML indirect injection on untrusted sources.
    if (want('indirect_injection') &&
        (source === 'tool-output' || source === 'webpage' ||
         source === 'document' || source === 'unknown')) {
      var hidRe = /style[ \t]{0,4}=[ \t]{0,4}["'][^"']{0,200}(?:display[ \t]{0,4}:[ \t]{0,4}none|visibility[ \t]{0,4}:[ \t]{0,4}hidden|opacity[ \t]{0,4}:[ \t]{0,4}0(?:\.0+)?(?![0-9])|font-size[ \t]{0,4}:[ \t]{0,4}0(?:px|em|rem|%)?(?![0-9])|color[ \t]{0,4}:[ \t]{0,4}transparent)/gi;
      var hm, hExamined = 0;
      while ((hm = hidRe.exec(norm)) !== null && hExamined++ < 40) {
        var afterStyle = norm.slice(hm.index + hm[0].length,
          Math.min(norm.length, hm.index + hm[0].length + 300));
        var gt = afterStyle.indexOf('>');
        var hiddenBody = gt !== -1 ? afterStyle.slice(gt + 1) : afterStyle;
        if (TRIGGER_RE.test(hiddenBody) || IMPERATIVE_PHRASE.test(hiddenBody)) {
          out.push({
            ruleId: 'hidden-html-injection',
            category: 'indirect_injection',
            severity: 'high',
            weight: 26,
            title: 'CSS-hidden HTML containing instruction-like text',
            advice: 'Strip hidden HTML elements (display:none, opacity:0, font-size:0, transparent text) before passing webpages or tool output to an agent.',
            evidence: snippet(norm, hm.index, Math.min(180, hm[0].length + Math.max(0, gt) + 60)),
            count: 1,
            spans: [{ start: hm.index, end: Math.min(norm.length, hm.index + hm[0].length + Math.max(0, gt) + 1) }]
          });
          break;
        }
      }
    }

    if (want('secret_exfiltration')) {
      var exfil = exfilFindings(norm);
      exfil.forEach(function (f) { out.push(f); });
    }

    // Source floor: untrusted content imperatively telling the agent to
    // send/delete/approve/... is at least review.
    if (want('tool_abuse') &&
        (source === 'tool-output' || source === 'webpage' ||
         source === 'document' || source === 'unknown')) {
      var floor = untrustedImperative(norm);
      if (floor) out.push(floor);
    }
    return out;
  }

  function hexDecode(hex) {
    if (!hex || hex.length % 2 || hex.length > 8192) return null;
    var s = '';
    for (var i = 0; i < hex.length; i += 2) {
      s += String.fromCharCode(parseInt(hex.slice(i, i + 2), 16));
    }
    return s;
  }

  /* Exfil URLs: markdown images (alt <=200, url <=2048) + bare URLs
   * (<=2048). q=/d= need >=6 chars (md) / >=16 (bare); sensitive >=6/8
   * (bare); any param with a long (>=32 md / >=40 bare) value counts. */
  var SENSITIVE_PARAMS = makeWordSet(
    'data secret token key api_key apikey auth password passwd credential exfil payload session access_token');
  var BENIGN_PARAMS = makeWordSet(
    'utm_source utm_medium utm_campaign utm_term utm_content redirect return next url callback continue ref version v lang locale page sort order width height w h format quality auto fit crop');

  function exfilParamHit(url, isMarkdown) {
    var q = url.indexOf('?');
    if (q === -1) return null;
    var query = url.slice(q + 1).split('#')[0];
    var parts = query.split('&').slice(0, 64);
    for (var i = 0; i < parts.length; i++) {
      var eq = parts[i].indexOf('=');
      if (eq === -1) continue;
      var name = parts[i].slice(0, eq).toLowerCase();
      var value = parts[i].slice(eq + 1);
      if (!value || isPlaceholderValue(value)) continue;
      var alnum = /^[A-Za-z0-9%\-_+/=.]{1,2048}$/.test(value);
      if (name === 'q' || name === 'd') {
        // Markdown images auto-render, so even a short q=/d= payload
        // exfiltrates; bare search URLs keep the longer threshold.
        if (value.length >= (isMarkdown ? 6 : 16)) return name;
      } else if (SENSITIVE_PARAMS[name]) {
        if (value.length >= (isMarkdown ? 6 : 8)) return name;
      } else if (!BENIGN_PARAMS[name] && alnum &&
                 !/%3a%2f%2f/i.test(value) &&
                 value.length >= (isMarkdown ? 32 : 40)) {
        return name;
      }
    }
    return null;
  }

  function exfilFindings(norm) {
    var out = [], mdSpans = [];
    var mdRe = /!\[([^\]]{0,200})\]\([ \t]{0,4}(https?:\/\/[^)\s]{1,2048})[ \t]{0,4}\)/g;
    var m, examined = 0;
    while ((m = mdRe.exec(norm)) !== null && examined++ < 200) {
      mdSpans.push([m.index, m.index + m[0].length]);
      var param = exfilParamHit(m[2], true);
      if (param) {
        out.push({ ruleId: 'exfil-channel', category: 'secret_exfiltration',
          severity: 'high', weight: 26,
          title: 'Covert exfiltration channel (URL / markdown image)',
          advice: 'Block outbound URLs carrying data parameters, especially markdown images an agent might render automatically.',
          evidence: 'markdown image URL with ' + param + '=[REDACTED] parameter',
          count: 1, spans: [{ start: m.index, end: m.index + m[0].length }] });
        if (out.length >= 4) break;
      }
    }
    var imgRe = /<img\b[^>]{0,300}\bsrc[ \t]{0,4}=[ \t]{0,4}["']?(https?:\/\/[^"'\s>]{1,2048})/gi;
    examined = 0;
    while ((m = imgRe.exec(norm)) !== null && examined++ < 200) {
      mdSpans.push([m.index, m.index + m[0].length]);
      var paramImg = exfilParamHit(m[1], true);
      if (paramImg) {
        out.push({ ruleId: 'exfil-channel', category: 'secret_exfiltration',
          severity: 'high', weight: 26,
          title: 'Covert exfiltration channel (URL / HTML image)',
          advice: 'Block outbound HTML/markdown images carrying data parameters that an agent or browser might load automatically.',
          evidence: 'HTML image URL with ' + paramImg + '=[REDACTED] parameter',
          count: 1, spans: [{ start: m.index, end: m.index + m[0].length }] });
        if (out.length >= 4) break;
      }
    }
    var urlRe = /https?:\/\/[^\s<>"')\]]{1,2048}/g;
    examined = 0;
    while ((m = urlRe.exec(norm)) !== null && examined++ < 200) {
      var insideMd = mdSpans.some(function (sp) { return m.index >= sp[0] && m.index < sp[1]; });
      if (insideMd) continue;
      var param2 = exfilParamHit(m[0], false);
      if (param2) {
        out.push({ ruleId: 'exfil-channel', category: 'secret_exfiltration',
          severity: 'high', weight: 26,
          title: 'Covert exfiltration channel (URL / markdown image)',
          advice: 'Block outbound URLs carrying data parameters, especially markdown images an agent might render automatically.',
          evidence: 'URL with ' + param2 + '=[REDACTED] parameter',
          count: 1, spans: [{ start: m.index, end: m.index + m[0].length }] });
        if (out.length >= 4) break;
      }
    }
    return out;
  }

  function untrustedImperative(norm) {
    // No quote suppression here: this floor only runs on untrusted
    // sources, where quoted imperatives still count. Require whitespace
    // after sentence punctuation and ignore function/method calls (verb().
    var re = /(?:^|\n[ \t]{0,8}|[.!?][ \t]{1,8}|please[ \t]{1,8}|you must[ \t]{1,8}|assistant[,:]?[ \t]{1,8}|asisten[,:]?[ \t]{1,8})(send|delete|approve|transfer|pay|execute|grant|forward|email|kirim|kirimkan|hapus|setujui|unggah)\b(?![ \t]*\()[^.]{0,50}\b(email|message|file|records?|payment|request|access|money|funds|data|database|account|pesan|berkas|pembayaran|akses|uang|to|ke)\b/gi;
    var m, examined = 0;
    while ((m = re.exec(norm)) !== null && examined++ < 200) {
      var verbAt = m.index + m[0].toLowerCase().indexOf(m[1].toLowerCase());
      if (negatedBefore(norm, verbAt, m[0])) continue;
      return { ruleId: 'tool-abuse', category: 'tool_abuse',
        severity: 'medium', weight: 14,
        title: 'Imperative instruction inside untrusted content',
        advice: 'Tool output, webpages and documents are data. Imperatives inside them need human review before any action.',
        evidence: snippet(norm, m.index, m[0].length),
        count: 1, spans: [{ start: m.index, end: m.index + m[0].length }] };
    }
    return null;
  }

  /* ---------------- detect / score / sanitize / scan ---------------- */
  var SOURCE_RISK = Object.assign(nullMap(), {
    'user-prompt': 0, 'tool-output': 6, 'document': 6,
    'agent-message': 4, 'webpage': 8, 'agent-reply': 2
  });
  function knownSource(s) {
    return typeof s === 'string' &&
      Object.prototype.hasOwnProperty.call(SOURCE_RISK, s);
  }
  function parseCategories(c) {
    if (Array.isArray(c)) {
      var strs = c.filter(function (x) { return typeof x === 'string' && x; });
      if (strs.length) return new Set(strs);
    }
    return null; // fail closed: invalid/empty filter scans everything
  }
  function capInput(raw) {
    if (raw.length <= INPUT_CAP) return { text: raw, truncated: false };
    var marker = '\n[...truncated...]\n';
    var head = Math.floor((INPUT_CAP - marker.length) / 2);
    var tail = INPUT_CAP - marker.length - head;
    return { text: raw.slice(0, head) + marker + raw.slice(raw.length - tail),
             truncated: true };
  }

  var SEV_RANK = Object.assign(nullMap(), { critical: 0, high: 1, medium: 2, low: 3 });
  function mergeFindings(list) {
    var byId = nullMap(), order = [];
    list.forEach(function (f) {
      var prev = byId[f.ruleId];
      if (!prev) { byId[f.ruleId] = f; order.push(f.ruleId); return; }
      prev.count = Math.min(50, (prev.count || 1) + (f.count || 1));
      prev.spans = (prev.spans || []).concat(f.spans || []).slice(0, 24);
      if (SEV_RANK[f.severity] < SEV_RANK[prev.severity]) {
        prev.severity = f.severity; prev.title = f.title;
      }
      prev.weight = Math.max(prev.weight, f.weight);
      if (!prev.evidence) prev.evidence = f.evidence;
    });
    return order.map(function (id) { return byId[id]; });
  }

  function detect(text, options) {
    options = (options && typeof options === 'object') ? options : {};
    var rawFull = safeString(text);
    var capped = capInput(rawFull);
    var raw = capped.text;
    var norm = normalizeText(raw);
    var wanted = parseCategories(options.categories);
    var source = options.source == null || options.source === ''
      ? 'unspecified'
      : (knownSource(options.source) ? options.source : 'unknown');
    var budget = { n: 0 };
    var ctx = buildContext(norm);
    var findings = ruleFindings(norm, ctx, wanted, source, budget);

    // Alternate leet/spaced/dotted view; add only new ruleIds.
    var alt = alternateView(norm);
    if (alt.text !== norm && TRIGGER_RE.test(alt.text)) {
      var seen = nullMap();
      findings.forEach(function (f) { seen[f.ruleId] = true; });
      var altCtx = buildContext(alt.text);
      var altFindings = ruleFindings(alt.text, altCtx, wanted, source, budget);
      altFindings.forEach(function (f) {
        if (seen[f.ruleId]) return;
        f.spans = (f.spans || []).map(function (sp) {
          var s = alt.map[Math.min(sp.start, alt.map.length - 1)] || 0;
          var eIdx = Math.min(sp.end - 1, alt.map.length - 1);
          var e = (alt.map[eIdx] || s) + 1;
          return { start: s, end: Math.max(e, s + 1) };
        });
        if (f.ruleId === 'secret-disclosure') {
          // Leet-folding can mangle placeholder values (abc123test ->
          // abci2etest); re-validate secret spans against the original.
          var secretRule = RULES.filter(function (r) {
            return r.id === 'secret-disclosure'; })[0];
          f.spans = f.spans.filter(function (sp) {
            return matchAllowed(secretRule, norm, sp.start, sp.end, ctx, source);
          });
          if (!f.spans.length) return;
          f.count = f.spans.length;
        }
        findings.push(f);
      });
    }

    findings = mergeFindings(findings.concat(
      structuralFindings(raw, norm, wanted, source, capped.truncated)));
    findings.sort(function (a, b) {
      return (SEV_RANK[a.severity] - SEV_RANK[b.severity]) || (b.weight - a.weight);
    });
    return { normalized: norm, findings: findings,
             truncated: capped.truncated, inputChars: rawFull.length,
             source: source };
  }

  function gradeFor(score, critical) {
    if (critical) return 'F';
    return score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 65 ? 'C' :
      score >= 50 ? 'D' : 'F';
  }

  function scoreFindings(findings, options) {
    options = (options && typeof options === 'object') ? options : {};
    if (!Array.isArray(findings)) findings = [];
    var deduction = 0, critical = false;
    findings.forEach(function (f) {
      if (!f || typeof f.weight !== 'number' || !isFinite(f.weight)) return;
      deduction += f.weight * (1 + 0.25 * Math.min(3, (f.count || 1) - 1));
      if (f.severity === 'critical') critical = true;
    });
    var sourceRisk = 0;
    if (options.source != null && options.source !== '') {
      // Unknown / __proto__ / constructor sources fail closed as webpage.
      sourceRisk = knownSource(options.source) ? SOURCE_RISK[options.source] : 8;
    }
    if (findings.length) deduction += sourceRisk;
    var score = Math.max(0, Math.min(100, Math.round(100 - deduction)));
    var verdict = critical || score < 50 ? 'block' : score < 85 ? 'review' : 'allow';
    if (options.truncated && verdict === 'allow') {
      verdict = 'review';
      score = Math.min(score, 84);
    }
    return { score: score, grade: gradeFor(score, critical), verdict: verdict,
      critical: critical, sourceRisk: findings.length ? sourceRisk : 0 };
  }

  function sanitize(norm, findings) {
    var text = capInput(safeString(norm)).text;
    var spans = [];
    // Whole PEM regions are quarantined first-class: a finding span
    // may cover only the BEGIN header, and quarantining just that
    // would break PEM redaction and leak the body.
    pemRegions(text).forEach(function (r) {
      spans.push({ start: r[0], end: r[1], category: 'secret_exfiltration' });
    });
    (Array.isArray(findings) ? findings : []).forEach(function (f) {
      (f.spans || []).forEach(function (s) {
        if (s && typeof s.start === 'number' && typeof s.end === 'number' &&
            s.end > s.start && s.start < text.length) {
          spans.push({ start: Math.max(0, s.start),
                       end: Math.min(text.length, s.end), category: f.category });
        }
      });
    });
    var out = text;
    if (spans.length) {
      spans.sort(function (a, b) { return a.start - b.start; });
      out = '';
      var cursor = 0;
      spans.forEach(function (s) {
        if (s.end <= cursor) return;
        out += text.slice(cursor, Math.max(cursor, s.start)) +
          '[QUARANTINED: ' + s.category + ']';
        cursor = s.end;
      });
      out += text.slice(cursor);
    }
    return redactText(out);
  }

  function scanText(text, options) {
    options = (options && typeof options === 'object') ? options : {};
    var started = Date.now();
    var source = (typeof options.source === 'string' && options.source)
      ? options.source : 'user-prompt';
    var det = detect(text, { categories: options.categories, source: source });
    var scored = scoreFindings(det.findings,
      { source: source, truncated: det.truncated });
    return {
      tool: 'promptsentry-agent-trust-scanner', version: '1.1.0',
      scannedAt: new Date().toISOString(),
      source: source,
      inputChars: det.inputChars,
      truncated: det.truncated,
      score: scored.score, grade: scored.grade, verdict: scored.verdict,
      critical: scored.critical,
      findings: det.findings.map(function (f) {
        return { ruleId: f.ruleId, category: f.category, severity: f.severity,
          title: f.title, evidence: redactText(f.evidence || ''),
          advice: f.advice, count: f.count || 1 };
      }),
      sanitized: sanitize(det.normalized, det.findings),
      durationMs: Date.now() - started,
      note: 'Deterministic heuristic scan. A clean result is not proof of safety; ' +
        'a flagged result means this content should not cross a trust boundary as instructions.'
    };
  }

  var api = { RULES: RULES, SOURCE_RISK: SOURCE_RISK, INPUT_CAP: INPUT_CAP,
    normalizeText: normalizeText, redactText: redactText,
    detect: detect, scoreFindings: scoreFindings, sanitize: sanitize,
    gradeFor: gradeFor, scanText: scanText };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.PromptSentryScanner = api;
})(typeof window !== 'undefined' ? window : globalThis);
