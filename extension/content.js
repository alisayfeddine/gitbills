// GitBills (gitbills-userscript/1): the Chrome extension's content script, the overlay https://gitbills.com/github.user.js serves.
// It reads the receipt only for a repository GitHub's page calls public (never a private or internal one), builds every
// element with createElement and textContent, and keeps nothing.
(function gitBillsOverlay(cfg) {
  'use strict';
  var ORIGIN = cfg.origin;
  var RESERVED = cfg.reserved;
  var PROTOCOL = cfg.protocol;
  var STYLES = cfg.styles;
  var FRESH_MS = cfg.freshMs;
  var BAR_ID = 'gitbills-inline-bar';
  var BUTTON_ID = 'gitbills-queue-btn';
  var TIMEOUT_MS = 8000;
  var RETRY_MS = 60000;
  var PASS_MS = 150;
  var MAX_ENTRIES = 64;
  var MAX_CHARS = 2097152;
  var MAX_MISSES = 40;
  var OWNER_RE = /^[A-Za-z0-9_.-]{1,39}$/;
  var REPO_RE = /^[A-Za-z0-9_.-]{1,100}$/;
  var PR_NUMBER_RE = /^[1-9][0-9]{0,6}$/;
  var LOGIN_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,38}$/;
  var GRADE_RE = /^[A-F]$/;
  var PR_PATH_RE = /^\/([^/]+)\/([^/]+)\/pull\/([^/]+)(?:\/[^?#]*)?$/;
  var PULLS_PATH_RE = /^\/([^/]+)\/([^/]+)\/pulls\/?$/;
  var VERDICTS = {
    ready_for_review: {label: 'READY FOR REVIEW', tone: 'ready'},
    awaiting_maintainer_vouch: {label: 'NEEDS VOUCH', tone: 'vouch'},
    attention_required: {label: 'ATTENTION', tone: 'attention'}
  };
  var NOTES = {loading: 'CHECKING', not_found: 'NO RECEIPT', too_large: 'TOO LARGE TO SCAN', busy: 'BUSY', unavailable: 'UNAVAILABLE'};
  var DOT = ' ' + String.fromCharCode(0xb7) + ' ';
  var cache = new Map();
  var inflight = null;
  var timer = null;
  var watched = null;
  var lastPath = null;
  var misses = 0;
  var stamps = 0;

  function has(o, key) { return Object.prototype.hasOwnProperty.call(o, key); }
  function plainObject(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
  function whole(n) { return typeof n === 'number' && n >= 0 && n <= 1e9 && Math.floor(n) === n; }
  function validName(s, re) { return re.test(s) && s !== '.' && s !== '..' && s.charAt(0) !== '-'; }
  function repoOf(owner, repo) {
    if (!validName(owner, OWNER_RE) || !validName(repo, REPO_RE) || RESERVED.indexOf(owner.toLowerCase()) !== -1) return null;
    var slug = (owner + '/' + repo).toLowerCase();
    return {owner: owner, repo: repo, slug: slug};
  }
  // The pull request an address names, or null.
  function prOf(path) {
    var m = PR_PATH_RE.exec(path);
    if (!m || !PR_NUMBER_RE.test(m[3])) return null;
    var r = repoOf(m[1], m[2]);
    if (!r) return null;
    r.number = Number(m[3]);
    r.key = r.slug + '#' + m[3];
    return r;
  }
  // The repository whose pull request list an address names, or null.
  function pullsOf(path) {
    var m = PULLS_PATH_RE.exec(path);
    var r = m ? repoOf(m[1], m[2]) : null;
    if (r) r.key = r.slug;
    return r;
  }

  // ---------- the page must say public, for this very repository ----------
  function metaContent(name) {
    var tag = document.querySelector('meta[name="' + name + '"]');
    var value = tag ? tag.getAttribute('content') : null;
    return typeof value === 'string' ? value.trim() : null;
  }
  function isPublic(r) {
    if (metaContent('octolytics-dimension-repository_public') !== 'true') return false;
    var nwo = metaContent('octolytics-dimension-repository_nwo');
    if (nwo === null || nwo.toLowerCase() !== r.slug) return false;
    var labels = document.querySelectorAll('.Label--secondary, [data-variant="secondary"], #repository-container-header .Label');
    for (var i = 0; i < labels.length; i++) {
      var text = String(labels[i].textContent || '').trim();
      if (text === 'Private' || text === 'Internal') return false;
    }
    return true;
  }

  // ---------- the addresses: the origin and validated parts only ----------
  function receiptUrl(r) { return ORIGIN + '/' + encodeURIComponent(r.owner) + '/' + encodeURIComponent(r.repo) + '/pull/' + r.number; }
  function queueUrl(r) { return ORIGIN + '/' + encodeURIComponent(r.owner) + '/' + encodeURIComponent(r.repo); }
  function standingUrl(login) { return ORIGIN + '/contributors/' + encodeURIComponent(login); }

  // ---------- the read ----------
  function failure(code, keepMs) { return {state: 'error', code: code, keepMs: keepMs || RETRY_MS}; }
  function parse(text) {
    try { return JSON.parse(text); } catch (e) { return null; }
  }
  function waitOf(text) {
    var data = typeof text === 'string' && text.length <= 4096 ? parse(text) : null;
    var ms = plainObject(data) ? data.retry_after_ms : null;
    return whole(ms) ? Math.min(Math.max(ms, 5000), FRESH_MS) : RETRY_MS;
  }
  function recordOf(rec) {
    if (!plainObject(rec) || typeof rec.login !== 'string' || !LOGIN_RE.test(rec.login)) return null;
    var rate = rec.external_merge_rate;
    if (!whole(rec.external_merged_prs) || !whole(rec.recent_7d_external_prs)) return null;
    if (rate !== null && !(typeof rate === 'number' && rate >= 0 && rate <= 1)) return null;
    return {login: rec.login, merged: rec.external_merged_prs, rate: rate, recent: rec.recent_7d_external_prs, burst: rec.burst_warning === true};
  }
  // The receipt as validated values only: nothing the pull request or the response wrote is ever shown as it came.
  function viewOf(data, r) {
    if (!plainObject(data) || data.protocol !== PROTOCOL || data.pr_number !== r.number) return null;
    if (typeof data.repo !== 'string' || data.repo.toLowerCase() !== r.slug) return null;
    if (typeof data.verdict !== 'string' || !has(VERDICTS, data.verdict)) return null;
    var sec = plainObject(data.security) ? data.security : {};
    var l1 = plainObject(data.layer1) ? data.layer1 : {};
    var ap = plainObject(data.agents_policy) && data.agents_policy.detected === true ? data.agents_policy : null;
    return {
      verdict: data.verdict,
      grade: typeof sec.risk_grade === 'string' && GRADE_RE.test(sec.risk_grade) ? sec.risk_grade : null,
      tripwire: typeof l1.flagged === 'boolean' ? l1.flagged : null,
      agents: ap ? ap.passes === true : null,
      record: recordOf(data.author_github_record)
    };
  }
  function outcome(status, text, r) {
    if (status === 200) {
      var view = typeof text === 'string' && text.length <= MAX_CHARS ? viewOf(parse(text), r) : null;
      return view ? {state: 'done', view: view, keepMs: FRESH_MS} : failure('unavailable');
    }
    if (status === 404) return failure('not_found');
    if (status === 422) return failure('too_large');
    if (status === 429) return failure('busy', waitOf(text));
    return failure('unavailable');
  }
  // The userscript manager's cross-origin GET: GM_xmlhttpRequest (Tampermonkey, Violentmonkey), else the promise-style
  // GM.xmlHttpRequest (Greasemonkey 4, Userscripts for Safari), else null.
  function managerGet() {
    if (typeof GM_xmlhttpRequest === 'function') return GM_xmlhttpRequest;
    if (typeof GM === 'object' && GM !== null && typeof GM.xmlHttpRequest === 'function') return function (details) { return GM.xmlHttpRequest(details); };
    return null;
  }
  // One GET: the manager's where it grants one, else fetch (the receipt's JSON allows any origin; github.com's CSP
  // lets a content script's fetch through, not a page script's). done gets {status, text}, or null when the read failed
  // or took longer than TIMEOUT_MS; never after the returned function cancels it.
  function request(url, done) {
    var finished = false;
    var cancel = null;
    var guard = null;
    function finish(value) {
      if (finished) return;
      finished = true;
      if (guard !== null) clearTimeout(guard);
      done(value);
    }
    guard = setTimeout(function () {
      guard = null;
      if (cancel) cancel();
      finish(null);
    }, TIMEOUT_MS);
    try {
      var get = managerGet();
      if (get) {
        var handle = get({
          method: 'GET', url: url, headers: {Accept: 'application/json'}, anonymous: true, redirect: 'error', timeout: TIMEOUT_MS,
          onload: function (res) {
            var moved = res && typeof res.finalUrl === 'string' && res.finalUrl !== '' && res.finalUrl !== url;
            finish(res && !moved ? {status: res.status, text: res.responseText} : null);
          },
          onerror: function () { finish(null); },
          ontimeout: function () { finish(null); }
        });
        if (handle && typeof handle.then === 'function') handle.then(null, function () { finish(null); });
        cancel = function () { if (handle && typeof handle.abort === 'function') handle.abort(); };
      } else if (typeof fetch === 'function') {
        var ctl = typeof AbortController === 'function' ? new AbortController() : null;
        cancel = function () { if (ctl) ctl.abort(); };
        fetch(url, {method: 'GET', headers: {Accept: 'application/json'}, credentials: 'omit', redirect: 'error', referrerPolicy: 'no-referrer',
          cache: 'default', signal: ctl ? ctl.signal : undefined})
          .then(function (res) { return res.text().then(function (text) { return {status: res.status, text: text}; }); })
          .then(function (value) { finish(value); }, function () { finish(null); });
      } else {
        finish(null);
      }
    } catch (e) {
      finish(null);
    }
    return function () {
      if (finished) return;
      finished = true;
      if (guard !== null) clearTimeout(guard);
      if (cancel) cancel();
    };
  }

  // ---------- what is kept: in memory only, per pull request ----------
  function remember(key, result) {
    result.stamp = String(++stamps);
    result.at = Date.now();
    cache.delete(key);
    cache.set(key, result);
    if (cache.size > MAX_ENTRIES) cache.delete(cache.keys().next().value);
  }
  function recall(key) {
    var hit = cache.get(key);
    if (!hit) return null;
    var age = Date.now() - hit.at;
    if (age >= 0 && age < hit.keepMs) return hit;
    cache.delete(key);
    return null;
  }
  function stop() {
    if (!inflight) return;
    var cancel = inflight.cancel;
    inflight = null;
    cancel();
  }
  function load(r) {
    if (inflight && inflight.key === r.key) return;
    stop();
    var mine = {key: r.key, cancel: null};
    inflight = mine;
    mine.cancel = request(receiptUrl(r) + '?format=json', function (value) {
      if (inflight === mine) inflight = null;
      remember(r.key, value === null ? failure('unavailable') : outcome(value.status, value.text, r));
      var now = prOf(String(location.pathname || ''));
      if (now && now.key === r.key && isPublic(now)) showPr(now);
    });
  }

  // ---------- the elements: createElement and textContent only ----------
  function paint(el, classes) {
    if (!STYLES) return;
    var names = classes.split(' ');
    for (var i = 0; i < names.length; i++) {
      if (!has(STYLES, names[i])) continue;
      var decls = STYLES[names[i]];
      for (var j = 0; j < decls.length; j++) el.style.setProperty(decls[j][0], decls[j][1]);
    }
  }
  function node(tag, classes, text) {
    var el = document.createElement(tag);
    el.className = classes;
    paint(el, classes);
    if (text !== undefined) el.textContent = text;
    return el;
  }
  function link(text, href, classes) {
    var a = node('a', classes, text);
    a.setAttribute('href', href);
    a.setAttribute('target', '_blank');
    a.setAttribute('rel', 'noopener noreferrer');
    return a;
  }
  function recordText(rec) {
    var rate = rec.rate === null ? 'n/a' : Math.round(rec.rate * 100) + '%';
    return rec.merged + (rec.merged === 1 ? ' external merge' : ' external merges') + ' (' + rate + ')' + DOT + rec.recent + ' in 7d';
  }
  function bar(r, result) {
    var el = node('div', 'gitbills-bar');
    el.setAttribute('id', BAR_ID);
    el.setAttribute('role', 'group');
    el.setAttribute('aria-label', 'GitBills receipt for ' + r.owner + '/' + r.repo + ' #' + r.number);
    el.setAttribute('data-gitbills-key', r.key);
    el.setAttribute('data-gitbills-stamp', result.stamp || 'loading');
    el.appendChild(node('span', 'gitbills-brand', 'GitBills'));
    if (result.state === 'done') {
      var v = result.view;
      var verdict = VERDICTS[v.verdict];
      el.appendChild(node('span', 'gitbills-pill gitbills-pill-' + verdict.tone, verdict.label));
      el.appendChild(node('span', 'gitbills-item', 'Security ' + (v.grade || '?')));
      if (v.tripwire !== null) el.appendChild(node('span', 'gitbills-item', v.tripwire ? 'Tripwire flagged' : 'Tripwire clean'));
      if (v.agents !== null) el.appendChild(node('span', 'gitbills-item', v.agents ? 'AGENTS.md Pass' : 'AGENTS.md Violated'));
      if (v.record) {
        el.appendChild(link(recordText(v.record), standingUrl(v.record.login), 'gitbills-item gitbills-link'));
        if (v.record.burst) el.appendChild(node('span', 'gitbills-burst', '[Burst]'));
      }
    } else {
      el.appendChild(node('span', 'gitbills-pill gitbills-pill-neutral', has(NOTES, result.code) ? NOTES[result.code] : NOTES.unavailable));
    }
    el.appendChild(link('Full Receipt ->', receiptUrl(r), 'gitbills-cta'));
    el.appendChild(link('Queue ->', queueUrl(r), 'gitbills-cta'));
    return el;
  }
  function clear(id) {
    for (var i = 0; i < 16; i++) {
      var old = document.getElementById(id);
      if (!old || !old.parentNode) return;
      old.parentNode.removeChild(old);
    }
  }
  function place(spot, el) {
    if (spot.mode === 'after') spot.node.parentNode.insertBefore(el, spot.node.nextSibling);
    else if (spot.mode === 'before') spot.node.parentNode.insertBefore(el, spot.node);
    else spot.node.appendChild(el);
  }
  // Under the title: the classic header's meta line, its header, the React header's description, or the title itself.
  function barSpot() {
    var n = document.querySelector('.gh-header-meta');
    if (n && n.parentNode) return {node: n, mode: 'after'};
    n = document.querySelector('.gh-header-show');
    if (n) return {node: n, mode: 'append'};
    n = document.querySelector('[data-component="PageHeader.Description"]');
    if (n) return {node: n, mode: 'append'};
    n = document.querySelector('main h1');
    if (n && n.parentNode) return {node: n, mode: 'after'};
    return null;
  }
  // The pull request list's header bar: the classic subnav, above the React list, or the classic box header.
  function buttonSpot() {
    var n = document.querySelector('.subnav');
    if (n) return {node: n, mode: 'append'};
    n = document.querySelector('[data-hpc]');
    if (n && n.parentNode) return {node: n, mode: 'before'};
    n = document.querySelector('.Box-header');
    if (n) return {node: n, mode: 'append'};
    return null;
  }
  function draw(r, result) {
    var spot = barSpot();
    clear(BAR_ID);
    if (!spot) {
      if (++misses > MAX_MISSES) watched = null;
      return;
    }
    misses = 0;
    place(spot, bar(r, result));
  }

  // ---------- one pass over the page ----------
  function showPr(r) {
    if (!isPublic(r)) {
      stop();
      clear(BAR_ID);
      return;
    }
    if (inflight && inflight.key !== r.key) stop();
    watched = BAR_ID;
    var have = document.getElementById(BAR_ID);
    var same = have && have.getAttribute('data-gitbills-key') === r.key;
    var known = recall(r.key);
    if (known) {
      if (!(same && have.getAttribute('data-gitbills-stamp') === known.stamp)) draw(r, known);
      return;
    }
    if (!same) draw(r, {state: 'loading', code: 'loading'});
    load(r);
  }
  function showButton(r) {
    if (!isPublic(r)) {
      clear(BUTTON_ID);
      return;
    }
    watched = BUTTON_ID;
    var have = document.getElementById(BUTTON_ID);
    if (have && have.getAttribute('data-gitbills-key') === r.key) return;
    clear(BUTTON_ID);
    var spot = buttonSpot();
    if (!spot) {
      if (++misses > MAX_MISSES) watched = null;
      return;
    }
    misses = 0;
    var a = link('Triage Queue on GitBills ->', queueUrl(r), 'gitbills-queue-btn');
    a.setAttribute('id', BUTTON_ID);
    a.setAttribute('data-gitbills-key', r.key);
    place(spot, a);
  }
  function run() {
    timer = null;
    var path = String(location.pathname || '');
    if (path !== lastPath) misses = 0;
    lastPath = path;
    watched = null;
    var pr = prOf(path);
    var list = pr ? null : pullsOf(path);
    if (!pr) {
      stop();
      clear(BAR_ID);
    }
    if (!list) clear(BUTTON_ID);
    if (pr) showPr(pr);
    else if (list) showButton(list);
  }
  function schedule() {
    if (timer !== null) return;
    timer = setTimeout(run, PASS_MS);
  }

  document.addEventListener('turbo:load', schedule);
  document.addEventListener('pjax:end', schedule);
  document.addEventListener('soft-nav:end', schedule);
  window.addEventListener('popstate', schedule);
  // GitHub redraws parts of a page without navigating: a new address, or the bar or button gone, means one more pass.
  if (typeof MutationObserver === 'function' && document.body) {
    new MutationObserver(function () {
      if (timer !== null) return;
      if (String(location.pathname || '') !== lastPath || (watched !== null && !document.getElementById(watched))) schedule();
    }).observe(document.body, {childList: true, subtree: true});
  }
  run();
})({"origin":"https://gitbills.com","reserved":["pilot","api","mcp","gate","triage","study","check","app","radar","houses","circulate","tasks","bond","tab","coop","network","start","home","trust","demo","specialists","claim","probe","scan","cases","install","pioneer","agent","backer","loop","bill","bills","counter","counters","maintainers","leaderboard","launch","topup","audit","badge","og","gitbills","owner","admin","public","assets","media",".well-known","favicon.ico","robots.txt","sitemap.xml","llms.txt","skill.md","agents.md","feed.xml","xray","cover","endorse","memory","verify","fonts","a2a","favicon.svg","docs","pricing","contributors","policy","overview","bounties","report","github.user.js"],"protocol":"gitbills-pr-receipt/1","freshMs":120000,"styles":null});
