/* MailLint popup controller. No inline handlers: MV3 forbids them and CSP
 * would block them anyway. */
'use strict';

var WEB_BASE = 'https://wish3333.github.io/maillint';
var MAX_FREE_DOMAINS = 1;
var MAX_PRO_DOMAINS = 25;

var el = {
  form: document.getElementById('check-form'),
  domain: document.getElementById('domain'),
  check: document.getElementById('check'),
  status: document.getElementById('status'),
  result: document.getElementById('result'),
  grade: document.getElementById('grade'),
  scoreLine: document.getElementById('score-line'),
  summary: document.getElementById('summary'),
  meta: document.getElementById('meta'),
  areas: document.getElementById('areas'),
  spfRecord: document.getElementById('spf-record'),
  spfTree: document.getElementById('spf-tree'),
  dkimBody: document.getElementById('dkim-body'),
  dmarcRecord: document.getElementById('dmarc-record'),
  dmarcBody: document.getElementById('dmarc-body'),
  hygieneBody: document.getElementById('hygiene-body'),
  findings: document.getElementById('findings'),
  senders: document.getElementById('senders'),
  sendersList: document.getElementById('senders-list'),
  watch: document.getElementById('watch'),
  webReport: document.getElementById('web-report'),
  openOptions: document.getElementById('open-options')
};

var currentReport = null;

function esc(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function setStatus(text, kind) {
  el.status.className = 'status' + (kind ? ' ' + kind : '');
  el.status.innerHTML = text ? '<p>' + esc(text) + '</p>' : '';
}

function setLoading(domain) {
  el.result.hidden = true;
  setStatus('Checking ' + domain + ' against live DNS…', 'loading');
}

async function getLicense() {
  var stored = await chrome.storage.local.get('license');
  return stored.license && stored.license.plan === 'pro' ? { plan: 'pro' } : { plan: 'free' };
}

async function runCheck(rawDomain) {
  var domain = MailLint.normalizeDomain(rawDomain);
  if (!MailLint.isValidDomain(domain)) {
    setStatus('Enter a domain such as example.com.', 'error');
    return;
  }
  el.domain.value = domain;
  el.check.disabled = true;
  setLoading(domain);

  try {
    var report = await MailLint.checkDomain(domain);
    currentReport = report;
    await chrome.storage.local.set({ lastDomain: domain });
    render(report);
    setStatus('');
  } catch (err) {
    setStatus(err && err.message ? err.message : 'The DNS check failed. Check your connection and try again.', 'error');
  } finally {
    el.check.disabled = false;
  }
}

function areaNote(report, key) {
  if (key === 'spf') {
    var spf = report.spf;
    if (spf.status === 'missing') return 'No SPF record published.';
    if (spf.status === 'multiple') return spf.records.length + ' SPF records — receivers treat this as a permanent error.';
    var note = spf.cost + ' of ' + spf.limit + ' DNS lookups used' + (spf.voidLookups ? ', ' + spf.voidLookups + ' void' : '') + '.';
    if (spf.all) note += ' Ends with ' + spf.all + '.';
    return note;
  }
  if (key === 'dkim') {
    var dkim = report.dkim;
    if (dkim.catchAll) return 'Selector probing blocked by a catch-all record.';
    if (!dkim.selectors.length) return 'No key found at ' + dkim.probed + ' common selectors (this is not proof DKIM is off).';
    return 'Key found at ' + dkim.selectors.map(function (s) { return s.selector; }).join(', ') + '.';
  }
  if (key === 'dmarc') {
    var dmarc = report.dmarc;
    if (dmarc.status === 'missing') return 'No DMARC record published.';
    var policy = 'p=' + (dmarc.policy || 'invalid');
    if (dmarc.pct !== null) policy += ' (pct=' + dmarc.pct + ')';
    if (dmarc.inheritedFrom) policy += ' · inherited from ' + dmarc.inheritedFrom;
    return policy + ' · ' + dmarc.rua.length + ' report address' + (dmarc.rua.length === 1 ? '' : 'es') + '.';
  }
  var hyg = report.hygiene;
  var bits = [];
  bits.push(hyg.nullMx ? 'null MX (sending only)' : hyg.mx.length + ' MX record' + (hyg.mx.length === 1 ? '' : 's'));
  bits.push(hyg.dnssec ? 'DNSSEC signed' : 'no DNSSEC');
  if (hyg.mtaSts) bits.push('MTA-STS');
  return bits.join(' · ') + '.';
}

function renderTree(report) {
  var rows = (report.spf.tree || []).map(function (node) {
    var pad = '&nbsp;'.repeat(node.depth * 3);
    var hot = node.cost >= 4 ? ' hot' : '';
    var label = esc(node.raw);
    var note = node.note ? ' <span class="tree-cost">' + esc(node.note) + '</span>' : '';
    return '<div class="tree-row"><span class="tree-cost' + hot + '">+' + node.cost + '</span>' +
      '<span>' + pad + label + note + '</span></div>';
  });
  el.spfTree.innerHTML = rows.join('') || '<p>No SPF record to expand.</p>';
}

function renderFindings(report) {
  if (!report.findings.length) {
    el.findings.innerHTML = '<li class="finding"><h3>Nothing to fix</h3><p>Every check that can be made from DNS passed.</p></li>';
    return;
  }
  el.findings.innerHTML = report.findings.map(function (finding, index) {
    var showRecord = finding.fix && /:$/.test(finding.fix) && (finding.area === 'SPF' || finding.area === 'DMARC');
    var record = '';
    if (showRecord) {
      var value = finding.area === 'SPF' ? report.fixes.spf : report.fixes.dmarc;
      record = '<div class="copy-row"><code id="fix-' + index + '">' + esc(value) + '</code>' +
        '<button class="copy" type="button" data-target="fix-' + index + '" data-area="' + finding.area + '">Copy</button></div>';
    }
    return '<li class="finding ' + esc(finding.severity) + '">' +
      '<h3>' + esc(finding.title) + '</h3>' +
      '<p>' + esc(finding.detail) + '</p>' +
      (finding.fix ? '<p class="fix-label">' + esc(finding.fix) + '</p>' : '') +
      record + '</li>';
  }).join('');

  el.findings.querySelectorAll('.copy').forEach(function (button) {
    button.addEventListener('click', function () {
      var code = document.getElementById(button.getAttribute('data-target'));
      navigator.clipboard.writeText(code.textContent).then(function () {
        button.textContent = 'Copied';
        setTimeout(function () { button.textContent = 'Copy'; }, 1500);
      }).catch(function () { button.textContent = 'Select and copy'; });
    });
  });
}

function render(report) {
  el.result.hidden = false;
  el.grade.textContent = report.grade;
  el.grade.setAttribute('data-grade', report.grade);
  el.scoreLine.innerHTML = report.score + ' / 100 <span>' + esc(report.domain) + '</span>';
  el.summary.textContent = report.summary;
  el.meta.textContent = report.stats.queries + ' DNS queries · ' +
    new Date(report.checkedAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

  el.areas.innerHTML = report.areas.map(function (area) {
    return '<li class="area">' +
      '<span class="area-name"><span class="dot ' + area.status + '"></span>' + esc(area.name) + '</span>' +
      '<span class="area-points">' + area.points + '/' + area.max + '</span>' +
      '<span class="area-note">' + esc(areaNote(report, area.key)) + '</span></li>';
  }).join('');

  el.spfRecord.textContent = report.spf.record || 'No SPF record published.';
  renderTree(report);

  if (report.dkim.catchAll) {
    el.dkimBody.innerHTML = '<p>The domain answers every selector query with a single revoked record, so DKIM cannot be read from DNS here. Confirm signing in your provider console.</p>';
  } else if (!report.dkim.selectors.length) {
    el.dkimBody.innerHTML = '<p>Probed ' + report.dkim.probed + ' common selectors: ' + esc(MailLint.DKIM_SELECTORS.join(', ')) + '.</p>' +
      '<p>No key was found. A custom selector (Amazon SES, for example) will not appear here.</p>';
  } else {
    el.dkimBody.innerHTML = '<ul>' + report.dkim.selectors.map(function (s) {
      return '<li><code>' + esc(s.selector) + '._domainkey.' + esc(report.domain) + '</code> — ' +
        esc(s.keyType) + (s.revoked ? ' (revoked)' : '') + '</li>';
    }).join('') + '</ul>';
  }

  el.dmarcRecord.textContent = report.dmarc.record || 'No DMARC record published.';
  var dmarcBits = [];
  if (report.dmarc.vendors && report.dmarc.vendors.length) dmarcBits.push('Report processor: ' + report.dmarc.vendors.join(', ') + '.');
  if (report.dmarc.warnings.length) dmarcBits.push('<ul>' + report.dmarc.warnings.map(function (w) { return '<li>' + esc(w) + '</li>'; }).join('') + '</ul>');
  el.dmarcBody.innerHTML = dmarcBits.join('') || '<p>Record is well formed.</p>';

  var hyg = report.hygiene;
  el.hygieneBody.innerHTML = '<p>MX: ' + (hyg.mx.length ? hyg.mx.map(function (m) { return esc(m.host); }).join(', ') : (hyg.nullMx ? 'null MX' : 'none')) + '</p>' +
    '<p>DNSSEC: ' + (hyg.dnssec ? 'validated' : 'not validated') + ' · MTA-STS: ' + (hyg.mtaSts ? 'yes' : 'no') +
    ' · TLS-RPT: ' + (hyg.tlsRpt ? 'yes' : 'no') + ' · BIMI: ' + (hyg.bimi ? 'yes' : 'no') + '</p>';

  renderFindings(report);

  if (report.providers.length) {
    el.senders.hidden = false;
    el.sendersList.innerHTML = report.providers.map(function (p) {
      return '<li title="' + esc(p.evidence.join('; ')) + '">' + esc(p.name) + '</li>';
    }).join('');
  } else {
    el.senders.hidden = true;
  }

  el.webReport.href = WEB_BASE + '/?domain=' + encodeURIComponent(report.domain);
}

async function addWatch() {
  if (!currentReport) return;
  var stored = await chrome.storage.local.get(['watchlist']);
  var watchlist = stored.watchlist || [];
  var license = await getLicense();
  var limit = license.plan === 'pro' ? MAX_PRO_DOMAINS : MAX_FREE_DOMAINS;

  if (watchlist.some(function (w) { return w.domain === currentReport.domain; })) {
    setStatus(currentReport.domain + ' is already monitored.', '');
    return;
  }
  if (watchlist.length >= limit) {
    setStatus('Monitoring is full (' + limit + ' domain' + (limit === 1 ? '' : 's') + ' on ' + (license.plan === 'pro' ? 'Pro' : 'the free build') + '). Open Settings to manage it.', 'error');
    return;
  }

  watchlist.push({
    domain: currentReport.domain,
    addedAt: new Date().toISOString(),
    lastScore: currentReport.score,
    lastGrade: currentReport.grade,
    checkedAt: currentReport.checkedAt,
    history: [{ at: currentReport.checkedAt, score: currentReport.score, grade: currentReport.grade }]
  });
  await chrome.storage.local.set({ watchlist: watchlist });
  chrome.runtime.sendMessage({ type: 'watchlist-updated' });
  setStatus('Monitoring ' + currentReport.domain + '. MailLint re-checks it in the background and shows the worst grade on the toolbar badge.', '');
}

function init() {
  el.form.addEventListener('submit', function (event) {
    event.preventDefault();
    runCheck(el.domain.value);
  });

  el.watch.addEventListener('click', addWatch);

  el.openOptions.addEventListener('click', function () {
    if (chrome.runtime.openOptionsPage) chrome.runtime.openOptionsPage();
  });

  chrome.storage.local.get(['lastDomain']).then(function (stored) {
    chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
      var tabUrl = tabs && tabs[0] && tabs[0].url ? tabs[0].url : '';
      var fromTab = '';
      try { fromTab = MailLint.normalizeDomain(new URL(tabUrl).hostname); } catch (e) { fromTab = ''; }
      var initial = fromTab && MailLint.isValidDomain(fromTab) ? fromTab : (stored.lastDomain || '');
      el.domain.value = initial;
      if (initial) runCheck(initial);
      else el.domain.focus();
    });
  });
}

document.addEventListener('DOMContentLoaded', init);
