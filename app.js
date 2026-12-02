/* MailLint web tool controller. Shares the same engine as the extension. */
'use strict';

(function () {
  var el = {
    form: document.getElementById('check-form'),
    domain: document.getElementById('domain'),
    check: document.getElementById('check'),
    status: document.getElementById('status'),
    result: document.getElementById('result'),
    grade: document.getElementById('grade'),
    score: document.getElementById('score'),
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
    copyLink: document.getElementById('copy-link'),
    shareNote: document.getElementById('share-note')
  };

  function esc(value) {
    return String(value == null ? '' : value)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function setStatus(text, kind) {
    el.status.className = 'status' + (kind ? ' ' + kind : '');
    el.status.textContent = text || '';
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
      if (!dkim.selectors.length) return 'No key found at ' + dkim.probed + ' common selectors (not proof DKIM is off).';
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
    el.spfTree.innerHTML = (report.spf.tree || []).map(function (node) {
      var pad = '&nbsp;'.repeat(node.depth * 3);
      var hot = node.cost >= 4 ? ' hot' : '';
      var note = node.note ? ' <span style="color:#64748b">' + esc(node.note) + '</span>' : '';
      return '<div class="tree-row"><span class="tree-cost' + hot + '">+' + node.cost + '</span><span>' + pad + esc(node.raw) + note + '</span></div>';
    }).join('') || '<p>No SPF record to expand.</p>';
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
          '<button class="copy" type="button" data-target="fix-' + index + '">Copy</button></div>';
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
          setTimeout(function () { button.textContent = 'Copy'; }, 1600);
        }).catch(function () { button.textContent = 'Select and copy'; });
      });
    });
  }

  function render(report) {
    el.result.hidden = false;
    el.grade.textContent = report.grade;
    el.grade.setAttribute('data-grade', report.grade);
    el.score.textContent = report.score;
    el.summary.textContent = report.summary;
    el.meta.textContent = report.domain + ' · ' + report.stats.queries + ' DNS queries · ' + new Date(report.checkedAt).toLocaleString();

    el.areas.innerHTML = report.areas.map(function (area) {
      return '<li class="area"><div class="area-top"><span class="dot ' + area.status + '"></span>' +
        '<span class="area-name">' + esc(area.name) + '</span>' +
        '<span class="area-points">' + area.points + '/' + area.max + '</span></div>' +
        '<p class="area-note">' + esc(areaNote(report, area.key)) + '</p></li>';
    }).join('');

    el.spfRecord.textContent = report.spf.record || 'No SPF record published.';
    renderTree(report);

    if (report.dkim.catchAll) {
      el.dkimBody.innerHTML = '<p>The domain answers every selector query with a single revoked record, so DKIM cannot be read from DNS here. Confirm signing in your provider console.</p>';
    } else if (!report.dkim.selectors.length) {
      el.dkimBody.innerHTML = '<p>Probed ' + report.dkim.probed + ' common selectors: ' + esc(MailLint.DKIM_SELECTORS.join(', ')) + '.</p><p>No key was found. A custom selector (Amazon SES, for example) will not appear here.</p>';
    } else {
      el.dkimBody.innerHTML = '<ul>' + report.dkim.selectors.map(function (s) {
        return '<li><code>' + esc(s.selector) + '._domainkey.' + esc(report.domain) + '</code> — ' + esc(s.keyType) + (s.revoked ? ' (revoked)' : '') + '</li>';
      }).join('') + '</ul>';
    }

    el.dmarcRecord.textContent = report.dmarc.record || 'No DMARC record published.';
    var dmarcBits = [];
    if (report.dmarc.vendors && report.dmarc.vendors.length) dmarcBits.push('<p>Report processor: ' + esc(report.dmarc.vendors.join(', ')) + '.</p>');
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
  }

  function setShareLink(domain) {
    try {
      var url = new URL(window.location.href);
      url.searchParams.set('domain', domain);
      window.history.replaceState({}, '', url.toString());
    } catch (err) { /* file:// or a blocked history API: ignore */ }
  }

  async function run(raw) {
    var domain = MailLint.normalizeDomain(raw);
    if (!MailLint.isValidDomain(domain)) {
      setStatus('Enter a domain such as example.com.', 'error');
      return;
    }
    el.domain.value = domain;
    el.check.disabled = true;
    setStatus('Checking ' + domain + ' against live DNS…', 'loading');
    try {
      var report = await MailLint.checkDomain(domain);
      render(report);
      setShareLink(domain);
      setStatus('');
    } catch (err) {
      setStatus(err && err.message ? err.message : 'The DNS check failed. Try again in a moment.', 'error');
    } finally {
      el.check.disabled = false;
    }
  }

  el.form.addEventListener('submit', function (event) {
    event.preventDefault();
    run(el.domain.value);
  });

  el.copyLink.addEventListener('click', function () {
    navigator.clipboard.writeText(window.location.href).then(function () {
      el.shareNote.textContent = 'Link copied.';
      setTimeout(function () { el.shareNote.textContent = ''; }, 2000);
    }).catch(function () { el.shareNote.textContent = 'Copy the address bar URL.'; });
  });

  var params = new URLSearchParams(window.location.search);
  var initial = params.get('domain') || '';
  if (initial) {
    el.domain.value = MailLint.normalizeDomain(initial);
    run(initial);
  }
})();
