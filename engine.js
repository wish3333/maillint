/*!
 * MailLint engine — DNS-level email authentication audit (SPF, DKIM, DMARC)
 *
 * Runs entirely in the browser. Every DNS record is fetched over DNS-over-HTTPS
 * straight from Cloudflare's public resolver (1.1.1.1). No MailLint server is
 * involved, and nothing but the domain name leaves the browser.
 *
 * Design notes:
 *  - Deliberately dependency-free so the same file runs in the extension popup,
 *    in the static web tool (classic <script>, works from file://) and in Node
 *    for testing.
 *  - The SPF part is a real recursive evaluator (RFC 7208 §4.6.4), not a regex:
 *    the "10 DNS lookup" limit is only meaningful when includes are expanded.
 *  - Nothing is asserted that was not read from DNS. When a check cannot be
 *    completed (unknown DKIM selector, macro in an exists: term), the result is
 *    reported as "unknown", never as a pass.
 */
(function (root) {
  'use strict';

  var DOH_ENDPOINT = 'https://cloudflare-dns.com/dns-query';
  /* Public resolvers used in order. The second is a fallback for networks that
   * block or break Cloudflare's endpoint; both speak the same JSON API. */
  var DOH_PROVIDERS = [
    { name: 'Cloudflare 1.1.1.1', build: function (n, t) { return 'https://cloudflare-dns.com/dns-query?name=' + encodeURIComponent(n) + '&type=' + t; }, accept: 'application/dns-json' },
    { name: 'Google Public DNS', build: function (n, t) { return 'https://dns.google/resolve?name=' + encodeURIComponent(n) + '&type=' + t; }, accept: 'application/json' }
  ];
  var SPF_LOOKUP_LIMIT = 10;
  var SPF_VOID_LIMIT = 2;
  var MAX_DEPTH = 10;
  var MAX_QUERIES = 160;

  /* Common DKIM selectors worth probing. DNS cannot be enumerated, so this is
   * a best-effort list of selectors published by the providers below. A miss
   * is reported as "not found among probed selectors", never as "no DKIM". */
  var DKIM_SELECTORS = [
    'google', 'selector1', 'selector2', 's1', 's2', 'k1', 'k2', 'hs1', 'hs2',
    'pm', 'zoho', 'smtp', 'mail', 'email', 'dkim', 'dk1', 'dk2', 'default',
    'mandrill', 'resend', 'shopify', 'klaviyo', 'cm', 'mailchimp'
  ];

  /* Mail providers / senders, matched against MX hosts, SPF include targets and
   * discovered DKIM selectors. Names are the vendors' own. */
  var PROVIDERS = [
    { name: 'Google Workspace / Gmail', mx: /(^|\.)google(mail)?\.com$|(^|\.)google\.com$/i, include: /(^|\.)_spf\.google\.com$|(^|\.)google\.com$/i, selectors: ['google'] },
    { name: 'Microsoft 365 / Outlook', mx: /(^|\.)outlook\.com$|(^|\.)protection\.outlook\.com$|(^|\.)hotmail\.com$/i, include: /(^|\.)spf\.protection\.outlook\.com$|(^|\.)outlook\.com$/i, selectors: ['selector1', 'selector2'] },
    { name: 'Zoho Mail', mx: /(^|\.)zoho\.(com|eu|in|com\.cn)$/i, include: /(^|\.)zoho\.(com|eu|in)$/i, selectors: ['zoho'] },
    { name: 'Proofpoint', mx: /(^|\.)pphosted\.com$|proofpoint/i },
    { name: 'Mimecast', mx: /(^|\.)mimecast\.com$/i },
    { name: 'Barracuda', mx: /(^|\.)barracudanetworks\.com$/i },
    { name: 'Fastmail', mx: /(^|\.)messagingengine\.com$/i, include: /(^|\.)spf\.messagingengine\.com$/i },
    { name: 'Rackspace Email', mx: /(^|\.)emailsrvr\.com$/i },
    { name: 'Yahoo / AOL Mail', mx: /(^|\.)yahoodns\.net$/i },
    { name: 'Apple iCloud Mail', mx: /(^|\.)icloud\.com$/i, include: /(^|\.)icloud\.com$/i },
    { name: 'GoDaddy / Secureserver', mx: /(^|\.)secureserver\.net$/i, include: /(^|\.)secureserver\.net$/i },
    { name: 'Titan Email', mx: /(^|\.)titan\.email$/i },
    { name: 'Cloudflare Email Routing', mx: /(^|\.)cloudflare\.com$/i, include: /(^|\.)cloudflare\.com$/i },
    { name: 'ImprovMX', mx: /(^|\.)improvmx\.com$/i, include: /(^|\.)improvmx\.com$/i },
    { name: 'Workspace ONE / other', mx: null, include: null, skip: true },
    { name: 'Mailchimp / Mandrill', include: /(^|\.)mcsv\.net$|(^|\.)mailchimp\.com$/i, selectors: ['k1', 'mandrill'] },
    { name: 'Klaviyo', include: /(^|\.)klaviyo\.com$/i, selectors: ['klaviyo'] },
    { name: 'SendGrid', include: /(^|\.)sendgrid\.(net|com)$/i, selectors: ['s1', 's2'] },
    { name: 'Mailgun', include: /(^|\.)mailgun\.(org|net|com)$/i, selectors: ['smtp', 'k1'] },
    { name: 'HubSpot', include: /(^|\.)hubspot(email|\.com)?$|hs-senders/i, selectors: ['hs1', 'hs2'] },
    { name: 'Salesforce Marketing Cloud', include: /salesforce|exacttarget|marketingcloud/i },
    { name: 'Amazon SES', include: /(^|\.)amazonses\.com$/i },
    { name: 'Brevo (Sendinblue)', include: /(^|\.)sendinblue\.com$|(^|\.)brevo\.com$/i },
    { name: 'Postmark', include: /(^|\.)spf\.mtasv\.net$|(^|\.)postmarkapp\.com$/i, selectors: ['pm'] },
    { name: 'Shopify Email', include: /(^|\.)shopify\.com$|shopifyemail/i, selectors: ['shopify'] },
    { name: 'Resend', include: /(^|\.)resend\.com$/i, selectors: ['resend'] },
    { name: 'ActiveCampaign', include: /(^|\.)acems[a-z0-9]*\.com$|activecampaign/i },
    { name: 'Constant Contact', include: /(^|\.)ctct\.me$|constantcontact/i },
    { name: 'Campaign Monitor', include: /(^|\.)cmail[0-9]*\.com$|createsend/i, selectors: ['cm'] },
    { name: 'MailerLite', include: /(^|\.)mailerlite\.com$/i },
    { name: 'Drip', include: /(^|\.)drip\.com$/i },
    { name: 'Customer.io', include: /(^|\.)customer\.io$/i },
    { name: 'Braze', include: /(^|\.)braze\.com$/i },
    { name: 'Iterable', include: /(^|\.)iterable\.com$/i },
    { name: 'Intercom', include: /(^|\.)intercom\.(io|com)$/i },
    { name: 'Wix', include: /(^|\.)wix\.com$/i },
    { name: 'Squarespace', include: /(^|\.)squarespace\.com$/i },
    { name: 'Naver', mx: /(^|\.)naver\.com$/i, include: /(^|\.)naver\.com$/i },
    { name: 'Kakao / Daum', mx: /(^|\.)daum\.net$/i, include: /(^|\.)daum\.net$/i }
  ].filter(function (p) { return !p.skip; });

  /* DMARC report processors seen in rua= addresses. */
  var DMARC_VENDORS = [
    { name: 'dmarcian', re: /dmarcian\.com$/i },
    { name: 'EasyDMARC', re: /easydmarc\.(com|io)$/i },
    { name: 'Valimail', re: /valimail\.com$/i },
    { name: 'Agari (Fortra)', re: /agari\.com$/i },
    { name: 'Proofpoint', re: /proofpoint\.com$/i },
    { name: 'Mailhardener', re: /mailhardener\.com$/i },
    { name: 'PowerDMARC', re: /powerdmarc\.com$/i },
    { name: 'Red Sift', re: /redsift\.(com|io)$/i },
    { name: 'DMARCLY', re: /dmarcly\.com$/i },
    { name: 'URIports', re: /uriports\.com$/i },
    { name: 'Postmark', re: /postmarkapp\.com$/i }
  ];

  /* Public suffixes with more than one label. A pragmatic subset: enough that
   * example.co.uk is not mistaken for the organisational domain "co.uk". */
  var MULTI_LABEL_SUFFIXES = [
    'co.uk', 'org.uk', 'me.uk', 'ltd.uk', 'plc.uk', 'ac.uk', 'gov.uk',
    'com.au', 'net.au', 'org.au', 'edu.au', 'co.nz', 'net.nz', 'org.nz',
    'co.jp', 'ne.jp', 'or.jp', 'co.kr', 'or.kr', 'com.br', 'com.mx', 'com.ar',
    'com.co', 'com.tr', 'com.cn', 'com.tw', 'com.sg', 'com.hk', 'co.in',
    'net.in', 'org.in', 'co.za', 'com.pl', 'com.ua', 'co.il', 'com.my',
    'com.ph', 'co.th', 'com.vn', 'com.sa', 'com.eg', 'com.ng'
  ];

  /* ------------------------------------------------------------------ utils */

  function normalizeDomain(input) {
    if (!input) return '';
    var value = String(input).trim().toLowerCase();
    value = value.replace(/^[a-z][a-z0-9+.-]*:\/\//, ''); // scheme
    value = value.split('/')[0].split('?')[0].split('#')[0];
    value = value.split('@').pop();                      // email address → domain
    value = value.replace(/:\d+$/, '');                  // port
    value = value.replace(/\.+$/, '');                   // trailing dot
    if (value.indexOf('www.') === 0) value = value.slice(4);
    return value;
  }

  function isValidDomain(domain) {
    if (!domain || domain.length > 253) return false;
    if (domain.indexOf('.') === -1) return false;
    return /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(domain);
  }

  /* Records reference hosts such as _spf.google.com or _domainkey hosts, whose
   * labels legitimately start with an underscore, so SPF targets get a looser
   * check than user input. */
  function isHostname(name) {
    if (!name || name.length > 253 || name.indexOf('.') === -1) return false;
    var labels = name.split('.');
    for (var i = 0; i < labels.length; i += 1) {
      var label = labels[i];
      if (i === labels.length - 1) {
        if (!/^([a-z]{2,}|xn--[a-z0-9-]+)$/i.test(label)) return false;
      } else if (!/^[a-z0-9_]([a-z0-9_-]*[a-z0-9])?$/i.test(label)) {
        return false;
      }
    }
    return true;
  }

  function orgDomain(domain) {
    var labels = domain.split('.');
    if (labels.length <= 2) return domain;
    var lastTwo = labels.slice(-2).join('.');
    if (MULTI_LABEL_SUFFIXES.indexOf(lastTwo) !== -1 && labels.length >= 3) {
      return labels.slice(-3).join('.');
    }
    return lastTwo;
  }

  function cleanDomainCandidate(value) {
    return String(value || '')
      .replace(/^\+/, '')
      .replace(/^ip4:|^ip6:/i, '')
      .replace(/\/\/\d+$/, '')
      .replace(/\/\d+$/, '')
      .replace(/\.+$/, '')
      .toLowerCase();
  }

  /* -------------------------------------------------------------------- DNS */

  function createState() {
    return { queries: 0, cache: new Map(), truncated: false };
  }

  function unquoteTxt(data) {
    var parts = String(data).match(/"((?:[^"\\]|\\.)*)"/g);
    if (!parts || !parts.length) return String(data).trim();
    return parts.map(function (p) {
      return p.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, '\\');
    }).join('');
  }

  function dnsQuery(name, type, state) {
    var key = type + ':' + name;
    if (state.cache.has(key)) return state.cache.get(key);

    var promise;
    if (state.queries >= MAX_QUERIES) {
      state.truncated = true;
      promise = Promise.resolve({ status: -1, answers: [], ad: false, limited: true });
    } else {
      state.queries += 1;
      // Cloudflare DoH JSON API; Accept header is required by the endpoint.
      promise = fetchWithFallback(name, type).then(function (json) {
        if (json.__resolver && !state.resolver) state.resolver = json.__resolver;
        return {
          status: typeof json.Status === 'number' ? json.Status : -1,
          answers: (json.Answer || []).map(function (a) {
            return { name: a.name, type: a.type, ttl: a.TTL, data: a.data };
          }),
          ad: !!json.AD,
          resolver: json.__resolver
        };
      });
    }
    state.cache.set(key, promise);
    return promise;
  }

  function fetchWithFallback(name, type) {
    var lastError = null;
    var index = 0;

    function attempt() {
      var provider = DOH_PROVIDERS[index];
      return fetch(provider.build(name, type), {
        headers: { 'Accept': provider.accept },
        cache: 'no-store'
      }).then(function (res) {
        if (!res.ok) throw new Error(provider.name + ' returned HTTP ' + res.status);
        return res.json();
      }).then(function (json) {
        if (json && typeof json.__resolver === 'undefined') json.__resolver = provider.name;
        return json;
      }).catch(function (err) {
        lastError = err;
        index += 1;
        if (index < DOH_PROVIDERS.length) return attempt();
        throw new Error('Could not reach a DNS resolver. ' + (lastError && lastError.message ? lastError.message : ''));
      });
    }

    return attempt();
  }

  function txtRecords(name, state) {
    return dnsQuery(name, 'TXT', state).then(function (res) {
      return res.answers.filter(function (a) { return a.type === 16; })
        .map(function (a) { return unquoteTxt(a.data); });
    });
  }

  function isSpfRecord(record) { return /^v=spf1(\s|$)/i.test(record.trim()); }
  function isDmarcRecord(record) { return /^v=DMARC1\s*;/i.test(record.trim()) || /^v=DMARC1$/i.test(record.trim()); }

  /* -------------------------------------------------------------------- SPF */

  function parseSpf(record) {
    var tokens = record.trim().split(/\s+/);
    var terms = [];
    for (var i = 1; i < tokens.length; i += 1) {
      var raw = tokens[i];
      if (!raw) continue;
      var qualifier = '+';
      var body = raw;
      if ('+-~?'.indexOf(body.charAt(0)) !== -1) {
        qualifier = body.charAt(0);
        body = body.slice(1);
      }
      var eq = body.indexOf('=');
      if (eq > 0 && !/^ip[46]:/i.test(body)) {
        terms.push({ kind: 'modifier', name: body.slice(0, eq).toLowerCase(), value: body.slice(eq + 1), raw: raw });
        continue;
      }
      var colon = body.indexOf(':');
      var mech = (colon === -1 ? body : body.slice(0, colon)).toLowerCase();
      var value = colon === -1 ? '' : body.slice(colon + 1);
      var slash = mech.indexOf('/');
      if (slash !== -1) mech = mech.slice(0, slash); // a/24, mx//64
      terms.push({ kind: 'mechanism', mech: mech, value: value, qualifier: qualifier, raw: raw });
    }
    return terms;
  }

  var LOOKUP_MECHS = { include: 1, a: 1, mx: 1, ptr: 1, exists: 1 };

  function analyzeSpfDomain(domain, state, ctx) {
    ctx = ctx || { seen: [], depth: 0 };
    var node = {
      domain: domain,
      record: null,
      status: 'missing',   // ok | missing | multiple | invalid | loop | limited
      terms: [],
      cost: 0,             // DNS lookups consumed by this record, includes expanded
      voidLookups: 0,
      errors: [],
      warnings: [],
      all: null
    };

    if (ctx.seen.indexOf(domain) !== -1) {
      node.status = 'loop';
      node.errors.push('Include loop: ' + domain + ' is already being evaluated.');
      return Promise.resolve(node);
    }
    if (ctx.depth > MAX_DEPTH) {
      node.status = 'invalid';
      node.errors.push('Include chain deeper than ' + MAX_DEPTH + ' levels.');
      return Promise.resolve(node);
    }
    var nextCtx = { seen: ctx.seen.concat([domain]), depth: ctx.depth + 1 };

    return txtRecords(domain, state).then(function (records) {
      var spf = records.filter(isSpfRecord);
      if (!spf.length) {
        node.status = 'missing';
        return node;
      }
      if (spf.length > 1) {
        node.status = 'multiple';
        node.records = spf;
        node.record = spf[0];
        node.errors.push(spf.length + ' SPF records exist at ' + domain + '. Receivers treat this as a permanent error (permerror).');
      } else {
        node.record = spf[0];
        node.status = 'ok';
      }

      var terms = parseSpf(node.record);
      var hasAll = terms.some(function (t) { return t.kind === 'mechanism' && t.mech === 'all'; });
      var redirect = terms.filter(function (t) { return t.kind === 'modifier' && t.name === 'redirect'; })[0];
      var jobs = [];

      terms.forEach(function (term) {
        var item = {
          raw: term.raw,
          kind: term.kind,
          mech: term.mech || term.name,
          qualifier: term.qualifier || '',
          value: term.value || '',
          cost: 0,
          child: null,
          note: ''
        };
        if (term.kind === 'mechanism') {
          if (term.mech === 'all') {
            node.all = term.qualifier + 'all';
            item.note = qualifierText(term.qualifier);
          } else if (term.mech === 'include') {
            var target = cleanDomainCandidate(term.value);
            item.cost = 1;
            if (!isHostname(target)) {
              item.note = 'Invalid include target: ' + term.value;
              node.errors.push('include:' + term.value + ' is not a valid domain name.');
            } else {
              jobs.push(analyzeSpfDomain(target, state, nextCtx).then(function (child) {
                item.child = child;
                item.cost = 1 + child.cost;
                node.voidLookups += child.voidLookups;
                node.errors = node.errors.concat(child.errors.map(function (e) { return 'include:' + target + ' → ' + e; }));
                if (child.status === 'missing') {
                  item.note = 'No SPF record at ' + target + ' (void lookup). Receivers treat this include as a permanent error.';
                  node.voidLookups += 1;
                } else if (child.status === 'loop') {
                  item.note = 'Include loop through ' + target + '.';
                }
                return item;
              }));
            }
          } else if (LOOKUP_MECHS[term.mech]) {
            item.cost = 1;
            var host = cleanDomainCandidate(term.value) || domain;
            if (term.mech === 'exists' && host.indexOf('%') !== -1) {
              item.note = 'Macro in exists: cannot be evaluated without the sender IP. Counted as 1 lookup.';
            } else if (isHostname(host)) {
              var qtype = term.mech === 'mx' ? 'MX' : 'A';
              jobs.push(dnsQuery(host, qtype, state).then(function (res) {
                if (res.limited) return item;
                var relevant = res.answers.filter(function (a) {
                  return qtype === 'MX' ? a.type === 15 : a.type === 1 || a.type === 5;
                });
                if (!relevant.length) {
                  node.voidLookups += 1;
                  item.note = host + ' has no ' + qtype + ' record (void lookup).';
                }
                return item;
              }));
            }
          } else if (term.mech === 'exp') {
            item.note = 'Explanation record; not counted against the lookup limit.';
          } else if (term.mech === 'ip4' || term.mech === 'ip6') {
            item.note = 'IP range; no DNS lookup.';
          } else {
            item.note = 'Unknown mechanism "' + term.mech + '".';
            node.warnings.push('Unknown mechanism in SPF record: ' + term.raw);
          }
        } else if (term.name === 'redirect') {
          var redirectTarget = cleanDomainCandidate(term.value);
          item.cost = 1;
          if (hasAll) {
            item.note = 'Ignored: redirect= has no effect when an all mechanism is present.';
            node.warnings.push('redirect= is ignored because the record already ends with ' + node.all + '.');
            item.cost = 0;
          } else if (!isHostname(redirectTarget)) {
            item.note = 'Invalid redirect target: ' + term.value;
            node.errors.push('redirect=' + term.value + ' is not a valid domain name.');
          } else {
            jobs.push(analyzeSpfDomain(redirectTarget, state, nextCtx).then(function (child) {
              item.child = child;
              item.cost = 1 + child.cost;
              node.voidLookups += child.voidLookups;
              node.errors = node.errors.concat(child.errors.map(function (e) { return 'redirect=' + redirectTarget + ' → ' + e; }));
              if (child.status === 'missing') item.note = 'No SPF record at ' + redirectTarget + ' (void lookup).';
              return item;
            }));
          }
        } else if (term.name === 'exp') {
          item.note = 'Explanation record; not counted against the lookup limit.';
        } else {
          item.note = 'Unknown modifier "' + term.name + '".';
        }
        node.terms.push(item);
      });

      return Promise.all(jobs).then(function () {
        node.cost = node.terms.reduce(function (sum, t) { return sum + (t.cost || 0); }, 0);
        if (node.status === 'ok' && node.cost > SPF_LOOKUP_LIMIT) {
          node.status = 'over-limit';
        }
        if (node.voidLookups > SPF_VOID_LIMIT && node.status === 'ok') {
          node.warnings.push(node.voidLookups + ' void lookups (limit is ' + SPF_VOID_LIMIT + ').');
        }
        if (!hasAll && !redirect && node.status === 'ok') {
          node.warnings.push('The record has no "all" mechanism and no redirect=. The result will be a neutral result rather than a fail.');
        }
        return node;
      });
    });
  }

  function qualifierText(q) {
    if (q === '-') return 'Hard fail: mail not listed here is rejected.';
    if (q === '~') return 'Soft fail: mail not listed here is marked as suspicious (usually still delivered to spam).';
    if (q === '?') return 'Neutral: no claim is made about mail not listed here.';
    return 'Pass (+all): every sender is authorised. This does not protect the domain.';
  }

  function flattenTree(node, out, depth) {
    out = out || [];
    depth = depth || 0;
    if (!node) return out;
    (node.terms || []).forEach(function (term) {
      var target = term.child;
      out.push({
        depth: depth,
        raw: term.raw,
        cost: term.cost || 0,
        domain: target ? target.domain : '',
        note: term.note || ''
      });
      if (target) flattenTree(target, out, depth + 1);
    });
    return out;
  }

  /* ------------------------------------------------------------------ DMARC */

  function parseDmarc(record) {
    var tags = {};
    String(record).split(';').forEach(function (chunk) {
      var part = chunk.trim();
      if (!part) return;
      var eq = part.indexOf('=');
      if (eq === -1) return;
      tags[part.slice(0, eq).trim().toLowerCase()] = part.slice(eq + 1).trim();
    });
    return tags;
  }

  function checkDmarc(domain, state) {
    var org = orgDomain(domain);
    var result = {
      status: 'missing',          // ok | missing | invalid | multiple | inherited
      record: null,
      records: [],
      tags: {},
      policy: null,
      subdomainPolicy: null,
      pct: null,
      rua: [],
      target: '_dmarc.' + domain,
      inheritedFrom: null,
      errors: [],
      warnings: []
    };

    function read(name) {
      return txtRecords(name, state).then(function (records) {
        return records.filter(isDmarcRecord);
      });
    }

    return read('_dmarc.' + domain).then(function (records) {
      if (records.length) return records;
      if (org === domain) return [];
      return read('_dmarc.' + org).then(function (orgRecords) {
        if (orgRecords.length) {
          result.inheritedFrom = org;
          result.target = '_dmarc.' + org;
        }
        return orgRecords;
      });
    }).then(function (records) {
      result.records = records;
      if (!records.length) return result;
      if (records.length > 1) {
        result.status = 'multiple';
        result.errors.push(records.length + ' DMARC records found at ' + result.target + '. Receivers ignore all of them; publish exactly one.');
      } else {
        result.status = result.inheritedFrom ? 'inherited' : 'ok';
      }
      var record = records[0];
      result.record = record;
      var tags = parseDmarc(record);
      result.tags = tags;

      if (!tags.p) {
        result.status = 'invalid';
        result.errors.push('The record has no p= tag, which is required.');
      } else if (['none', 'quarantine', 'reject'].indexOf(tags.p.toLowerCase()) === -1) {
        result.status = 'invalid';
        result.errors.push('Unknown p=' + tags.p + '. Valid values are none, quarantine and reject.');
      } else {
        result.policy = tags.p.toLowerCase();
      }

      if (tags.sp) {
        if (['none', 'quarantine', 'reject'].indexOf(tags.sp.toLowerCase()) === -1) {
          result.warnings.push('Unknown sp=' + tags.sp + '; subdomain policy will not be applied.');
        } else {
          result.subdomainPolicy = tags.sp.toLowerCase();
        }
      }

      if (typeof tags.pct !== 'undefined') {
        var pct = parseInt(tags.pct, 10);
        if (isNaN(pct) || pct < 0 || pct > 100) {
          result.warnings.push('pct=' + tags.pct + ' is outside 0-100 and will be treated as 100.');
        } else {
          result.pct = pct;
          if (pct < 100) {
            result.warnings.push('pct=' + pct + ': the policy is only applied to ' + pct + '% of failing mail.');
          }
        }
      }

      if (tags.rua) {
        result.rua = tags.rua.split(',').map(function (s) { return s.trim(); }).filter(Boolean);
        var invalid = result.rua.filter(function (u) { return !/^mailto:[^@\s]+@[^@\s]+\.[^@\s]+/i.test(u); });
        if (invalid.length) result.warnings.push('These rua= addresses are not valid mailto: URIs: ' + invalid.join(', '));
      } else {
        result.warnings.push('No rua= address: no aggregate reports are requested, so you will not see who is sending as your domain.');
      }

      if (tags.adkim && tags.adkim.toLowerCase() !== 's') {
        result.warnings.push('adkim=' + tags.adkim + ': DKIM alignment is relaxed, so a subdomain of the From: domain can pass.');
      }
      if (tags.aspf && tags.aspf.toLowerCase() !== 's') {
        result.warnings.push('aspf=' + tags.aspf + ': SPF alignment is relaxed.');
      }
      if (tags.p === 'none') {
        result.warnings.push('p=none is monitoring only: receivers still deliver forged mail.');
        if (tags.rua) {
          result.warnings.push('Once the rua= reports look clean (usually 2-4 weeks), move to p=quarantine, then p=reject.');
        }
      }
      if (tags.fo) result.tags.fo = tags.fo;

      result.vendors = [];
      result.rua.forEach(function (uri) {
        var host = (uri.split('@')[1] || '').split('!')[0].replace(/>$/, '');
        DMARC_VENDORS.forEach(function (v) {
          if (v.re.test(host) && result.vendors.indexOf(v.name) === -1) result.vendors.push(v.name);
        });
      });
      return result;
    });
  }

  /* ------------------------------------------------------------------- DKIM */

  function probeDkim(domain, state, extraSelectors) {
    var selectors = DKIM_SELECTORS.slice();
    (extraSelectors || []).forEach(function (s) {
      var clean = String(s).trim().toLowerCase();
      if (clean && selectors.indexOf(clean) === -1) selectors.push(clean);
    });

    var found = [];
    var index = 0;
    var concurrency = 6;

    function worker() {
      if (index >= selectors.length) return Promise.resolve();
      var selector = selectors[index++];
      var name = selector + '._domainkey.' + domain;
      return txtRecords(name, state).then(function (records) {
        var keys = records.filter(function (r) { return /(^|;)\s*p\s*=/i.test(r) || /^v=DKIM1/i.test(r.trim()); });
        if (keys.length) {
          var merged = keys.join(';');
          var pMatch = /(^|;)\s*p\s*=\s*([^;]*)/i.exec(merged);
          var kMatch = /(^|;)\s*k\s*=\s*([^;]*)/i.exec(merged);
          found.push({
            selector: selector,
            keyType: kMatch ? kMatch[2].trim().toLowerCase() : 'rsa',
            revoked: !!(pMatch && pMatch[2].trim() === ''),
            record: keys[0]
          });
        }
        return worker();
      }).catch(function () { return worker(); });
    }

    var workers = [];
    for (var i = 0; i < concurrency; i += 1) workers.push(worker());

    return Promise.all(workers).then(function () {
      var uniqueRecords = Array.from(new Set(found.map(function (f) { return f.record; })));
      var catchAll = found.length >= 3 && uniqueRecords.length === 1 && found.every(function (f) { return f.revoked; });
      return {
        status: catchAll ? 'wildcard' : (found.length ? 'ok' : 'unknown'),
        probed: selectors.length,
        selectors: catchAll ? [] : found.sort(function (a, b) { return a.selector.localeCompare(b.selector); }),
        revoked: found.filter(function (f) { return f.revoked; }).map(function (f) { return f.selector; }),
        catchAll: catchAll,
        warnings: []
      };
    });
  }

  /* ---------------------------------------------------------------- Hygiene */

  function checkHygiene(domain, state) {
    var result = { mx: [], nullMx: false, dnssec: false, mtaSts: false, tlsRpt: false, bimi: false, warnings: [] };

    return dnsQuery(domain, 'MX', state).then(function (res) {
      result.dnssec = !!res.ad;
      var raw = res.answers.filter(function (a) { return a.type === 15; })
        .map(function (a) {
          var parts = String(a.data).trim().split(/\s+/);
          return { priority: parseInt(parts[0], 10), host: (parts[1] || '').replace(/\.$/, '').toLowerCase() };
        });
      result.nullMx = raw.some(function (r) { return r.host === '' || r.host === '.'; });
      result.mx = raw.filter(function (r) { return r.host && r.host !== '.'; });
      return Promise.all([
        txtRecords('_mta-sts.' + domain, state),
        txtRecords('_smtp._tls.' + domain, state),
        txtRecords('default._bimi.' + domain, state)
      ]);
    }).then(function (records) {
      result.mtaSts = records[0].some(function (r) { return /^v=STSv1/i.test(r.trim()); });
      result.tlsRpt = records[1].some(function (r) { return /^v=TLSRPTv1/i.test(r.trim()); });
      result.bimi = records[2].some(function (r) { return /^v=BIMI1/i.test(r.trim()); });
      return result;
    });
  }

  /* --------------------------------------------------------------- Providers */

  function detectProviders(report) {
    var hits = new Map();
    function add(name, evidence) {
      if (!hits.has(name)) hits.set(name, []);
      if (hits.get(name).indexOf(evidence) === -1) hits.get(name).push(evidence);
    }
    var mxHosts = (report.hygiene.mx || []).map(function (m) { return m.host; });
    var nodes = (report.spf.tree || []).filter(function (t) { return t.child; });
    var includeDomains = (report.spf.tree || []).map(function (t) { return t.domain; }).filter(Boolean);
    var selectors = (report.dkim.selectors || []).map(function (s) { return s.selector; });

    PROVIDERS.forEach(function (p) {
      if (p.mx) mxHosts.forEach(function (host) { if (p.mx.test(host)) add(p.name, 'receives mail (MX ' + host + ')'); });
      if (p.include) includeDomains.forEach(function (d) { if (p.include.test(d)) add(p.name, 'authorised in SPF (include:' + d + ')'); });
      if (p.selectors) selectors.forEach(function (s) { if (p.selectors.indexOf(s) !== -1) add(p.name, 'DKIM selector "' + s + '"'); });
    });

    return Array.from(hits.entries()).map(function (entry) {
      return { name: entry[0], evidence: entry[1] };
    });
  }

  /* ---------------------------------------------------------------- Scoring */

  function gradeFor(score) {
    if (score >= 95) return 'A+';
    if (score >= 88) return 'A';
    if (score >= 78) return 'B';
    if (score >= 65) return 'C';
    if (score >= 50) return 'D';
    return 'F';
  }

  function score(report) {
    var parts = { spf: 0, dkim: 0, dmarc: 0, hygiene: 0 };
    var findings = [];

    /* SPF — 30 points */
    var spf = report.spf;
    if (spf.status === 'missing') {
      findings.push({
        severity: 'fail', area: 'SPF', title: 'No SPF record',
        detail: 'The domain publishes no v=spf1 record, so receivers cannot tell which servers may send as ' + report.domain + '. Gmail and Yahoo require SPF or DKIM from every sender.',
        fix: 'Add one TXT record at ' + report.domain + ':'
      });
    } else {
      parts.spf += 8;
      if (spf.status === 'multiple') {
        findings.push({
          severity: 'fail', area: 'SPF', title: 'Multiple SPF records',
          detail: 'More than one v=spf1 record exists. Receivers return a permanent error instead of evaluating either one. This is the single most common cause of "SPF permerror".', fix: 'Merge them into one record:'
        });
      } else {
        parts.spf += 4;
      }
      if (spf.cost <= SPF_LOOKUP_LIMIT) {
        parts.spf += 8;
      } else {
        findings.push({
          severity: 'fail', area: 'SPF', title: 'Over the 10 DNS lookup limit (' + spf.cost + ' used)',
          detail: 'SPF allows at most 10 DNS lookups (include, a, mx, ptr, exists, redirect). At ' + spf.cost + ' this record fails with a permerror, and receivers treat that as an authentication failure — mail lands in spam with no obvious reason.',
          fix: 'Remove or flatten the most expensive branches below, or move bulk senders to a subdomain with their own SPF record.'
        });
      }
      if (spf.all === '-all') parts.spf += 8;
      else if (spf.all === '~all') {
        parts.spf += 5;
        findings.push({
          severity: 'warn', area: 'SPF', title: 'Soft fail (~all) instead of hard fail (-all)',
          detail: 'Unauthorised mail is only marked suspicious. It is usually delivered to spam rather than rejected.',
          fix: 'After confirming the sender list is complete, change ~all to -all.'
        });
      } else if (spf.all === '?all') {
        parts.spf += 2;
        findings.push({ severity: 'warn', area: 'SPF', title: 'Neutral (?all)', detail: 'The record makes no claim about senders it does not list, which gives receivers nothing to reject on.', fix: 'End the record with -all.' });
      } else if (spf.all === '+all') {
        findings.push({ severity: 'fail', area: 'SPF', title: '+all allows anyone to send as you', detail: 'The record explicitly passes every sender on the internet. It offers no protection and can be used for spoofing.', fix: 'Replace +all with -all.' });
      } else if (!spf.all) {
        findings.push({ severity: 'warn', area: 'SPF', title: 'No "all" mechanism', detail: 'Without an all mechanism the result is neutral for unlisted senders.', fix: 'End the record with -all.' });
      }
      var brokenIncludes = spf.errors.filter(function (e) { return /No SPF record|Invalid include|loop/i.test(e); });
      if (!brokenIncludes.length) parts.spf += 2;
      else findings.push({
        severity: 'warn', area: 'SPF', title: 'An include: target is broken',
        detail: brokenIncludes.join(' '),
        fix: 'Fix or remove the include: entry. A broken include is a permerror on its own, whatever the lookup count says.'
      });
      if (spf.voidLookups > SPF_VOID_LIMIT) {
        findings.push({
          severity: 'warn', area: 'SPF', title: spf.voidLookups + ' void lookups',
          detail: 'RFC 7208 limits DNS queries that return no answer to 2 per check. Above that, receivers may return a permerror.',
          fix: 'Remove mechanisms pointing at hosts that no longer publish records.'
        });
      }
    }

    /* DKIM — 25 points */
    var dkim = report.dkim;
    if (dkim.catchAll) {
      parts.dkim += 12;
      findings.push({
        severity: 'warn', area: 'DKIM', title: 'DKIM cannot be judged from DNS here',
        detail: 'Every ' + dkim.probed + ' probed selectors answered with the same revoked record ("v=DKIM1; p="). ' + report.domain + ' publishes a catch-all TXT record for *._domainkey, which is a deliberate way to block selector probing. It is not evidence that DKIM is missing.',
        fix: 'Check the DKIM selector in your email provider\u2019s admin console and confirm signing is on there.'
      });
    } else if (dkim.status === 'ok') {
      var live = dkim.selectors.filter(function (s) { return !s.revoked; });
      if (live.length) {
        parts.dkim += 25;
        if (dkim.revoked.length) {
          findings.push({ severity: 'warn', area: 'DKIM', title: 'A DKIM key is revoked', detail: 'Selector(s) ' + dkim.revoked.join(', ') + ' publish an empty p= value, which marks the key as revoked. Mail signed with it will fail.', fix: 'Remove the empty record or publish a new key from your provider.' });
        }
      } else {
        parts.dkim += 10;
        findings.push({ severity: 'fail', area: 'DKIM', title: 'All probed DKIM keys are revoked', detail: 'Every matching selector publishes an empty p= (revoked key). Receivers will fail the signature.', fix: 'Generate a new DKIM key pair in your email provider and publish the public key.' });
      }
    } else {
      /* Not finding a key is not proof that DKIM is absent: selectors are not
       * enumerable in DNS. Award partial credit and say so. */
      parts.dkim += 12;
      findings.push({
        severity: 'warn', area: 'DKIM', title: 'No key found at the ' + dkim.probed + ' common selectors',
        detail: 'DKIM selectors cannot be listed from DNS, so this is "not found among the selectors probed", not "no DKIM". Providers that use a custom selector (common with Amazon SES and Google Workspace) will not show up here.',
        fix: 'Ask your email provider for the selector, then add it in the "DKIM selector" field and check again.'
      });
    }

    /* DMARC — 30 points */
    var dmarc = report.dmarc;
    if (dmarc.status === 'missing') {
      findings.push({
        severity: 'fail', area: 'DMARC', title: 'No DMARC record',
        detail: 'Without DMARC, receivers have no instruction for mail that fails SPF and DKIM, and you get no reports about who is sending as your domain. Since February 2024 Google and Yahoo require DMARC from bulk senders (>5,000 messages/day to Gmail).',
        fix: 'Publish this TXT record at _dmarc.' + report.domain + ' (start in monitoring mode, then tighten):'
      });
    } else {
      parts.dmarc += 8;
      if (dmarc.policy === 'reject') parts.dmarc += 12;
      else if (dmarc.policy === 'quarantine') parts.dmarc += 10;
      else if (dmarc.policy === 'none') {
        parts.dmarc += 4;
        findings.push({
          severity: 'warn', area: 'DMARC', title: 'DMARC is set to p=none (monitoring only)',
          detail: 'p=none asks receivers to deliver forged mail anyway. It is the right starting point, but it stops no spoofing on its own.',
          fix: 'After 2-4 weeks of clean rua= reports, move to quarantine, then reject:'
        });
      }
      parts.dmarc += dmarc.rua.length ? 4 : 0;
      parts.dmarc += (dmarc.tags.adkim === 's' || dmarc.tags.aspf === 's') ? 1 : 2;
      parts.dmarc += (dmarc.pct === null || dmarc.pct === 100) ? 2 : 1;
      parts.dmarc += dmarc.subdomainPolicy ? 2 : 1;
      if (!dmarc.rua.length) {
        findings.push({ severity: 'warn', area: 'DMARC', title: 'No aggregate reports requested', detail: 'Without rua= you will not receive the reports that show which servers are sending as your domain, so you cannot safely move the policy to reject.', fix: 'Add a reporting address:' });
      }
      if (dmarc.status === 'multiple') {
        findings.push({ severity: 'fail', area: 'DMARC', title: 'Multiple DMARC records', detail: dmarc.errors.join(' '), fix: 'Delete every record except one.' });
        parts.dmarc = Math.min(parts.dmarc, 10);
      }
      if (dmarc.inheritedFrom) {
        findings.push({ severity: 'info', area: 'DMARC', title: 'Policy inherited from ' + dmarc.inheritedFrom, detail: 'There is no _dmarc record for ' + report.domain + ', so the organisational domain policy applies. Subdomains that send their own mail usually want their own record.', fix: 'Optionally publish a record at _dmarc.' + report.domain + '.' });
      }
    }

    /* Hygiene — 15 points */
    var hyg = report.hygiene;
    if (hyg.mx.length && !hyg.nullMx) parts.hygiene += 6;
    else if (hyg.nullMx) {
      findings.push({ severity: 'info', area: 'MX', title: 'Null MX (the domain does not receive mail)', detail: 'A null MX is a deliberate "this domain sends but does not receive" setting. That is fine for a sending-only domain.', fix: '' });
      parts.hygiene += 6;
    } else {
      findings.push({ severity: 'warn', area: 'MX', title: 'No MX record', detail: 'The domain cannot receive mail (bounces, no replies to your From: address, and some receivers treat it as a spam signal).', fix: 'Add MX records for your mail provider.' });
    }
    parts.hygiene += hyg.dnssec ? 4 : 0;
    parts.hygiene += hyg.mtaSts ? 3 : 0;
    parts.hygiene += hyg.bimi ? 2 : 0;
    if (!hyg.dnssec) findings.push({ severity: 'info', area: 'DNSSEC', title: 'DNSSEC not validated', detail: 'Either the domain is not signed, or the resolver could not validate it. Signing the zone prevents DNS spoofing of your SPF and DMARC records.', fix: 'Enable DNSSEC at your DNS host.' });
    if (!hyg.mtaSts) findings.push({ severity: 'info', area: 'MTA-STS', title: 'No MTA-STS policy', detail: 'MTA-STS forces TLS for inbound mail, so your mail cannot be read by a downgrade attack. Optional, but a cheap win.', fix: 'Publish a TXT record at _mta-sts.' + report.domain + ' with "v=STSv1; id=<timestamp>" and host the policy file at https://mta-sts.' + report.domain + '/.well-known/mta-sts.txt.' });

    report.scoreParts = parts;
    report.score = Object.keys(parts).reduce(function (s, k) { return s + parts[k]; }, 0);
    report.grade = gradeFor(report.score);
    report.findings = findings;

    var spfStatus = 'pass';
    if (spf.status === 'missing' || spf.status === 'multiple' || spf.status === 'over-limit' || spf.all === '+all') spfStatus = 'fail';
    else if (spf.all !== '-all' || spf.voidLookups > SPF_VOID_LIMIT || spf.errors.length) spfStatus = 'warn';

    var dkimStatus = 'pass';
    if (dkim.catchAll || dkim.status === 'unknown') dkimStatus = 'warn';
    else if (dkim.revoked.length) dkimStatus = dkim.selectors.length > dkim.revoked.length ? 'warn' : 'fail';

    var dmarcStatus = 'pass';
    if (dmarc.status === 'missing' || dmarc.status === 'invalid' || dmarc.status === 'multiple') dmarcStatus = 'fail';
    else if (dmarc.policy === 'none' || !dmarc.rua.length) dmarcStatus = 'warn';

    var hygieneStatus = 'pass';
    if (!hyg.mx.length && !hyg.nullMx) hygieneStatus = 'warn';
    else if (!hyg.dnssec) hygieneStatus = 'warn';

    report.areas = [
      { key: 'spf', name: 'SPF', points: parts.spf, max: 30, status: spfStatus },
      { key: 'dkim', name: 'DKIM', points: parts.dkim, max: 25, status: dkimStatus },
      { key: 'dmarc', name: 'DMARC', points: parts.dmarc, max: 30, status: dmarcStatus },
      { key: 'hygiene', name: 'DNS hygiene', points: parts.hygiene, max: 15, status: hygieneStatus }
    ];

    var worst = report.areas.filter(function (a) { return a.status === 'fail'; })[0];
    report.summary = worst
      ? 'Fix ' + worst.name + ' first: it is the check costing the most points.'
      : (report.areas.some(function (a) { return a.status === 'warn'; })
        ? 'No blockers. The warnings below are the next improvements.'
        : 'Everything checked passes. Re-check after any DNS or provider change.');
    return report;
  }

  /* ------------------------------------------------------------- Fix drafting */

  function draftSpfFix(report) {
    var spf = report.spf;
    if (spf.status === 'multiple') {
      return 'v=spf1 ' + (spf.records || []).map(function (r) {
        return r.replace(/^v=spf1\s*/i, '').trim();
      }).filter(Boolean).join(' ') + '';
    }
    var detected = report.providers.filter(function (p) {
      return p.evidence.some(function (e) { return e.indexOf('authorised in SPF') === 0; });
    }).map(function (p) { return p.name; });
    var includes = (spf.tree || []).filter(function (t) { return /^include:/i.test(t.raw); })
      .sort(function (a, b) { return b.cost - a.cost; })
      .map(function (t) { return t.raw; });
    var base = includes.length ? includes : [];
    if (!base.length && report.hygiene.mx.length) {
      var mx = report.hygiene.mx.map(function (m) { return m.host; }).join(' ');
      if (/google/i.test(mx)) base.push('include:_spf.google.com');
      else if (/outlook|protection\.outlook/i.test(mx)) base.push('include:spf.protection.outlook.com');
    }
    return 'v=spf1 ' + (base.length ? base.join(' ') + ' ' : '') + '-all';
  }

  function draftDmarcFix(report) {
    var domain = report.domain;
    var rua = 'mailto:dmarc@' + domain;
    var existing = report.dmarc.rua && report.dmarc.rua.length ? report.dmarc.rua[0] : rua;
    if (report.dmarc.status === 'missing') {
      return 'v=DMARC1; p=none; rua=' + existing + '; fo=1';
    }
    if (report.dmarc.policy === 'none') {
      return 'v=DMARC1; p=quarantine; pct=25; rua=' + existing + '; fo=1';
    }
    if (report.dmarc.policy === 'quarantine') {
      return 'v=DMARC1; p=reject; pct=100; rua=' + existing + '; fo=1';
    }
    return report.dmarc.record;
  }

  /* ------------------------------------------------------------------- Main */

  function checkDomain(input, options) {
    options = options || {};
    var domain = normalizeDomain(input);
    if (!isValidDomain(domain)) {
      return Promise.reject(new Error('That does not look like a domain name. Try example.com.'));
    }
    var state = createState();

    var report = {
      domain: domain,
      rootDomain: orgDomain(domain),
      checkedAt: new Date().toISOString(),
      resolver: 'Cloudflare 1.1.1.1 (DoH)',
      score: 0,      grade: 'F',
      findings: [],
      stats: { queries: 0 }
    };

    var spfPromise = analyzeSpfDomain(domain, state, { seen: [], depth: 0 }).then(function (node) {
      report.spf = {
        status: node.status,
        record: node.record,
        records: node.records || (node.record ? [node.record] : []),
        cost: node.cost,
        limit: SPF_LOOKUP_LIMIT,
        voidLimit: SPF_VOID_LIMIT,
        voidLookups: node.voidLookups,
        all: node.all,
        errors: node.errors,
        warnings: node.warnings
      };
      report.spf.tree = flattenTree(node);
      return node;
    });

    var dmarcPromise = checkDmarc(domain, state).then(function (dmarc) { report.dmarc = dmarc; });
    var dkimPromise = probeDkim(domain, state, options.dkimSelectors).then(function (dkim) { report.dkim = dkim; });
    var hygienePromise = checkHygiene(domain, state).then(function (hygiene) { report.hygiene = hygiene; });

    return Promise.all([spfPromise, dmarcPromise, dkimPromise, hygienePromise]).then(function () {
      report.resolver = state.resolver || 'Cloudflare 1.1.1.1 (DoH)';
      report.providers = detectProviders(report);
      score(report);
      report.fixes = {
        spf: draftSpfFix(report),        dmarc: draftDmarcFix(report),
        dkim: report.dkim.catchAll
          ? 'DKIM selectors are hidden behind a catch-all TXT record. Ask your provider for the selector and confirm signing is enabled there.'
          : report.dkim.selectors.length
            ? 'DKIM key present at selector "' + report.dkim.selectors[0].selector + '". No change needed unless the key is revoked.'
            : 'DKIM selector unknown. Add the selector from your provider (Google Workspace: "google", Microsoft 365: "selector1", SendGrid: "s1", Mailchimp: "k1") in the selector field.'
      };
      report.stats.queries = state.queries;
      report.stats.truncated = state.truncated;
      return report;
    });
  }

  var MailLint = {
    DOH_ENDPOINT: DOH_ENDPOINT,
    SPF_LOOKUP_LIMIT: SPF_LOOKUP_LIMIT,
    SPF_VOID_LIMIT: SPF_VOID_LIMIT,
    DKIM_SELECTORS: DKIM_SELECTORS,
    normalizeDomain: normalizeDomain,
    isValidDomain: isValidDomain,
    orgDomain: orgDomain,
    parseSpf: parseSpf,
    parseDmarc: parseDmarc,
    gradeFor: gradeFor,
    checkDomain: checkDomain
  };

  root.MailLint = MailLint;
  if (typeof module !== 'undefined' && module.exports) module.exports = MailLint;
})(typeof globalThis !== 'undefined' ? globalThis : this);
