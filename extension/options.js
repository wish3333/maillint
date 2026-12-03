/* MailLint options page: watchlist, schedule, plan. */
'use strict';

var MAX_FREE_DOMAINS = 1;
var MAX_PRO_DOMAINS = 25;

var el = {
  planPill: document.getElementById('plan-pill'),
  rows: document.getElementById('watch-rows'),
  empty: document.getElementById('empty'),
  addForm: document.getElementById('add-form'),
  addDomain: document.getElementById('add-domain'),
  notice: document.getElementById('notice'),
  checkAll: document.getElementById('check-all'),
  exportBtn: document.getElementById('export'),
  lastRun: document.getElementById('last-run'),
  interval: document.getElementById('interval'),
  notifications: document.getElementById('notifications'),
  planText: document.getElementById('plan-text'),
  togglePro: document.getElementById('toggle-pro')
};

var watchlist = [];

function esc(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function notice(text, kind) {
  el.notice.textContent = text || '';
  el.notice.className = 'notice' + (kind ? ' ' + kind : '');
}

function badgeClass(grade) {
  if (!grade) return '';
  if (grade.indexOf('A') === 0) return 'a';
  return grade.charAt(0).toLowerCase();
}

async function getState() {
  var stored = await chrome.storage.local.get(['watchlist', 'settings', 'license', 'lastWatchRun']);
  return {
    watchlist: stored.watchlist || [],
    settings: Object.assign({ intervalMinutes: 1440, notifications: true }, stored.settings || {}),
    plan: stored.license && stored.license.plan === 'pro' ? 'pro' : 'free',
    lastWatchRun: stored.lastWatchRun || null
  };
}

function render(state) {
  watchlist = state.watchlist;
  var pro = state.plan === 'pro';
  var limit = pro ? MAX_PRO_DOMAINS : MAX_FREE_DOMAINS;

  el.planPill.textContent = pro ? 'Pro (test unlock)' : 'Free build';
  el.planPill.className = 'pill' + (pro ? ' pro' : '');
  el.planText.textContent = 'You are on ' + (pro ? 'Pro' : 'Free') + ': ' + state.watchlist.length + ' of ' + limit + ' monitored domain' + (limit === 1 ? '' : 's') + ' used.';
  el.togglePro.textContent = pro ? 'Switch back to Free to test limits' : 'Unlock Pro for testing';
  el.togglePro.dataset.next = pro ? 'free' : 'pro';

  el.interval.value = String(state.settings.intervalMinutes);
  el.notifications.checked = !!state.settings.notifications;

  el.empty.hidden = state.watchlist.length > 0;
  el.rows.innerHTML = state.watchlist.map(function (item) {
    var when = item.checkedAt ? new Date(item.checkedAt).toLocaleString() : (item.lastError ? 'error: ' + item.lastError : 'not checked yet');
    return '<tr>' +
      '<td><strong>' + esc(item.domain) + '</strong></td>' +
      '<td><span class="badge ' + badgeClass(item.lastGrade) + '">' + esc(item.lastGrade || '–') + '</span></td>' +
      '<td>' + (typeof item.lastScore === 'number' ? item.lastScore : '–') + '</td>' +
      '<td>' + esc(when) + '</td>' +
      '<td><button class="mini" data-remove="' + esc(item.domain) + '" type="button">Remove</button></td>' +
      '</tr>';
  }).join('');

  el.rows.querySelectorAll('[data-remove]').forEach(function (button) {
    button.addEventListener('click', function () {
      removeDomain(button.getAttribute('data-remove'));
    });
  });

  el.lastRun.textContent = state.lastWatchRun
    ? 'Last background run: ' + new Date(state.lastWatchRun).toLocaleString()
    : 'No background run yet.';
}

async function save(partial) {
  await chrome.storage.local.set(partial);
  chrome.runtime.sendMessage({ type: 'settings-updated' });
  render(await getState());
}

async function removeDomain(domain) {
  var state = await getState();
  var next = state.watchlist.filter(function (item) { return item.domain !== domain; });
  await chrome.storage.local.set({ watchlist: next });
  chrome.runtime.sendMessage({ type: 'watchlist-updated' });
  notice('Removed ' + domain + '.', 'ok');
  render(await getState());
}

async function addDomain(raw) {
  var domain = MailLint ? MailLint.normalizeDomain(raw) : String(raw).trim().toLowerCase();
  if (!domain || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(domain)) {
    notice('Enter a domain such as example.com.', 'error');
    return;
  }
  var state = await getState();
  var limit = state.plan === 'pro' ? MAX_PRO_DOMAINS : MAX_FREE_DOMAINS;
  if (state.watchlist.some(function (item) { return item.domain === domain; })) {
    notice(domain + ' is already monitored.', 'error');
    return;
  }
  if (state.watchlist.length >= limit) {
    notice('The ' + (state.plan === 'pro' ? 'Pro' : 'free') + ' build monitors ' + limit + ' domain' + (limit === 1 ? '' : 's') + '. Remove one first, or unlock Pro for testing.', 'error');
    return;
  }
  state.watchlist.push({ domain: domain, addedAt: new Date().toISOString(), history: [] });
  await chrome.storage.local.set({ watchlist: state.watchlist });
  chrome.runtime.sendMessage({ type: 'watchlist-updated' });
  el.addDomain.value = '';
  notice('Added ' + domain + '. It will be checked in the background.', 'ok');
  render(await getState());
}

async function checkNow() {
  notice('Checking monitored domains…');
  el.checkAll.disabled = true;
  try {
    var response = await chrome.runtime.sendMessage({ type: 'check-now' });
    if (response && response.ok) {
      notice('Checked ' + response.result.checked + ' domain' + (response.result.checked === 1 ? '' : 's') + '.', 'ok');
    } else {
      notice((response && response.error) || 'The background check did not complete.', 'error');
    }
  } catch (err) {
    notice('The background check did not complete: ' + (err && err.message ? err.message : 'unknown error'), 'error');
  } finally {
    el.checkAll.disabled = false;
    render(await getState());
  }
}

function exportCsv() {
  var header = 'domain,grade,score,checked_at,history\n';
  var rows = watchlist.map(function (item) {
    var history = (item.history || []).map(function (h) { return h.at + ' ' + h.grade + ' ' + h.score; }).join(' | ');
    return [item.domain, item.lastGrade || '', item.lastScore || '', item.checkedAt || '', history]
      .map(function (v) { return '"' + String(v).replace(/"/g, '""') + '"'; }).join(',');
  }).join('\n');
  var blob = new Blob([header + rows], { type: 'text/csv;charset=utf-8' });
  var url = URL.createObjectURL(blob);
  var link = document.createElement('a');
  link.href = url;
  link.download = 'maillint-watchlist.csv';
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
}

async function togglePro() {
  var state = await getState();
  var next = el.togglePro.dataset.next === 'pro' ? { plan: 'pro', activatedForTestingAt: new Date().toISOString() } : null;
  await chrome.storage.local.set({ license: next });
  render(await getState());
}

async function init() {
  render(await getState());

  el.addForm.addEventListener('submit', function (event) {
    event.preventDefault();
    addDomain(el.addDomain.value);
  });
  el.checkAll.addEventListener('click', checkNow);
  el.exportBtn.addEventListener('click', exportCsv);
  el.togglePro.addEventListener('click', togglePro);

  el.interval.addEventListener('change', function () {
    save({
      settings: {
        intervalMinutes: parseInt(el.interval.value, 10),
        notifications: el.notifications.checked
      }
    });
  });
  el.notifications.addEventListener('change', function () {
    save({ settings: { intervalMinutes: parseInt(el.interval.value, 10), notifications: el.notifications.checked } });
  });
}

document.addEventListener('DOMContentLoaded', init);
