/* MailLint background service worker.
 *
 * Monitoring is the paid feature, and it deliberately runs without a server:
 * a chrome.alarms timer re-checks the watchlist from the browser itself and
 * notifies on regressions. Nothing is uploaded, so a MailLint outage or a
 * cancelled card can never silently stop a customer's alerts.
 */
'use strict';

importScripts('lib/engine.js');

var ALARM_NAME = 'maillint-watch';
var DEFAULT_INTERVAL_MINUTES = 1440;

var GRADE_ORDER = { 'A+': 0, 'A': 1, 'B': 2, 'C': 3, 'D': 4, 'F': 5 };
var BADGE_COLORS = {
  'A+': '#15803d', 'A': '#15803d', 'B': '#4d7c0f',
  'C': '#b45309', 'D': '#c2410c', 'F': '#b91c1c'
};

async function getSettings() {
  var stored = await chrome.storage.local.get('settings');
  return Object.assign({ intervalMinutes: DEFAULT_INTERVAL_MINUTES, notifications: true }, stored.settings || {});
}

async function ensureAlarm() {
  var settings = await getSettings();
  var existing = await chrome.alarms.get(ALARM_NAME);
  if (!existing || existing.periodInMinutes !== settings.intervalMinutes) {
    await chrome.alarms.create(ALARM_NAME, { delayInMinutes: 1, periodInMinutes: settings.intervalMinutes });
  }
}

async function refreshBadge() {
  var stored = await chrome.storage.local.get('watchlist');
  var watchlist = stored.watchlist || [];
  if (!watchlist.length) {
    await chrome.action.setBadgeText({ text: '' });
    return;
  }
  var worst = watchlist.reduce(function (acc, item) {
    var order = GRADE_ORDER[item.lastGrade];
    if (order === undefined) return acc;
    return acc === null || order > GRADE_ORDER[acc] ? item.lastGrade : acc;
  }, null) || 'F';
  await chrome.action.setBadgeText({ text: worst });
  await chrome.action.setBadgeBackgroundColor({ color: BADGE_COLORS[worst] || '#64748b' });
}

function notify(title, message, id) {
  chrome.notifications.create('maillint-' + id + '-' + Date.now(), {
    type: 'basic',
    iconUrl: 'icons/icon128.png',
    title: title,
    message: message,
    priority: 2
  });
}

async function runWatchlist(reason) {
  var stored = await chrome.storage.local.get(['watchlist', 'settings']);
  var watchlist = stored.watchlist || [];
  if (!watchlist.length) {
    await chrome.action.setBadgeText({ text: '' });
    return { checked: 0 };
  }
  var settings = Object.assign({ notifications: true }, stored.settings || {});
  var checked = 0;

  for (var i = 0; i < watchlist.length; i += 1) {
    var entry = watchlist[i];
    try {
      var report = await MailLint.checkDomain(entry.domain);
      checked += 1;
      var history = (entry.history || []).slice(-29);
      history.push({ at: report.checkedAt, score: report.score, grade: report.grade });

      var previousScore = typeof entry.lastScore === 'number' ? entry.lastScore : report.score;
      var previousGrade = entry.lastGrade || report.grade;
      var dropped = (previousScore - report.score) >= 5;
      var gradeWorse = GRADE_ORDER[report.grade] > GRADE_ORDER[previousGrade];

      entry.lastScore = report.score;
      entry.lastGrade = report.grade;
      entry.checkedAt = report.checkedAt;
      entry.history = history;
      entry.lastError = null;

      if (settings.notifications && (dropped || gradeWorse)) {
        notify(
          'MailLint: ' + entry.domain + ' is now ' + report.grade,
          'Score ' + report.score + ' (was ' + previousScore + '). ' + (report.summary || ''),
          entry.domain
        );
      }
    } catch (err) {
      entry.lastError = (err && err.message) || 'Check failed';
    }
    // Be gentle with the public resolver on large watchlists.
    if (i < watchlist.length - 1) await new Promise(function (r) { setTimeout(r, 700); });
  }

  await chrome.storage.local.set({ watchlist: watchlist, lastWatchRun: new Date().toISOString() });
  await refreshBadge();
  return { checked: checked, reason: reason || 'alarm' };
}

chrome.runtime.onInstalled.addListener(function () {
  ensureAlarm();
  refreshBadge();
});

chrome.runtime.onStartup.addListener(function () {
  ensureAlarm();
  refreshBadge();
});

chrome.alarms.onAlarm.addListener(function (alarm) {
  if (alarm.name === ALARM_NAME) runWatchlist('alarm');
});

chrome.runtime.onMessage.addListener(function (message, sender, sendResponse) {
  if (!message || !message.type) return;
  if (message.type === 'watchlist-updated') {
    refreshBadge();
    sendResponse({ ok: true });
    return true;
  }
  if (message.type === 'settings-updated') {
    ensureAlarm().then(function () { sendResponse({ ok: true }); });
    return true;
  }
  if (message.type === 'check-now') {
    runWatchlist('manual').then(function (result) { sendResponse({ ok: true, result: result }); })
      .catch(function (err) { sendResponse({ ok: false, error: String(err && err.message) }); });
    return true;
  }
});
