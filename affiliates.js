/* MailLint affiliate links — the only place a URL is written.
 *
 * Replace a url with your approved affiliate link and set `isAffiliate: true`.
 * Every page that loads this file rewrites its [data-affiliate] anchors from
 * here, so a link changes in one line. The HTML keeps the same default URL in
 * href so a crawler or a browser with scripts off still sees a working link,
 * and every card is marked rel="sponsored noopener noreferrer" because it is a
 * commercial recommendation.
 */
var AFFILIATE_LINKS = {
  instantly: {
    url: 'https://instantly.ai/',
    label: 'Instantly',
    isAffiliate: false
  },
  lemlist: {
    url: 'https://www.lemlist.com/',
    label: 'lemlist',
    isAffiliate: false
  }
};

(function () {
  'use strict';

  function wire() {
    Array.prototype.forEach.call(document.querySelectorAll('[data-affiliate]'), function (a) {
      var link = AFFILIATE_LINKS[a.getAttribute('data-affiliate')];
      if (!link) return;
      a.href = link.url;
      a.target = '_blank';
      a.setAttribute('rel', 'sponsored noopener noreferrer');
    });
  }

  // app.js already waits for the DOM on the checker page; the two articles load
  // only this file, so the listener is added here too and wire() is idempotent.
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', wire);
  } else {
    wire();
  }
})();
