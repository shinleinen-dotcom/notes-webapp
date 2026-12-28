// Applies and persists the colour theme before first paint (classic script, CSP-safe).
// Exposes window.__notesTheme so app.js shares the exact same logic, storage fallback,
// standard `color-scheme: light dark` handshake, and theme-color sync.
(function () {
  var STORAGE_KEY = 'notes-theme';
  var THEME_COLORS = { light: '#f3f4f8', dark: '#0e1015' };
  var listeners = [];
  var explicitTheme = null;

  function readSaved() {
    try {
      var stored = window.localStorage.getItem(STORAGE_KEY);
      if (stored === 'light' || stored === 'dark') return stored;
    } catch (e) {
      /* storage blocked (e.g. strict mobile private mode) — try cookie fallback */
    }
    try {
      var m = document.cookie.match(/(?:^|;\s*)notes_theme=(light|dark)(?:;|$)/);
      if (m) return m[1];
    } catch (e) {
      /* cookie access unavailable */
    }
    return null;
  }

  function writeSaved(theme) {
    try {
      window.localStorage.setItem(STORAGE_KEY, theme);
    } catch (e) {
      /* continue to cookie fallback */
    }
    try {
      var secure = window.location && window.location.protocol === 'https:' ? '; Secure' : '';
      document.cookie = 'notes_theme=' + theme + '; Path=/; Max-Age=31536000; SameSite=Lax' + secure;
    } catch (e) {
      /* cookie unavailable — in-memory theme still applies for this session */
    }
  }

  function systemTheme() {
    try {
      if (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) {
        return 'dark';
      }
    } catch (e) {
      /* matchMedia unavailable */
    }
    return 'light';
  }

  function syncDom(theme) {
    var next = theme === 'dark' ? 'dark' : 'light';
    var root = document.documentElement;
    root.setAttribute('data-theme', next);
    if (document.body) {
      document.body.setAttribute('data-theme', next);
    }
    var metaScheme = document.getElementById('meta-color-scheme') || document.querySelector('meta[name="color-scheme"]');
    if (metaScheme && metaScheme.getAttribute('content') !== 'light dark') {
      metaScheme.setAttribute('content', 'light dark');
    }
    var metaColor = document.getElementById('meta-theme-color') || document.querySelector('meta[name="theme-color"]');
    if (metaColor) metaColor.setAttribute('content', THEME_COLORS[next]);
    return next;
  }

  function notify(theme) {
    for (var i = 0; i < listeners.length; i += 1) {
      try {
        listeners[i](theme);
      } catch (e) {
        /* ignore subscriber error */
      }
    }
  }

  function applyTheme(theme, opts) {
    var next = syncDom(theme);
    if (opts && opts.persist) {
      explicitTheme = next;
      writeSaved(next);
    }
    notify(next);
    return next;
  }

  function getTheme() {
    return document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
  }

  function syncFromStorage() {
    return applyTheme(readSaved() || explicitTheme || systemTheme(), { persist: false });
  }

  // Apply before first paint.
  syncDom(readSaved() || systemTheme());

  // Ensure document.body attributes stay in sync once parsed.
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function () {
      syncDom(getTheme());
    }, { once: true });
  }

  // Follow OS theme changes ONLY when the user has not saved an explicit choice.
  try {
    var mql = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)');
    if (mql) {
      var onMediaChange = function () {
        if (!readSaved() && !explicitTheme) applyTheme(systemTheme(), { persist: false });
      };
      if (typeof mql.addEventListener === 'function') mql.addEventListener('change', onMediaChange);
      else if (typeof mql.addListener === 'function') mql.addListener(onMediaChange);
    }
  } catch (e) {
    /* matchMedia listener unsupported */
  }

  // Re-apply saved theme when restored from mobile bfcache or updated in another tab.
  window.addEventListener('pageshow', function () {
    syncFromStorage();
  });
  window.addEventListener('storage', function (e) {
    if (e && e.key === STORAGE_KEY) syncFromStorage();
  });

  window.__notesTheme = {
    get: getTheme,
    set: function (theme) { return applyTheme(theme, { persist: true }); },
    toggle: function () { return applyTheme(getTheme() === 'dark' ? 'light' : 'dark', { persist: true }); },
    sync: syncFromStorage,
    onChange: function (fn) {
      if (typeof fn === 'function') listeners.push(fn);
    },
  };
})();
