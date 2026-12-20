/* ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
   boot.js — Startup orchestration (runs last)
   Loads COPG.json / list.json, reads real device/system info via the
   bridge, paints the UI, then asynchronously folds in the installed-app
   set (for "installed" badges + filter) once it resolves.
   ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ */
(function () {
  function repaintLibrary() {
    if (typeof renderDevices === 'function')       renderDevices();
    if (typeof renderPackages === 'function')      renderPackages();
    if (typeof updateStats === 'function')         updateStats();
    if (typeof updatePreviewBanner === 'function') updatePreviewBanner();
  }

  function applySystemInfo(info) {
    if (!info) return;
    const si = State.sysInfo;
    si.androidVer = info.androidVer || si.androidVer;
    si.abi        = info.abi        || si.abi;
    si.kernel     = info.kernel     || si.kernel;
    si.zygisk     = info.zygiskLabel || si.zygisk;
    si.rootVersionLabel = info.rootVersionLabel || si.rootVersionLabel;
    si.rootVersion      = info.rootVersion || si.rootVersion;
    if (typeof info.controllerRunning === 'boolean') si.controllerRunning = info.controllerRunning;
    if (info.version)     { si.version = info.version; }
    if (info.versionCode) { si.versionCode = info.versionCode; }
    if (info.author)      { si.author = info.author; }
    if (info.description) { si.description = info.description; }
    if (info.rootEnv)     { State.rootEnv = info.rootEnv; }
    State.rootSecondary = info.secondary || [];
    if (typeof info.moduleActive === 'boolean') State.moduleActive = info.moduleActive;

    if (typeof populateSysInfo === 'function') populateSysInfo();
    if (typeof populateAbout === 'function')   populateAbout();
    if (typeof updateHeroStatus === 'function') updateHeroStatus();
    if (typeof updateHeroVersion === 'function') updateHeroVersion();
  }

  async function boot() {
    const log = (m, t) => { if (window.logEvent) logEvent(m, t); };
    log('Boot: ' + (window.COPG && COPG.hasBridge() ? 'bridge available' : 'no bridge (preview)'), 'info');

    // 1) Instant paint from cached system info (stale-while-revalidate) so opening never feels blank/hung
    if (window.COPG && typeof COPG.readSysCache === 'function') {
      const cached = COPG.readSysCache();
      if (cached) applySystemInfo(cached);
    }

    // 2) Fire config load and live system info refresh IN PARALLEL (non-blocking)
    const cfgPromise = (async () => {
      try {
        if (window.COPG && typeof COPG.loadAll === 'function') await COPG.loadAll();
        log('Config loaded: ' + COPG.listDevices().length + ' devices, ' + COPG.listPackages().length + ' packages.', 'success');
      } catch (err) {
        console.error('COPG.loadAll failed:', err);
      }
      repaintLibrary();
      if (window.I18N && typeof I18N.apply === 'function') I18N.apply();
    })();

    const sysPromise = (window.COPG && typeof COPG.getSystemInfo === 'function')
      ? COPG.getSystemInfo().then(info => {
          applySystemInfo(info);
          if (info) log(`System: Android ${info.androidVer} · ${info.rootVersionLabel} · ${info.zygiskLabel} · kernel ${info.kernel}`, 'info');
        }).catch(() => {})
      : Promise.resolve();

    // 3) Pre-warm CPU/GPU model name caches in background after config starts
    if (window.COPG) {
      Promise.resolve().then(() => {
        if (COPG.getCpuModels) COPG.getCpuModels().catch(() => {});
        if (COPG.getGpuModels) COPG.getGpuModels().catch(() => {});
      });
    }

    // 4) Wire gestures immediately
    if (window.Gestures && typeof Gestures.init === 'function') Gestures.init();

    await Promise.all([cfgPromise, sysPromise]);

    // 5) Defer installed-app indexing until after first paint so synchronous ksu.listPackages('all')
    //    cannot freeze the WebView while the dashboard is still opening.
    const indexApps = () => {
      if (window.COPG && typeof COPG.getInstalledPackages === 'function') {
        COPG.getInstalledPackages()
          .then(set => {
            if (typeof renderPackages === 'function') renderPackages();
            log('Installed apps indexed: ' + (set ? set.size : 0) + '.', 'info');
          })
          .catch(() => {});
      }
    };
    if (typeof requestAnimationFrame === 'function') {
      requestAnimationFrame(() => setTimeout(indexApps, 120));
    } else {
      setTimeout(indexApps, 180);
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
