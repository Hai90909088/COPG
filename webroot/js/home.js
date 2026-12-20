/* ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
   home.js — Hero status, stats, system info, console
   (About now lives on the Settings page — see settings.js)
   ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ */

/* ─── Hero status badge ─── */
function updateHeroStatus() {
  const active = State.moduleActive;
  const badge  = $('#heroBadge');
  if (!badge) return;
  badge.className = `badge badge--${active ? 'active' : 'inactive'}`;
  const label = active ? I18N.t('status_active') : I18N.t('status_inactive');
  badge.innerHTML = `<span class="badge__dot"></span>${label}`;
  const envBadge = $('#envBadge');
  if (envBadge) {
    const extra = (State.rootSecondary && State.rootSecondary.length) ? ` +${State.rootSecondary.length}` : '';
    envBadge.textContent = State.rootEnv + extra;
    envBadge.title = (State.rootSecondary && State.rootSecondary.length)
      ? `${I18N.t('sys_root')}: ${State.rootEnv} · ${State.rootSecondary.map(r => r.name).join(', ')}`
      : `${I18N.t('sys_root')}: ${State.rootEnv}`;
  }
}

/* ─── Hero version badge next to the COPG logo (from module.prop) ─── */
function updateHeroVersion() {
  const v = State.sysInfo.version;
  const el = document.getElementById('heroVer');
  if (el && v) el.textContent = 'v' + v;
}

/* ─── Quick Stats ─── */
function updateStats() {
  const devCount = (typeof COPG !== 'undefined') ? COPG.listDevices().length : 0;
  const pkgCount = (typeof COPG !== 'undefined') ? COPG.listPackages().length : 0;
  const devEl = $('#statDevices');
  const pkgEl = $('#statPackages');
  if (devEl) devEl.textContent = devCount;
  if (pkgEl) pkgEl.textContent = pkgCount;
}

/* Stat cards jump directly to Library → Devices / Packages */
$$('.stat-card').forEach(card => {
  card.setAttribute('role', 'button');
  card.setAttribute('tabindex', '0');
  const go = () => {
    const tab = card.dataset.card === 'packages' ? 'packages' : 'devices';
    if (typeof navigateTo === 'function') navigateTo('library');
    if (typeof switchLibTab === 'function') switchLibTab(tab);
  };
  card.addEventListener('click', go);
  card.addEventListener('keydown', e => {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); }
  });
});

/* ─── System Info ─── */
function populateSysInfo() {
  const si = State.sysInfo;
  const ctrlEl = document.getElementById('controllerVal');
  if (ctrlEl) {
    if (typeof si.controllerRunning === 'boolean') {
      ctrlEl.textContent = I18N.t(si.controllerRunning ? 'ctrl_running' : 'ctrl_stopped');
      ctrlEl.style.color = si.controllerRunning ? 'var(--accent-success)' : 'var(--accent-danger)';
    } else {
      ctrlEl.textContent = '—';
      ctrlEl.style.color = '';
    }
  }
  const map = {
    androidVer: si.androidVer,
    abiVal:     si.abi,
    zygiskVal:  si.zygisk,
    rootVerVal: si.rootVersionLabel || State.rootEnv || '—',
    kernelVal:  si.kernel,
  };
  Object.entries(map).forEach(([id, val]) => {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
  });
}

/* ─── Console card → open the dev/debug console ─── */
function openConsole() {
  if (window.Console && typeof Console.open === 'function') Console.open();
  else showToast(I18N.t('toast_console'));
}
$('#consoleCard')?.addEventListener('click', openConsole);
$('#consoleCard')?.addEventListener('keydown', e => {
  if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openConsole(); }
});

/* ─── Init (render immediately — no opacity:0 delay holding back first paint) ─── */
updateHeroStatus();
updateStats();
populateSysInfo();

