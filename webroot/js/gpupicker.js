/* ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
   gpupicker.js — "Choose a GPU profile" bottom-sheet
   Parallel to cpupicker.js for GPU model profiles (COPG.getGpuModels()):
   search + tappable rows (GPU icon + name + renderer/key), plus "Real GPU (None)".
   window.GpuPicker.open(currentKey, cb)
   ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ */
(function (w) {
  const GPU_SVG = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="6" width="20" height="12" rx="2"/><circle cx="9" cy="12" r="2.5"/><path d="M15 9.5h3M15 12h3M15 14.5h3"/><path d="M6 18v2M10 18v2M14 18v2M18 18v2"/></svg>';
  const CHECK_SVG = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>';

  document.body.insertAdjacentHTML('beforeend', `
    <div class="bottom-sheet sheet--picker" id="gpuPickerSheet" role="dialog" aria-modal="true" aria-label="GPU profiles">
      <div class="sheet-handle"></div>
      <div class="sheet-header">
        <span class="sheet-header__title" data-i18n="gpupicker_title">GPU Profiles</span>
        <button class="sheet-header__close" id="gpClose" aria-label="Close">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
        </button>
      </div>
      <div class="picker-search">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
        <input type="search" id="gpSearch" autocomplete="off" data-i18n-attr="placeholder:gpupicker_search" placeholder="Search GPUs…" />
      </div>
      <div class="picker-body">
        <div class="picker-list" id="gpList"></div>
        <div class="picker-empty" id="gpEmpty" hidden>
          <span id="gpEmptyMsg"></span>
        </div>
      </div>
    </div>`);

  const $g = s => document.querySelector(s);
  const overlay = () => document.getElementById('sheetOverlay');
  const sheet = () => document.getElementById('gpuPickerSheet');

  let cb = null;
  let rowData = [];
  let query = '';
  let selectedKey = '';

  function close() {
    const s = sheet();
    if (s) { s.classList.remove('open'); s.style.transition = ''; s.style.transform = ''; }
    if (![...document.querySelectorAll('.bottom-sheet.open')].length) overlay()?.classList.remove('visible');
  }
  $g('#gpClose').addEventListener('click', close);

  function showEmpty(msg) { $g('#gpEmptyMsg').textContent = msg; $g('#gpEmpty').hidden = false; }
  function hideEmpty() { $g('#gpEmpty').hidden = true; }

  async function render() {
    const list = $g('#gpList');
    list.innerHTML = '';
    rowData = [];
    const models = (w.COPG && COPG.getGpuModels) ? await COPG.getGpuModels() : [];
    const items = [{ key: '', name: I18N.t('pkg_gpu_none'), sub: I18N.t('pkg_gpu_none_sub') }]
      .concat(models.map(m => ({ key: m.key, name: m.name, sub: m.renderer ? `${m.renderer} (${m.key})` : m.key })));

    const frag = document.createDocumentFragment();
    items.forEach(m => {
      const isSel = (m.key === (selectedKey || ''));
      const row = document.createElement('button');
      row.type = 'button';
      row.className = 'app-row dev-row' + (isSel ? ' is-selected' : '');
      row.dataset.key = m.key;
      row.innerHTML =
        `<span class="app-row__icon dev-row__avatar">${GPU_SVG}</span>` +
        `<span class="app-row__text"><span class="app-row__label"></span><span class="app-row__pkg"></span></span>` +
        `<span class="dev-row__check">${CHECK_SVG}</span>`;
      row.querySelector('.app-row__label').textContent = m.name;
      row.querySelector('.app-row__pkg').textContent = m.sub;
      row.addEventListener('click', () => {
        const fn = cb; cb = null;
        close();
        if (fn) fn({ key: m.key, name: m.name });
      });
      frag.appendChild(row);
      rowData.push({ el: row, search: (m.name + ' ' + m.sub + ' ' + m.key).toLowerCase() });
    });
    list.appendChild(frag);
    applyView();
  }

  function applyView() {
    let visible = 0;
    rowData.forEach(r => {
      const show = !query || r.search.includes(query);
      r.el.style.display = show ? '' : 'none';
      if (show) visible++;
    });
    if (rowData.length && visible === 0) showEmpty(I18N.t('gpupicker_empty'));
    else hideEmpty();
  }

  $g('#gpSearch').addEventListener('input', e => { query = e.target.value.trim().toLowerCase(); applyView(); });

  function open(currentKey, callback) {
    cb = callback || null;
    selectedKey = currentKey || '';
    query = '';
    const inp = $g('#gpSearch'); if (inp) inp.value = '';
    overlay()?.classList.add('visible');
    const s = sheet();
    if (s) { s.style.transition = ''; s.style.transform = ''; s.classList.remove('open'); }
    render();
    requestAnimationFrame(() => s && s.classList.add('open'));
  }

  w.GpuPicker = { open };
})(window);
