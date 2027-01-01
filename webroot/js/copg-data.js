/* ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
   copg-data.js — COPG.json / list.json data layer
   (bridge + parse + model + persistence; no DOM)

   COPG.json shape (shared with zygisk/binaries):
     "cpu_spoof": { blacklist:[pkg…], cpu_only_packages:[pkg…] }   // global, optional
     "PACKAGES_<KEY>":        [ "com.x:blocked", "com.y:with_cpu" ] // a device's game list
     "PACKAGES_<KEY>_DEVICE": { BRAND, DEVICE, MANUFACTURER, MODEL,
                                FINGERPRINT, PRODUCT, SERIAL?, ANDROID_ID?, ANDROID_VERSION?, SDK_INT?,
                                // ANDROID_ID = a per-app SEED: zygisk derives a distinct id per package (seed+pkg hash)
                                // optional extra Build fields (JNI + COW), all strings:
                                BOARD?, HARDWARE?, DISPLAY?, ID?, BOOTLOADER?, TAGS?, TYPE?,
                                SECURITY_PATCH?, INCREMENTAL?, CODENAME?, SOC_MANUFACTURER?, SOC_MODEL? }
   Insertion order of keys is meaningful and preserved on save (keyOrder).
   Package tags are colon suffixes: pkg:blocked, pkg:with_cpu, pkg:cow, pkg:aid (per-app ANDROID_ID opt-in).
   Logic ported from the previous WebUI (old.js) for full parity.
   ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ */
(function (w) {

  const MODULE_DIR = '/data/adb/modules/COPG';
  const CONFIG_PATH = `${MODULE_DIR}/COPG.json`;
  const LIST_PATH   = `${MODULE_DIR}/list.json`;
  const BACKUP_DIR  = '/sdcard/Download/COPG';
  const LOG_DIR     = '/sdcard/Download/COPG/LOGS';
  // GitHub "Sync" — same source the module's update_config.sh pulls from
  // (AlirezaParsi/COPG, JSON branch). Downloaded straight to stdout, parsed +
  // applied + saved through the normal path; downloader fallback curl → wget →
  // busybox wget (each a single, simple command — no compound shell).
  // COPG.json / list.json live under module/ in the repo; branch stays JSON (this
  // repo is PR'd into JSON), so only the path carries the module/ prefix.
  const SYNC_CONFIG_URL = 'https://raw.githubusercontent.com/AlirezaParsi/COPG/refs/heads/JSON/module/COPG.json';
  const SYNC_LIST_URL   = 'https://raw.githubusercontent.com/AlirezaParsi/COPG/refs/heads/JSON/module/list.json';

  /* ─── KernelSU exec bridge (Promise wrapper, from old.js) ─── */
  function execCommand(command) {
    return new Promise((resolve, reject) => {
      const cb = `exec_cb_${Date.now()}_${Math.floor(Math.random() * 1e6)}`;
      w[cb] = (errno, stdout, stderr) => {
        delete w[cb];
        if (errno === 0) resolve(stdout || '');
        else reject(stderr || `Command failed (code ${errno})`);
      };
      try {
        if (typeof ksu !== 'undefined' && ksu.exec) ksu.exec(command, '{}', cb);
        else { delete w[cb]; reject('KSU API not available'); }
      } catch (e) { delete w[cb]; reject(String(e)); }
    });
  }

  const hasBridge = () => (typeof ksu !== 'undefined' && !!ksu.exec);

  /* shell-single-quote escape: ' → '\'' */
  const shq = s => String(s).replace(/'/g, "'\\''");

  /* ─── Tag helpers (verbatim parity with old.js) ─── */
  const clean   = pkg => pkg.split(':')[0];
  const tagsOf  = pkg => pkg.split(':').slice(1);
  const join    = (name, tags) => tags.length ? `${name}:${tags.join(':')}` : name;
  function addTag(pkg, tag) {
    const t = tagsOf(pkg); if (!t.includes(tag)) t.push(tag);
    return join(clean(pkg), t);
  }
  function removeTag(pkg, tag) {
    return join(clean(pkg), tagsOf(pkg).filter(x => x !== tag));
  }
  const hasTag = (pkg, tag) => tagsOf(pkg).includes(tag);

  /* ─── CPU model value-tag (cpu=<key>) ───
     For a with_cpu app, this picks WHICH cpuinfo profile the native companion mounts
     (CPU/cpuinfo_<key>). It's a colon value-tag carrying a value after '=' (unlike the
     boolean tags); empty/absent → the legacy default file (Snapdragon 8 Elite). */
  const cpuModelOf = pkg => {
    const t = tagsOf(pkg).find(x => x.indexOf('cpu=') === 0);
    return t ? t.slice(4) : '';
  };
  function setCpuModel(pkg, key) {
    const t = tagsOf(pkg).filter(x => x.indexOf('cpu=') !== 0);   // drop any existing cpu=*
    if (key) t.push('cpu=' + key);
    return join(clean(pkg), t);
  }

  /* ─── GPU model value-tag (gpu=<key>) ───
     Preserves and edits GPU spoofing tags from module/GPU/manifest.json. */
  const gpuModelOf = pkg => {
    const t = tagsOf(pkg).find(x => x.indexOf('gpu=') === 0);
    return t ? t.slice(4) : '';
  };
  function setGpuModel(pkg, key) {
    const t = tagsOf(pkg).filter(x => x.indexOf('gpu=') !== 0);
    if (key) t.push('gpu=' + key);
    return join(clean(pkg), t);
  }

  /* Safe in-place file write (preserves existing inode + SELinux context so
     native inotify watches and zygote reads never hit a stale/unlabeled inode). */
  async function writeFileAtomic(path, text) {
    const qp = `'${shq(path)}'`;
    try {
      await execCommand(`echo '${b64(text)}' | base64 -d > ${qp}`);
      return;
    } catch (_) {}
    await execCommand(`printf '%s\\n' '${shq(text)}' > ${qp}`);
  }

  /* Best-effort force-stop edited packages so Android drops cached Build.* /
     cpuinfo state in RAM and applies the new spoof on the very next launch. */
  async function forceStopPackages(pkgs) {
    if (!hasBridge() || !Array.isArray(pkgs) || !pkgs.length) return;
    const valid = [...new Set(pkgs.map(p => clean(String(p || '').trim())))].filter(p => /^[A-Za-z0-9._]+$/.test(p));
    if (!valid.length) return;
    const script = valid.map(p => `am force-stop '${shq(p)}' 2>/dev/null`).join('\n');
    try { await execCommand(script); } catch (_) {}
  }

  /* ─── Per-app ANDROID_ID derive (BYTE-FOR-BYTE parity with deriveAndroidId() in
     spoof_module.cpp) ───
     The device profile's ANDROID_ID is a SEED; the native side mixes seed+":"+package
     (FNV-1a 64 → splitmix64 → 16 hex) so each app gets a distinct, stable id. We mirror
     it here ONLY to PREVIEW the value the app will read in the package modal's ⓘ — so
     this MUST match the C++ exactly (verified). Package names + hex seeds are ASCII, so
     charCodeAt & 0xff == the C++ byte. Empty seed → '' (caller shows the no-seed hint). */
  function deriveAndroidId(seed, pkg) {
    if (!seed) return '';
    const MASK = (1n << 64n) - 1n;
    let h = 14695981039346656037n;                 // FNV-1a 64 offset basis
    const s = String(seed) + ':' + clean(String(pkg || ''));
    for (let i = 0; i < s.length; i++) { h ^= BigInt(s.charCodeAt(i) & 0xff); h = (h * 1099511628211n) & MASK; }
    h = (h + 0x9E3779B97F4A7C15n) & MASK;           // splitmix64 finalizer
    h = ((h ^ (h >> 30n)) * 0xBF58476D1CE4E5B9n) & MASK;
    h = ((h ^ (h >> 27n)) * 0x94D049BB133111EBn) & MASK;
    h = (h ^ (h >> 31n)) & MASK;
    return h.toString(16).padStart(16, '0');
  }

  /* ─── CPU model library (CPU/cpuinfo_<key> + CPU/manifest.json) ───
     The picker's display names come from the shipped manifest; on device we cat the
     real file (so user-added custom profiles appear), and fall back to this built-in
     list (also the preview list, since the browser can't read the module dir). Keep
     BUILTIN in sync with module/CPU/manifest.json. */
  const CPU_DIR = MODULE_DIR + '/CPU';
  const BUILTIN_CPU_MODELS = [
    { key: 'sd8elite',          name: 'Qualcomm Snapdragon 8 Elite' },
    { key: '9000',              name: 'HiSilicon Kirin 9000' },
    { key: '9000s',             name: 'HiSilicon Kirin 9000S' },
    { key: '9020',              name: 'HiSilicon Kirin 9020' },
    { key: '9020a',             name: 'HiSilicon Kirin 9020A' },
    { key: '9030pro',           name: 'HiSilicon Kirin 9030 Pro' },
    { key: 'xuanjie_o1',        name: 'Xiaomi Xring O1' },
    { key: 'xuanjie_o3',        name: 'Xiaomi Xring O3' },
    { key: '9030s',             name: 'HiSilicon Kirin 9030S' },
    { key: 'dimensity8350',     name: 'MediaTek Dimensity 8350' },
    { key: 'dimensity9400plus', name: 'MediaTek Dimensity 9400+' },
  ];
  let cpuModelsCache = null;
  async function getCpuModels() {
    if (cpuModelsCache) return cpuModelsCache;
    if (!hasBridge()) {
      try {
        const txt = await readFilePreview('../CPU/manifest.json');
        const obj = txt ? JSON.parse(txt) : null;
        const models = (obj && Array.isArray(obj.models))
          ? obj.models.filter(m => m && m.key && m.name) : [];
        cpuModelsCache = models.length ? models : BUILTIN_CPU_MODELS.slice();
      } catch (_) { cpuModelsCache = BUILTIN_CPU_MODELS.slice(); }
      return cpuModelsCache;
    }
    try {
      const obj = JSON.parse(await execCommand(`cat ${CPU_DIR}/manifest.json`));
      const models = (obj && Array.isArray(obj.models))
        ? obj.models.filter(m => m && m.key && m.name) : [];
      cpuModelsCache = models.length ? models : BUILTIN_CPU_MODELS.slice();
    } catch (e) { cpuModelsCache = BUILTIN_CPU_MODELS.slice(); }
    return cpuModelsCache;
  }
  /* sync display-name lookup off the loaded cache (BUILTIN fallback before load) */
  function cpuModelName(key) {
    if (!key) return '';
    const m = (cpuModelsCache || BUILTIN_CPU_MODELS).find(x => x.key === key);
    return m ? m.name : key;
  }

  /* ─── GPU model library (GPU/manifest.json) ─── */
  const GPU_DIR = MODULE_DIR + '/GPU';
  const BUILTIN_GPU_MODELS = [
    { key: 'adreno830', name: 'Adreno 830 (Snapdragon 8 Elite)',      renderer: 'Adreno (TM) 830', vendor: 'Qualcomm', vendor_id: '0x5143' },
    { key: 'adreno840', name: 'Adreno 840 (Snapdragon 8 Elite Gen 5)', renderer: 'Adreno (TM) 840', vendor: 'Qualcomm', vendor_id: '0x5143' },
  ];
  let gpuModelsCache = null;
  async function getGpuModels() {
    if (gpuModelsCache) return gpuModelsCache;
    if (!hasBridge()) {
      try {
        const txt = await readFilePreview('../GPU/manifest.json');
        const arr = txt ? JSON.parse(txt) : null;
        const models = Array.isArray(arr)
          ? arr.filter(m => m && m.key && m.name)
          : (arr && Array.isArray(arr.models) ? arr.models.filter(m => m && m.key && m.name) : []);
        gpuModelsCache = models.length ? models : BUILTIN_GPU_MODELS.slice();
      } catch (_) { gpuModelsCache = BUILTIN_GPU_MODELS.slice(); }
      return gpuModelsCache;
    }
    try {
      const parsed = JSON.parse(await execCommand(`cat ${GPU_DIR}/manifest.json`));
      const models = Array.isArray(parsed)
        ? parsed.filter(m => m && m.key && m.name)
        : (parsed && Array.isArray(parsed.models) ? parsed.models.filter(m => m && m.key && m.name) : []);
      gpuModelsCache = models.length ? models : BUILTIN_GPU_MODELS.slice();
    } catch (_) { gpuModelsCache = BUILTIN_GPU_MODELS.slice(); }
    return gpuModelsCache;
  }
  function gpuModelName(key) {
    if (!key) return '';
    const m = (gpuModelsCache || BUILTIN_GPU_MODELS).find(x => x.key === key);
    return m ? m.name : key;
  }

  /* key from a user-given name, sanitized to [a-z0-9_] — matches the companion's
     path-traversal guard (CPU/cpuinfo_<key>). */
  function cpuKeyFromName(name) {
    return String(name || '').trim().toLowerCase()
      .replace(/[^a-z0-9_]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 40);
  }
  /* Import a user-supplied cpuinfo file as a reusable CPU profile: writes it to
     CPU/cpuinfo_<key> (0444 + system_file context so the bind-mount reads like a
     real system file) and appends {key,name} to CPU/manifest.json. Throws a short
     code on validation failure (mapped to a message in the picker UI). */
  async function importCpuModel(name, text) {
    name = String(name || '').trim();
    const body = String(text || '');
    if (!name)                 throw new Error('name_required');
    if (!body.trim())          throw new Error('empty');
    if (body.length > 262144)  throw new Error('too_large');
    if (!/(^|\n)\s*processor\s*:/i.test(body) && !/Hardware\s*:/i.test(body))
      throw new Error('not_cpuinfo');
    const key = cpuKeyFromName(name);
    if (!key)                  throw new Error('bad_name');
    const models = (await getCpuModels()).slice();
    if (models.some(m => m.key === key)) throw new Error('exists');
    const entry = { key, name };
    if (!hasBridge()) {                       // preview: can't persist; this session only
      models.push(entry); cpuModelsCache = models; previewUnsaved = true;
      return { ...entry, preview: true };
    }
    const file = `${CPU_DIR}/cpuinfo_${key}`;
    await execCommand(`mkdir -p ${CPU_DIR}`);
    await writeFileAtomic(file, body);
    try {
      await execCommand(`chmod 0444 '${shq(file)}'`);
      await execCommand(`chcon u:object_r:system_file:s0 '${shq(file)}'`);
    } catch (e) { console.warn('cpu import chmod/chcon:', e); }
    const next = { models: models.concat([entry]) };
    const mf = `${CPU_DIR}/manifest.json`;
    await writeFileAtomic(mf, JSON.stringify(next, null, 2) + '\n');
    try {
      await execCommand(`chmod 0644 '${shq(mf)}'`);
      await execCommand(`chcon u:object_r:system_file:s0 '${shq(mf)}'`);
    } catch (e) { console.warn('cpu manifest chmod/chcon:', e); }
    cpuModelsCache = next.models;
    return entry;
  }

  /* ─── Android ↔ SDK mapping (from old.js) ─── */
  const androidToSdk = {
    '10': 29, '10.0': 29, '11': 30, '11.0': 30, '12': 31, '12.0': 31,
    '12L': 32, '12.1': 32, '13': 33, '13.0': 33, '14': 34, '14.0': 34,
    '15': 35, '15.0': 35, '16': 36, '16.0': 36, '17': 37, '17.0': 37,
  };
  const sdkToAndroid = (() => {
    const m = {};
    for (const [a, s] of Object.entries(androidToSdk)) m[s] = a.split('.')[0];
    return m;
  })();
  function sdkFromAndroid(v) {
    const c = String(v).replace(/[^0-9.L]/g, '');
    if (androidToSdk[c] != null) return androidToSdk[c];
    const main = c.split('.')[0];
    if (androidToSdk[main] != null) return androidToSdk[main];
    if (c.endsWith('L')) { const w2 = c.slice(0, -1); if (androidToSdk[w2] != null) return androidToSdk[w2]; }
    return null;
  }
  function androidFromSdk(v) {
    const c = String(v).replace(/[^0-9]/g, '');
    if (sdkToAndroid[c] != null) return sdkToAndroid[c];
    for (const [a, s] of Object.entries(androidToSdk)) if (String(s) === c) return a.split('.')[0];
    return null;
  }

  /* ─── Internal state ─── */
  let config   = {};   // parsed COPG.json
  let keyOrder = [];   // key insertion order
  let names    = {};   // list.json: cleanPkg -> display name
  let previewUnsaved = false;   // browser-preview edits not persisted
  let _prevVpnsCount = 0;       // persisted :vpns count (detect 0 -> >=1 arming)
  let _prevHidedevCount = 0;    // persisted :hidedev count (detect 0 -> >=1 arming)

  /* ─── Device key derivation ─── */
  const deviceKeyFromName = name => `PACKAGES_${name.trim().toUpperCase().replace(/ /g, '_')}_DEVICE`;
  const pkgKeyOf = deviceKey => deviceKey.replace(/_DEVICE$/, '');

  /* ─── Load ─── */
  async function readFilePreview(rel) {
    // Browser preview: fetch the JSON shipped alongside the WebUI.
    try {
      const res = await fetch(rel, { cache: 'no-store' });
      if (res.ok) return await res.text();
    } catch (_) { /* fall through */ }
    // file:// fallback via XHR
    try {
      return await new Promise((resolve, reject) => {
        const x = new XMLHttpRequest();
        x.open('GET', rel, true);
        x.onreadystatechange = () => {
          if (x.readyState === 4) {
            if (x.status === 200 || x.status === 0) resolve(x.responseText || '');
            else reject(`HTTP ${x.status}`);
          }
        };
        x.send();
      });
    } catch (_) { return ''; }
  }

  async function loadAll() {
    let cfgText = '', listText = '';
    if (hasBridge()) {
      const [c, l] = await Promise.all([
        execCommand(`cat '${shq(CONFIG_PATH)}'`).catch(() => ''),
        execCommand(`cat '${shq(LIST_PATH)}'`).catch(() => ''),
      ]);
      cfgText = c; listText = l;
    } else {
      // webroot/ is module/webroot/; the JSON lives one level up at module/COPG.json
      const [c, l] = await Promise.all([
        readFilePreview('../COPG.json'),
        readFilePreview('../list.json'),
      ]);
      cfgText = c; listText = l;
    }
    try { config = cfgText ? JSON.parse(cfgText) : {}; }
    catch (_) { config = {}; }
    try { names = listText ? JSON.parse(listText) : {}; }
    catch (_) { names = {}; }
    keyOrder = Object.keys(config);
    _prevVpnsCount = tagTargets('vpns').length;
    _prevHidedevCount = tagTargets('hidedev').length;
    return { ok: true };
  }

  /* ─── Selectors ─── */
  const nameFor = c => names[c] || c;

  function listDevices() {
    const out = [];
    for (const key of keyOrder) {
      if (key.endsWith('_DEVICE') && config[key] && typeof config[key] === 'object') {
        const props   = config[key];
        const pkgKey  = pkgKeyOf(key);
        const games   = Array.isArray(config[pkgKey]) ? config[pkgKey] : [];
        const isEmpty = Object.keys(props).length === 0;
        const fallbackName = key.replace(/^PACKAGES_/, '').replace(/_DEVICE$/, '').replace(/_/g, ' ');
        out.push({
          key, pkgKey,
          name:  props.NAME || props.DEVICE || fallbackName,
          deviceCode: props.DEVICE || '',
          model: props.MODEL || (isEmpty ? '—' : 'Unknown'),
          brand: props.BRAND || '',
          isEmpty,
          props,
          gameCount: games.length,
        });
      }
    }
    return out;
  }

  /* Flat package list across devices + cpu_spoof, deduped by clean name.
     Order mirrors old.js render: blocklist, then cpu_only, then device lists. */
  function listPackages() {
    const out = [];
    const seen = new Set();
    const push = (raw, type, deviceKey, deviceName) => {
      const c = clean(raw);
      if (seen.has(c)) return;
      seen.add(c);
      const gm = gpuModelOf(raw);
      out.push({
        clean: c, raw, type, deviceKey: deviceKey || null,
        deviceName: deviceName || null,
        tags: tagsOf(raw),
        with_cpu: hasTag(raw, 'with_cpu') || !!cpuModelOf(raw),   // cpu=<key> alone = CPU spoof on
        blocked: hasTag(raw, 'blocked'),
        cow: hasTag(raw, 'cow'),
        aid: hasTag(raw, 'aid'),
        cpuModel: cpuModelOf(raw),
        gpuModel: gm,
        dnd: hasTag(raw, 'dnd'),
        dab: hasTag(raw, 'dab'),
        kso: hasTag(raw, 'kso'),
        nolog: hasTag(raw, 'nolog'),
        vpns: hasTag(raw, 'vpns'),
        vpnAgg: hasTag(raw, 'vpn') || hasTag(raw, 'vpnn'),
        hideDev: hasTag(raw, 'hidedev'),
        name: nameFor(c),
      });
    };
    const cpu = config.cpu_spoof || {};
    (cpu.blacklist || []).forEach(p => push(p, 'blocked'));
    (cpu.cpu_only_packages || []).forEach(p => push(p, 'cpu_only'));
    for (const key of keyOrder) {
      if (key.startsWith('PACKAGES_') && !key.endsWith('_DEVICE') && Array.isArray(config[key])) {
        const dk = `${key}_DEVICE`;
        const dp = config[dk];
        const dn = (dp && (dp.NAME || dp.DEVICE)) || key.replace(/^PACKAGES_/, '').replace(/_/g, ' ');
        config[key].forEach(p => push(p, 'device', key, dn));
      }
    }
    return out;
  }

  /* Find which list a clean package currently lives in (for duplicate detection). */
  function locate(cleanName, ignoreClean) {
    if (ignoreClean === cleanName) return '';
    const cpu = config.cpu_spoof || {};
    if ((cpu.blacklist || []).some(p => clean(p) === cleanName)) return 'blocklist';
    if ((cpu.cpu_only_packages || []).some(p => clean(p) === cleanName)) return 'CPU only list';
    for (const key of keyOrder) {
      if (key.startsWith('PACKAGES_') && !key.endsWith('_DEVICE') && Array.isArray(config[key])) {
        if (config[key].some(p => clean(p) === cleanName))
          return `device "${config[`${key}_DEVICE`]?.DEVICE || key}"`;
      }
    }
    return '';
  }

  function deviceNameExists(name, model, ignoreKey) {
    for (const [key, val] of Object.entries(config)) {
      if (key.endsWith('_DEVICE') && key !== ignoreKey && val && typeof val === 'object') {
        if ((val.NAME || val.DEVICE) === name) return { field: 'name' };
        if (model && val.MODEL === model) return { field: 'model' };
      }
    }
    return null;
  }

  /* ─── Device mutations (ported from old.js saveDevice / deleteDevice) ─── */
  function ensureCpuSpoof() {
    if (!config.cpu_spoof) {
      config.cpu_spoof = { blacklist: [], cpu_only_packages: [] };
      if (!keyOrder.includes('cpu_spoof')) keyOrder.unshift('cpu_spoof');
    }
    if (!Array.isArray(config.cpu_spoof.blacklist)) config.cpu_spoof.blacklist = [];
    if (!Array.isArray(config.cpu_spoof.cpu_only_packages)) config.cpu_spoof.cpu_only_packages = [];
  }

  /* Extract PRODUCT / DEVICE segments from Android fingerprint: brand/PRODUCT/DEVICE:ver/... */
  function parseFpSegment(fp, idx) {
    const seg = String(fp || '').split('/');
    if (seg.length <= idx) return '';
    return seg[idx].split(':')[0].trim();
  }
  const isThisDeviceKey = k => k === 'PACKAGES_THISDEVICE_DEVICE' || k === 'PACKAGES_THIS_DEVICE_DEVICE';
  function thisDevicePkgKey() {
    if (Array.isArray(config.PACKAGES_THISDEVICE) || config.PACKAGES_THISDEVICE_DEVICE) return 'PACKAGES_THISDEVICE';
    if (Array.isArray(config.PACKAGES_THIS_DEVICE) || config.PACKAGES_THIS_DEVICE_DEVICE) return 'PACKAGES_THIS_DEVICE';
    return 'PACKAGES_THISDEVICE';
  }

  /* form: {name, brand, model, manufacturer, fingerprint, device, product, android, sdk, serial, androidId, adv}
     editingKey: existing _DEVICE key when editing, else null. */
  function upsertDevice(form, editingKey) {
    const setOptOn = (obj, key, val) => { const v = (val || '').trim(); if (v) obj[key] = v; else delete obj[key]; };

    // Built-in "This Device" identity profile: empty fields stay empty (no spoof)
    if (editingKey && isThisDeviceKey(editingKey)) {
      const prev = (config[editingKey] && typeof config[editingKey] === 'object') ? config[editingKey] : {};
      const data = { ...prev };
      setOptOn(data, 'BRAND', form.brand);
      setOptOn(data, 'MANUFACTURER', form.manufacturer);
      setOptOn(data, 'MODEL', form.model);
      setOptOn(data, 'DEVICE', form.device);
      setOptOn(data, 'PRODUCT', form.product);
      setOptOn(data, 'FINGERPRINT', form.fingerprint);
      setOptOn(data, 'SERIAL', form.serial);
      if ((form.androidId || '').trim()) data.ANDROID_ID = form.androidId.trim().toLowerCase();
      else delete data.ANDROID_ID;
      setOptOn(data, 'ANDROID_VERSION', form.android);
      setOptOn(data, 'SDK_INT', form.sdk);
      if (form.adv) Object.keys(form.adv).forEach(k => setOptOn(data, k, form.adv[k]));
      config[editingKey] = data;
      return { deviceKey: editingKey, packageKey: pkgKeyOf(editingKey) };
    }

    const name  = form.name.trim();
    const model = (form.model || '').trim() || 'Unknown';
    const brand = (form.brand || '').trim() || 'Unknown';
    const deviceKey = deviceKeyFromName(name);
    const packageKey = pkgKeyOf(deviceKey);

    // Merge over the existing object on edit (not a full rebuild) so keys the
    // form doesn't manage — e.g. a hand-added PROPS:{} object — survive.
    const prev = (editingKey && config[editingKey] && typeof config[editingKey] === 'object')
      ? config[editingKey] : {};
    const data = { ...prev };
    data.NAME = name;
    data.BRAND = brand;
    data.MANUFACTURER = (form.manufacturer || '').trim() || 'Unknown';
    data.MODEL = model;
    data.FINGERPRINT = (form.fingerprint || '').trim()
      || `${brand}/${model}/${model}:14/UP1A.231005.007/20230101:user/release-keys`;
    // Explicit DEVICE/PRODUCT from form wins; otherwise derive from FINGERPRINT
    // (brand/PRODUCT/DEVICE:ver/...) so changing Fingerprint/Model updates them cleanly.
    data.DEVICE  = (form.device || '').trim()  || parseFpSegment(data.FINGERPRINT, 2) || name;
    data.PRODUCT = (form.product || '').trim() || parseFpSegment(data.FINGERPRINT, 1) || model;

    const setOpt = (key, val) => setOptOn(data, key, val);
    setOpt('SERIAL', form.serial);
    if ((form.androidId || '').trim()) data.ANDROID_ID = form.androidId.trim().toLowerCase();
    else delete data.ANDROID_ID;
    setOpt('ANDROID_VERSION', form.android);
    setOpt('SDK_INT', form.sdk);
    if (form.adv) Object.keys(form.adv).forEach(k => setOpt(k, form.adv[k]));

    if (editingKey && editingKey !== deviceKey) {
      // renamed: migrate key positions + package array
      const oldPkgKey = pkgKeyOf(editingKey);
      const di = keyOrder.indexOf(editingKey);
      const pi = keyOrder.indexOf(oldPkgKey);
      if (di !== -1) keyOrder[di] = deviceKey;
      if (pi !== -1) keyOrder[pi] = packageKey;
      if (config[oldPkgKey]) { config[packageKey] = config[oldPkgKey]; delete config[oldPkgKey]; }
      delete config[editingKey];
    } else if (!editingKey) {
      keyOrder.push(packageKey, deviceKey);
    }
    if (!Array.isArray(config[packageKey])) config[packageKey] = [];
    config[deviceKey] = data;
    return { deviceKey, packageKey };
  }

  function deleteDevice(deviceKey) {
    const packageKey = pkgKeyOf(deviceKey);
    const removed = Array.isArray(config[packageKey]) ? [...config[packageKey]] : [];
    // drop the device's games from list.json
    removed.forEach(p => { const c = clean(p); if (names[c]) delete names[c]; });
    delete config[packageKey];
    delete config[deviceKey];
    keyOrder = keyOrder.filter(k => k !== packageKey && k !== deviceKey);
    return { removedCount: removed.length };
  }

  /* ─── Package mutations (ported from old.js saveGame / deleteGame) ─── */
  /* form: { pkg (may include tags as typed), name, type:'device'|'cpu_only'|'blocked',
            deviceKey (PACKAGES_…_DEVICE when type=device), with_cpu, cow,
            dnd, dab, kso, nolog }
     editing: { clean, type, deviceKey } | null  */
  function upsertPackage(form, editing) {
    const cleanName = clean(form.pkg.trim());
    const displayName = (form.name || '').trim() || cleanName;
    const type = form.type;
    const thisPkgKey = thisDevicePkgKey();
    const thisDevKey = `${thisPkgKey}_DEVICE`;
    const newDeviceKey = type === 'device' ? (form.deviceKey || null) : thisDevKey;
    const newPkgKey = newDeviceKey ? pkgKeyOf(newDeviceKey) : thisPkgKey;

    // list.json: rename-aware update
    if (editing && editing.clean && editing.clean !== cleanName) delete names[editing.clean];
    names[cleanName] = displayName;

    // Build the tagged package string. Unified v7.8.x format writes cpu_only and
    // blocked entries into PACKAGES_THISDEVICE (with :cpu=<key> / :blocked) so the
    // native Zygisk module actually reads and applies them.
    const KNOWN_TAGS = new Set(['with_cpu', 'blocked', 'cow', 'aid', 'dnd', 'dab', 'kso', 'nolog', 'vpn', 'vpns', 'vpnn', 'hidedev']);
    const prevRaw = (editing && editing.raw) ? editing.raw : '';
    const extraTags = tagsOf(prevRaw).filter(t => !KNOWN_TAGS.has(t) && t.indexOf('cpu=') !== 0 && t.indexOf('gpu=') !== 0);

    let finalPkg = cleanName;
    if (type === 'device') {
      if (form.with_cpu)       finalPkg = setCpuModel(finalPkg, form.cpuModel || 'sd8elite');
      else if (form.blocked)   finalPkg = addTag(finalPkg, 'blocked');
      if (form.gpuModel)       finalPkg = setGpuModel(finalPkg, form.gpuModel);
      if (form.cow)            finalPkg = addTag(finalPkg, 'cow');
      if (form.aid)            finalPkg = addTag(finalPkg, 'aid');
    } else if (type === 'cpu_only') {
      finalPkg = setCpuModel(finalPkg, form.cpuModel || 'sd8elite');
      if (form.gpuModel) finalPkg = setGpuModel(finalPkg, form.gpuModel);
    } else if (type === 'blocked') {
      finalPkg = addTag(finalPkg, 'blocked');
    }
    if (type === 'device' || type === 'cpu_only') {
      if (form.dnd)       finalPkg = addTag(finalPkg, 'dnd');
      if (form.dab)       finalPkg = addTag(finalPkg, 'dab');
      if (form.kso)       finalPkg = addTag(finalPkg, 'kso');
      if (form.nolog)     finalPkg = addTag(finalPkg, 'nolog');
    }
    // Privacy Shield tags apply across all types (device, cpu_only, blocked — e.g. banking apps)
    if (form.vpns)        finalPkg = addTag(finalPkg, 'vpns');
    if (form.vpnAgg)      finalPkg = addTag(finalPkg, 'vpnn');
    if (form.hideDev)     finalPkg = addTag(finalPkg, 'hidedev');
    // Preserve any unknown/future custom tags that were already on this entry
    extraTags.forEach(t => { finalPkg = addTag(finalPkg, t); });

    const oldClean  = editing ? editing.clean : null;
    const oldType   = editing ? editing.type : null;
    const oldDevKey = editing ? editing.deviceKey : null;

    // Remember original position to preserve order on in-place edit
    let origPos = -1, origList = null;
    if (editing && oldType === 'device' && oldDevKey && Array.isArray(config[oldDevKey])) {
      origPos = config[oldDevKey].findIndex(p => clean(p) === oldClean);
      origList = oldDevKey;
    }

    // Remove old entry from legacy cpu_spoof AND any previous device array
    const removeFrom = (arr, target) => {
      if (!Array.isArray(arr) || !target) return;
      for (let i = arr.length - 1; i >= 0; i--) {
        if (clean(arr[i]) === target) arr.splice(i, 1);
      }
    };
    if (config.cpu_spoof) {
      removeFrom(config.cpu_spoof.blacklist, oldClean || cleanName);
      removeFrom(config.cpu_spoof.cpu_only_packages, oldClean || cleanName);
      if ((!config.cpu_spoof.blacklist || !config.cpu_spoof.blacklist.length) &&
          (!config.cpu_spoof.cpu_only_packages || !config.cpu_spoof.cpu_only_packages.length)) {
        delete config.cpu_spoof;
        keyOrder = keyOrder.filter(k => k !== 'cpu_spoof');
      }
    }
    if (oldClean && oldDevKey && oldDevKey !== newPkgKey && Array.isArray(config[oldDevKey])) {
      removeFrom(config[oldDevKey], oldClean);
    }

    // Ensure target PACKAGES_* array (and _DEVICE object for THISDEVICE) exists
    if (!Array.isArray(config[newPkgKey])) {
      config[newPkgKey] = [];
      if (newPkgKey === thisPkgKey && !config[thisDevKey]) {
        config[thisDevKey] = {};
      }
      if (!keyOrder.includes(newPkgKey)) {
        const di = keyOrder.indexOf(`${newPkgKey}_DEVICE`);
        if (di !== -1) keyOrder.splice(di, 0, newPkgKey);
        else if (newPkgKey === thisPkgKey) keyOrder.unshift(newPkgKey, thisDevKey);
        else keyOrder.push(newPkgKey);
      }
    }
    const arr = config[newPkgKey];
    if (oldClean && oldClean !== cleanName) removeFrom(arr, oldClean);
    const ex = arr.findIndex(p => clean(p) === cleanName);
    if (ex !== -1) arr.splice(ex, 1);
    if (origList === newPkgKey && origPos !== -1) arr.splice(origPos, 0, finalPkg);
    else arr.push(finalPkg);

    return { clean: cleanName };
  }

  function deletePackage(cleanName, type, deviceKey) {
    ensureCpuSpoof();
    const cpu = config.cpu_spoof;
    if (type === 'blocked') {
      const i = cpu.blacklist.findIndex(p => clean(p) === cleanName);
      if (i !== -1) cpu.blacklist.splice(i, 1);
    } else if (type === 'cpu_only') {
      const i = cpu.cpu_only_packages.findIndex(p => clean(p) === cleanName);
      if (i !== -1) cpu.cpu_only_packages.splice(i, 1);
    } else if (type === 'device' && deviceKey && Array.isArray(config[deviceKey])) {
      const i = config[deviceKey].findIndex(p => clean(p) === cleanName);
      if (i !== -1) config[deviceKey].splice(i, 1);
    }
    if (names[cleanName]) delete names[cleanName];
  }

  /* ─── Serialize + persist ─── */
  function serializeConfig() {
    const ordered = {};
    for (const k of keyOrder) if (config[k] !== undefined) ordered[k] = config[k];
    for (const k of Object.keys(config)) if (!keyOrder.includes(k)) { keyOrder.push(k); ordered[k] = config[k]; }
    return JSON.stringify(ordered, null, 2);
  }

  const SSAID_TARGETS_PATH   = '/data/system/copg_ssaid.txt';
  const VPNS_TARGETS_PATH    = '/data/system/copg_vpns.txt';
  const VPNN_TARGETS_PATH    = '/data/system/copg_vpnn.txt';
  const HIDEDEV_TARGETS_PATH = '/data/system/copg_hidedev.txt';
  const GLOBAL_PATH          = `${MODULE_DIR}/global.json`;
  const SS_HB_PATH           = '/data/system/copg_ss_hb';
  const VPN_BG_PATH          = '/data/system/copg_vpn_bootguard';
  const HIDEDEV_BG_PATH      = '/data/system/copg_hidedev_bootguard';

  function tagTargets(tag) {
    const set = new Set();
    for (const key of keyOrder) {
      if (!key.startsWith('PACKAGES_') || key.endsWith('_DEVICE') || !Array.isArray(config[key])) continue;
      for (const entry of config[key]) {
        if (hasTag(entry, tag)) set.add(clean(entry));
      }
    }
    return [...set];
  }

  /* Probe system_server master + per-hook (:vpns / :hidedev) arming state in one shell call.
     Each hook DEX (VpnHook, HidedevHook) only loads at boot when sysserver=true AND at least
     one package has that tag at boot time — so enabling :hidedev for the first time AFTER
     :vpns was already armed still requires 1 reboot to load HidedevHook in system_server. */
  async function probeSysServerRaw() {
    const cmd =
      `cat '${shq(GLOBAL_PATH)}' 2>/dev/null; printf '\\n===S===\\n'; ` +
      `cat /proc/sys/kernel/random/boot_id 2>/dev/null; printf '\\n===S===\\n'; ` +
      `cat '${shq(SS_HB_PATH)}' 2>/dev/null; printf '\\n===S===\\n'; ` +
      `if [ -f '${shq(VPN_BG_PATH)}' ]; then cat '${shq(VPN_BG_PATH)}' 2>/dev/null; else echo __MISSING__; fi; printf '\\n===S===\\n'; ` +
      `if [ -f '${shq(HIDEDEV_BG_PATH)}' ]; then cat '${shq(HIDEDEV_BG_PATH)}' 2>/dev/null; else echo __MISSING__; fi`;
    const out = await execCommand(cmd).catch(() => '');
    const parts = String(out || '').split('===S===');
    let globalObj = {};
    try {
      const parsed = JSON.parse((parts[0] || '').trim());
      if (isPlainObject(parsed)) globalObj = parsed;
    } catch (_) {}
    const bootId = (parts[1] || '').trim();
    const hbTs = parseInt((parts[2] || '').trim(), 10);
    const parseBg = s => {
      const v = (s || '').trim();
      if (!v || v === '__MISSING__') return { exists: false, val: 0 };
      const n = parseInt(v, 10);
      return { exists: true, val: isNaN(n) ? 0 : n };
    };
    const vpnBg = parseBg(parts[3]);
    const hidedevBg = parseBg(parts[4]);
    return { globalObj, bootId, hbTs, vpnBg, hidedevBg };
  }

  /* Check whether the native system_server hook layer (used by :vpns & the
     SettingsProvider half of :hidedev) is currently armed and alive this boot. */
  async function getSysServerStatus() {
    if (!hasBridge()) {
      return { preview: true, alive: true, enabled: true, vpnsArmed: true, hidedevArmed: true };
    }
    let enabled = false;
    let alive = false;
    let vpnsArmed = false;
    let hidedevArmed = false;
    try {
      const { globalObj: g, bootId, hbTs, vpnBg, hidedevBg } = await probeSysServerRaw();
      enabled = !!g.sysserver;
      const ssPending = !!(bootId && g.ss_boot && g.ss_boot === bootId);
      const hbFresh = !isNaN(hbTs) && hbTs > 0 && (Math.floor(Date.now() / 1000) - hbTs) < 120;
      alive = enabled && hbFresh && !ssPending;
      const vpnsPending = !!(bootId && g.vpns_boot && g.vpns_boot === bootId);
      const hidedevPending = !!(bootId && g.hidedev_boot && g.hidedev_boot === bootId);
      vpnsArmed = alive && vpnBg.exists && vpnBg.val < 3 && !vpnsPending;
      hidedevArmed = alive && hidedevBg.exists && hidedevBg.val < 3 && !hidedevPending;
    } catch (_) {}
    return { preview: false, alive, enabled, vpnsArmed, hidedevArmed };
  }

  /* Ensure global.json has sysserver=true and track per-hook boot stamps when :vpns or
     :hidedev is newly armed (0 -> >=1 apps or hook DEX not yet loaded this boot).
     Returns { needsReboot, reason: 'hidedev'|'vpns'|'both'|'' }. */
  async function ensureSysServerEnabled(opts) {
    const o = opts || {};
    const needVpns = !!o.needVpns;
    const needHidedev = !!o.needHidedev;
    const prevVpns = o.prevVpns || 0;
    const prevHidedev = o.prevHidedev || 0;
    if (!hasBridge() || (!needVpns && !needHidedev)) return { needsReboot: false, reason: '' };
    try {
      const { globalObj: obj, bootId: bid, vpnBg, hidedevBg } = await probeSysServerRaw();
      let dirty = false;
      let vpnsNeedsReboot = false;
      let hidedevNeedsReboot = false;

      if (obj.sysserver !== true) {
        obj.sysserver = true;
        if (bid) obj.ss_boot = bid;
        dirty = true;
        if (needVpns) vpnsNeedsReboot = true;
        if (needHidedev) hidedevNeedsReboot = true;
      } else if (bid && obj.ss_boot === bid) {
        if (needVpns) vpnsNeedsReboot = true;
        if (needHidedev) hidedevNeedsReboot = true;
      }

      if (needVpns) {
        const newlyArmed = !vpnBg.exists || prevVpns === 0;
        if (newlyArmed || (bid && obj.vpns_boot === bid)) {
          vpnsNeedsReboot = true;
          if (bid && obj.vpns_boot !== bid) { obj.vpns_boot = bid; dirty = true; }
        }
      }
      if (needHidedev) {
        const newlyArmed = !hidedevBg.exists || prevHidedev === 0;
        if (newlyArmed || (bid && obj.hidedev_boot === bid)) {
          hidedevNeedsReboot = true;
          if (bid && obj.hidedev_boot !== bid) { obj.hidedev_boot = bid; dirty = true; }
        }
      }

      if (dirty) {
        const body = JSON.stringify(obj, null, 2) + '\n';
        await writeFileAtomic(GLOBAL_PATH, body);
        try {
          await execCommand(`chmod 0644 '${shq(GLOBAL_PATH)}' 2>/dev/null`);
          await execCommand(`chcon u:object_r:system_file:s0 '${shq(GLOBAL_PATH)}' 2>/dev/null`);
        } catch (_) {}
      }

      const needsReboot = vpnsNeedsReboot || hidedevNeedsReboot;
      const reason = (vpnsNeedsReboot && hidedevNeedsReboot) ? 'both'
        : hidedevNeedsReboot ? 'hidedev'
        : vpnsNeedsReboot ? 'vpns' : '';
      return { needsReboot, reason };
    } catch (_) { return { needsReboot: false, reason: '' }; }
  }

  async function rebootDevice() {
    if (!hasBridge()) return false;
    try { await execCommand('svc power reboot || reboot'); return true; }
    catch (_) { return false; }
  }

  function ssaidTargets() {
    const lines = [];
    const seen = new Set();
    for (const key of keyOrder) {
      if (!key.startsWith('PACKAGES_') || key.endsWith('_DEVICE') || !Array.isArray(config[key])) continue;
      const dev = config[`${key}_DEVICE`] || {};
      const seed = dev.ANDROID_ID || '';
      for (const raw of config[key]) {
        const c = clean(raw);
        if (seen.has(c)) continue;
        const t = tagsOf(raw);
        const lit = t.find(x => x.indexOf('aid=') === 0);
        if (lit) {
          seen.add(c);
          lines.push(`${c}\t${lit.slice(4)}`);
        } else if (t.includes('aid')) {
          seen.add(c);
          lines.push(seed ? `${c}\t${deriveAndroidId(seed, c)}` : c);
        }
      }
    }
    return lines;
  }

  async function save(affectedPkgs) {
    const cfgStr  = serializeConfig();
    const listStr = JSON.stringify(names, null, 2);
    if (!hasBridge()) { previewUnsaved = true; return { saved: false, preview: true }; }

    const toBody = arr => (arr.length ? arr.join('\n') + '\n' : '');
    const ssaidBody   = toBody(ssaidTargets());
    const vpnsList    = tagTargets('vpns');
    const vpnnList    = [...new Set([...tagTargets('vpnn'), ...tagTargets('vpn')])];
    const hidedevList = tagTargets('hidedev');
    const vpnsBody    = toBody(vpnsList);
    const vpnnBody    = toBody(vpnnList);
    const hidedevBody = toBody(hidedevList);

    const wr = (path, body, ctx) =>
      `echo '${b64(body)}' | base64 -d > '${shq(path)}'\n` +
      `chmod 0644 '${shq(path)}' 2>/dev/null\n` +
      `chcon u:object_r:${ctx}:s0 '${shq(path)}' 2>/dev/null\n`;

    const batch =
      wr(CONFIG_PATH, cfgStr, 'system_file') +
      wr(LIST_PATH, listStr, 'system_file') +
      wr(SSAID_TARGETS_PATH, ssaidBody, 'system_data_file') +
      wr(VPNS_TARGETS_PATH, vpnsBody, 'system_data_file') +
      wr(VPNN_TARGETS_PATH, vpnnBody, 'system_data_file') +
      wr(HIDEDEV_TARGETS_PATH, hidedevBody, 'system_data_file');

    try {
      await execCommand(batch);
    } catch (_) {
      // Fallback for bridges that only accept single simple commands
      await writeFileAtomic(CONFIG_PATH, cfgStr);
      await writeFileAtomic(LIST_PATH, listStr);
      for (const [p, b] of [
        [SSAID_TARGETS_PATH, ssaidBody],
        [VPNS_TARGETS_PATH, vpnsBody],
        [VPNN_TARGETS_PATH, vpnnBody],
        [HIDEDEV_TARGETS_PATH, hidedevBody],
      ]) {
        try { await writeFileAtomic(p, b); } catch (__) {}
      }
      try {
        await execCommand(`chmod 0644 '${shq(CONFIG_PATH)}'`);
        await execCommand(`chmod 0644 '${shq(LIST_PATH)}'`);
        await execCommand(`chcon u:object_r:system_file:s0 '${shq(CONFIG_PATH)}'`);
        await execCommand(`chcon u:object_r:system_file:s0 '${shq(LIST_PATH)}'`);
        for (const p of [SSAID_TARGETS_PATH, VPNS_TARGETS_PATH, VPNN_TARGETS_PATH, HIDEDEV_TARGETS_PATH]) {
          await execCommand(`chmod 0644 '${shq(p)}'`);
          await execCommand(`chcon u:object_r:system_data_file:s0 '${shq(p)}'`);
        }
      } catch (e) { console.warn('post-write chmod/chcon:', e); }
    }

    let sysserverNewlyArmed = false;
    let needsRebootReason = '';
    if (vpnsList.length || hidedevList.length) {
      const armRes = await ensureSysServerEnabled({
        needVpns: vpnsList.length > 0,
        needHidedev: hidedevList.length > 0,
        prevVpns: _prevVpnsCount,
        prevHidedev: _prevHidedevCount,
      });
      sysserverNewlyArmed = !!(armRes && armRes.needsReboot);
      needsRebootReason = (armRes && armRes.reason) || '';
    }
    _prevVpnsCount = vpnsList.length;
    _prevHidedevCount = hidedevList.length;

    if (Array.isArray(affectedPkgs) && affectedPkgs.length) {
      await forceStopPackages(affectedPkgs);
    }
    return { saved: true, sysserverNewlyArmed, needsRebootReason };
  }

  function exportText() { return { config: serializeConfig(), list: JSON.stringify(names, null, 2) }; }

  /* ─── Backup / Restore ─────────────────────────────────────────────────
     Export the live config to BACKUP_DIR as a timestamped pair
     (COPG-<ts>.json + list-<ts>.json); import reads a chosen backup back in,
     validates the JSON, then re-saves through save() so the same chmod/chcon
     path runs and the in-memory model stays the single source of truth.
     In browser preview there's no filesystem: backupConfig() returns the data
     so the UI can offer a blob download, listBackups() is empty, and restore
     is driven by a file <input> via restoreFromText(). Designed so new export
     targets (e.g. extra files) only need a new entry in currentSnapshot(). ─── */

  function stamp() {
    const d = new Date(), p = n => String(n).padStart(2, '0');
    return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}` +
           `-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
  }

  function isPlainObject(o) { return !!o && typeof o === 'object' && !Array.isArray(o); }

  // Decide whether a parsed JSON object is a COPG.json (config) or a list.json
  // (display names) WITHOUT trusting the filename. Signals, strongest first:
  //   • any PACKAGES_* key or a cpu_spoof key → config (unambiguous shape)
  //   • every value is a string               → list   (flat pkg→name map)
  //   • any non-string (array/object) value   → config (config-shaped)
  //   • empty {}                              → list, but ambiguous (let the
  //     user confirm — an empty file could legitimately be either one).
  function detectKind(obj) {
    if (!isPlainObject(obj)) return { kind: 'config', ambiguous: false };
    const keys = Object.keys(obj);
    if (keys.some(k => /^PACKAGES_/i.test(k) || k === 'cpu_spoof'))
      return { kind: 'config', ambiguous: false };
    if (keys.length === 0) return { kind: 'list', ambiguous: true };
    if (Object.values(obj).every(v => typeof v === 'string'))
      return { kind: 'list', ambiguous: false };
    return { kind: 'config', ambiguous: false };
  }

  // Parse + classify a backup file's text. Throws on bad JSON / non-object so
  // the caller can surface an "invalid file" message. The import-from-file flow
  // uses this to show the detected type AND offer the user an override.
  function inspectBackup(text) {
    const obj = JSON.parse(text);                  // throws on malformed JSON
    if (!isPlainObject(obj)) throw new Error('Not a JSON object');
    const d = detectKind(obj);
    return { obj, kind: d.kind, ambiguous: d.ambiguous };
  }

  function applyConfigObject(obj) {
    config = isPlainObject(obj) ? obj : {};
    keyOrder = Object.keys(config);
  }
  function applyNamesObject(obj) { names = isPlainObject(obj) ? obj : {}; }

  // Snapshot of what export would write — the one place that lists backup files.
  function currentSnapshot() {
    const ts = stamp();
    return {
      ts,
      files: [
        { name: `COPG-${ts}.json`, kind: 'config', data: serializeConfig() },
        { name: `list-${ts}.json`, kind: 'list',   data: JSON.stringify(names, null, 2) },
      ],
    };
  }

  async function backupConfig() {
    const snap = currentSnapshot();
    if (!hasBridge()) return { preview: true, ts: snap.ts, files: snap.files };  // UI → blob download
    await execCommand(`mkdir -p '${shq(BACKUP_DIR)}'`);
    const written = [];
    for (const f of snap.files) {
      const path = `${BACKUP_DIR}/${f.name}`;
      await writeFileAtomic(path, f.data);
      written.push({ name: f.name, path, kind: f.kind });
    }
    return { preview: false, ts: snap.ts, dir: BACKUP_DIR, files: written };
  }

  // Device-only: list *.json in BACKUP_DIR, grouped into restorable sets.
  // Timestamped COPG-/list- files pair up by their <ts>; any other *.json file
  // is its own single-file entry (kind auto-detected at restore time).
  async function listBackups() {
    if (!hasBridge()) return [];
    let out = '';
    try { out = await execCommand(`ls -1 ${BACKUP_DIR}`); } catch (_) { return []; }
    const files = String(out).split('\n').map(s => s.trim()).filter(s => /\.json$/i.test(s));
    const sets = new Map();
    files.forEach(name => {
      const m = name.match(/^(COPG|list)-(\d{8}-\d{6})\.json$/i);
      const key = m ? m[2] : name;
      if (!sets.has(key)) sets.set(key, { ts: m ? m[2] : null, configFile: null, listFile: null, file: null });
      const set = sets.get(key);
      if (m && /^COPG$/i.test(m[1]))      set.configFile = name;
      else if (m && /^list$/i.test(m[1])) set.listFile = name;
      else                                set.file = name;
    });
    return [...sets.values()].sort((a, b) => {
      if (a.ts && b.ts) return b.ts.localeCompare(a.ts);   // newest timestamp first
      if (a.ts) return -1;
      if (b.ts) return 1;
      return (b.file || '').localeCompare(a.file || '');
    });
  }

  async function readApplyFile(name, forcedKind) {
    const full = `${BACKUP_DIR}/${name}`;
    const text = await execCommand(`cat '${shq(full)}'`);
    const obj  = JSON.parse(text);                       // throws on malformed → caller catches
    const kind = forcedKind || detectKind(obj).kind;
    if (kind === 'config') applyConfigObject(obj); else applyNamesObject(obj);
    return kind;
  }

  /* Peek device/package counts inside a backup without modifying live state */
  async function peekBackup(entry) {
    if (!hasBridge()) return null;
    const target = entry.configFile || entry.file;
    if (!target) return null;
    try {
      const text = await execCommand(`cat '${shq(BACKUP_DIR + '/' + target)}'`);
      const obj = JSON.parse(text);
      if (!isPlainObject(obj)) return null;
      const d = detectKind(obj);
      if (d.kind === 'list') return { names: Object.keys(obj).length };
      let devs = 0, pkgs = 0;
      const seen = new Set();
      const cpu = obj.cpu_spoof || {};
      (cpu.blacklist || []).forEach(p => seen.add(clean(String(p))));
      (cpu.cpu_only_packages || []).forEach(p => seen.add(clean(String(p))));
      Object.keys(obj).forEach(k => {
        if (k.endsWith('_DEVICE')) devs++;
        else if (k.startsWith('PACKAGES_') && Array.isArray(obj[k])) {
          obj[k].forEach(p => seen.add(clean(String(p))));
        }
      });
      pkgs = seen.size;
      return { devices: devs, packages: pkgs };
    } catch (_) { return null; }
  }

  /* Delete a backup set from BACKUP_DIR */
  async function deleteBackup(entry) {
    if (!hasBridge() || !entry) return false;
    const files = [entry.configFile, entry.listFile, entry.file].filter(Boolean);
    if (!files.length) return false;
    const quoted = files.map(f => `'${shq(BACKUP_DIR + '/' + f)}'`).join(' ');
    await execCommand(`rm -f ${quoted}`);
    return true;
  }

  // Restore an entry from listBackups(); re-saves through save().
  async function restoreBackup(entry) {
    if (!hasBridge()) return { saved: false, preview: true, restored: [] };
    const restored = [];
    if (entry.configFile || entry.listFile) {
      if (entry.configFile) restored.push(await readApplyFile(entry.configFile, 'config'));
      if (entry.listFile)   restored.push(await readApplyFile(entry.listFile, 'list'));
    } else if (entry.file) {
      restored.push(await readApplyFile(entry.file, null));
    }
    const res = await save();
    return { ...res, restored };
  }

  // Restore from raw text (file <input> / pasted JSON). Auto-detects the kind
  // unless the caller forces it ('config' | 'list') — the import UI passes the
  // user's chosen type so a wrong guess can never silently overwrite the other
  // file.
  async function restoreFromText(text, forcedKind) {
    const obj = JSON.parse(text);                        // throws on malformed
    if (!isPlainObject(obj)) throw new Error('Not a JSON object');
    const kind = forcedKind || detectKind(obj).kind;
    if (kind === 'config') applyConfigObject(obj); else applyNamesObject(obj);
    const res = await save();
    return { ...res, restored: [kind] };
  }

  // Download one URL to stdout and parse it as JSON. Tries curl, then wget,
  // then busybox wget — each a SINGLE simple command (no pipes/compound), per
  // the bridge constraint. A 404/HTML body fails JSON.parse → next downloader.
  async function fetchRemoteJson(url) {
    const cmds = [
      `curl -fsSL ${url}`,        // -f: fail on HTTP error, -L: follow redirects
      `wget -qO- ${url}`,
      `busybox wget -qO- ${url}`,
    ];
    let lastErr = null;
    for (const cmd of cmds) {
      try {
        const out = await execCommand(cmd);
        const obj = JSON.parse(String(out).trim());   // throws on empty/non-JSON
        if (!isPlainObject(obj)) throw new Error('remote payload is not a JSON object');
        return obj;
      } catch (e) { lastErr = e; }                     // fall through to next downloader
    }
    throw lastErr || new Error('no downloader available');
  }

  // Save the in-app console buffer to a timestamped .txt under LOG_DIR
  // (mirrors old.js's saveLogToFile, minus its existence-probing — the seconds
  // in stamp() make collisions effectively impossible, so no compound `ls`).
  // Browser preview has no FS → return the text for a blob download.
  async function saveLog(text) {
    const name = `COPG-LOG-${stamp()}.txt`;
    if (!hasBridge()) return { preview: true, name, data: text };
    await execCommand(`mkdir -p '${shq(LOG_DIR)}'`);
    const path = `${LOG_DIR}/${name}`;
    await writeFileAtomic(path, text);
    try { await execCommand(`chmod 644 '${shq(path)}'`); } catch (e) { console.warn('log chmod:', e); }
    return { preview: false, name, path };
  }

  // "Sync from GitHub": pull the latest COPG.json + list.json from the repo and
  // adopt them. Both are fetched BEFORE anything is applied so a half-failed
  // sync can't leave a mismatched config/list pair; auto-backup current config
  // first so user edits can always be restored.
  async function syncFromGitHub() {
    if (!hasBridge()) return { saved: false, preview: true, synced: [] };
    const cfg = await fetchRemoteJson(SYNC_CONFIG_URL);   // throws → caller shows fail toast
    const lst = await fetchRemoteJson(SYNC_LIST_URL);
    let autoBackup = null;
    try { autoBackup = await backupConfig(); } catch (_) {}
    applyConfigObject(cfg);
    applyNamesObject(lst);
    const res = await save();
    return { ...res, synced: ['config', 'list'], autoBackup };
  }

  /* ─── System info (real device data) ───────────────────────────────────
     Built from SIMPLE single-purpose bridge calls only — the same kind of
     plain command (`cat`, `getprop`, `uname`) that loadAll() proves works on
     this device. NO compound `;`/`$(...)`/`exit 0` scripts: some ksu.exec
     bridges choke on those (that's why the System tab stayed on "—" while the
     plain `cat` config load succeeded). Each value is read independently, so
     one failing call never blanks the rest.
       • getprop                  → Android/SDK + ABI list (ro.product.cpu.abilist)
       • uname -r                 → kernel
       • cat module.prop          → COPG version/code/author/description
       • cat <zygisk>/module.prop → Zygisk variant name (+ disable file)
       • ROOT BINARIES ARE NOT ON $PATH under ksu.exec — call them by absolute
         path: /data/adb/ksud, /data/adb/apd, /data/adb/magisk/magisk.        */
  let sysCache = null;

  // Absolute paths — root binaries are NOT on $PATH inside the ksu.exec shell.
  // `args` is a list: the binary is run once per arg and the outputs are joined
  // before parsing, because the version NAME and version CODE often come from
  // DIFFERENT subcommands:
  //   • KernelSU: `ksud -V` → name (e.g. 3.2.4); `ksud debug version` → code (32473)
  //   • Magisk:   `magisk -c` → name (e.g. 27.0); `magisk -V` → code (27000)
  const ROOT_BINS = {
    APatch:   { bin: '/data/adb/apd',            args: ['-V'] },
    KernelSU: { bin: '/data/adb/ksud',           args: ['-V', 'debug version'] },
    Magisk:   { bin: '/data/adb/magisk/magisk',  args: ['-c', '-V'] },
  };

  function cleanVer(s) { return (s || '').replace(/^(ksud?|kernelsu|apd?|magisk|version)[:\s]*/i, '').trim(); }

  /* Normalise a root-tool version string to "x.y.z(code)" when both are present.
     Input is the joined output of the tool's version subcommands (see ROOT_BINS),
     so it may contain the name and code in any order/separator; we extract the
     semver and the first standalone 4+ digit code and surface whatever we read. */
  function normRootVer(raw) {
    const s = (raw || '').replace(/\s+/g, ' ').trim();
    if (!s) return '';
    // 1) the semantic version, e.g. 3.2.4 (or v1.0.5)
    const sm = s.match(/v?(\d+\.\d+(?:\.\d+)?)/);
    const ver = sm ? sm[1] : '';
    // 2) the version CODE = any standalone run of 4+ digits that ISN'T part of
    //    the semver. Remove the semver first, then grab the first long number —
    //    this catches every separator (paren/colon/dot/dash/space): 3.2.4(32473),
    //    32473:3.2.4, v3.2.4-32473, 3.2.4.32473 …
    const rest = sm ? s.replace(sm[0], ' ') : s;
    const cm = rest.match(/(\d{4,})/);
    const code = cm ? cm[1] : '';
    if (ver && code) return `${ver}(${code})`;
    if (ver)  return ver;
    if (code) return code;
    return cleanVer(s);
  }

  // one prop out of a `getprop` dump: lines look like `[key]: [value]`
  function propOf(dump, key) {
    const m = (dump || '').match(new RegExp('\\[' + key.replace(/\./g, '\\.') + '\\]:\\s*\\[([^\\]]*)\\]'));
    return m ? m[1].trim() : '';
  }
  // one field out of a module.prop / build.prop style `key=value` dump
  function fieldOf(dump, key) {
    const m = (dump || '').match(new RegExp('^' + key + '=(.*)$', 'm'));
    return m ? m[1].trim() : '';
  }

  // best-effort single command → text ('' on any failure), never throws.
  // A non-zero exit here is EXPECTED, not an error: `code 127` just means that
  // root binary isn't installed (e.g. apd/magisk on a KSU device), `code 1`
  // means an optional file is absent (a `disable` flag, or a not-installed
  // zygisk variant). So these are logged at info level (gated behind Debug
  // Logs), never as warnings/errors — they're normal probing, not failures.
  async function tryCmd(cmd) {
    try { return (await execCommand(cmd)) || ''; }
    catch (e) { try { console.log(`sysinfo: "${cmd}" → ${e}`); } catch (_) {} return ''; }
  }

  /* Detect a root solution by its absolute binary; returns its version
     (name+code, normalised) or null when the binary isn't present. Runs each
     configured subcommand and joins the outputs so normRootVer sees both the
     version name and the version code. A missing binary yields no output. */
  async function detectRoot(name) {
    const { bin, args } = ROOT_BINS[name];
    let combined = '';
    for (const a of args) {
      const out = (await tryCmd(`${bin} ${a} 2>/dev/null`)).trim();
      if (out) combined += ' ' + out;
    }
    combined = combined.trim();
    if (!combined) return null;               // binary absent / no output
    return { name, version: normRootVer(combined) };
  }

  async function readZygisk(dir, label) {
    const prop = await tryCmd(`cat ${dir}/module.prop 2>/dev/null`);
    if (!prop.trim()) return null;                       // dir/module.prop absent
    const off = (await tryCmd(`ls ${dir}/disable 2>/dev/null`)).trim() !== '';
    return { variant: label, version: cleanVer(fieldOf(prop, 'version')), on: !off };
  }

  const SYS_CACHE_KEY = 'copg-sys-cache-v1';
  function readSysCache() {
    try {
      const raw = localStorage.getItem(SYS_CACHE_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch (_) { return null; }
  }
  function writeSysCache(info) {
    try { localStorage.setItem(SYS_CACHE_KEY, JSON.stringify(info)); } catch (_) {}
  }

  async function getSystemInfo(forceRefresh) {
    if (sysCache && !forceRefresh) return sysCache;
    if (!hasBridge()) return null;                       // preview: keep placeholders

    // Phase 1: probe /data/adb and /data/adb/modules ONCE each to avoid spawning
    // failing ksud/apd/magisk/zygisk forks (cuts startup shell forks dramatically).
    const [props, kernel, modProp, adbList, modList, ctrlPid, moduleDisable] = await Promise.all([
      tryCmd('getprop'),
      tryCmd('uname -r'),
      tryCmd('cat /data/adb/modules/COPG/module.prop 2>/dev/null'),
      tryCmd('ls -1 /data/adb 2>/dev/null'),
      tryCmd('ls -1 /data/adb/modules 2>/dev/null'),
      tryCmd('pidof controller 2>/dev/null'),
      tryCmd('ls /data/adb/modules/COPG/disable 2>/dev/null'),
    ]);

    const adbSet = new Set(String(adbList).split('\n').map(s => s.trim()).filter(Boolean));
    const modSet = new Set(String(modList).split('\n').map(s => s.trim()).filter(Boolean));

    const [apd, ksud, magisk, zNext, reZy] = await Promise.all([
      adbSet.has('apd') ? detectRoot('APatch') : Promise.resolve(null),
      adbSet.has('ksud') ? detectRoot('KernelSU') : Promise.resolve(null),
      adbSet.has('magisk') ? detectRoot('Magisk') : Promise.resolve(null),
      modSet.has('zygisksu') ? readZygisk('/data/adb/modules/zygisksu', 'Zygisk Next') : Promise.resolve(null),
      modSet.has('rezygisk') ? readZygisk('/data/adb/modules/rezygisk', 'ReZygisk') : Promise.resolve(null),
    ]);

    const android = propOf(props, 'ro.build.version.release');
    const sdk     = propOf(props, 'ro.build.version.sdk');
    const abilist = propOf(props, 'ro.product.cpu.abilist');
    const abi     = abilist || propOf(props, 'ro.product.cpu.abi');

    // Root: priority APatch → KernelSU → Magisk (mirrors customize.sh).
    const roots = [apd, ksud, magisk].filter(Boolean);
    const primary = roots[0] || null;
    const secondary = roots.filter(r => primary && r.name !== primary.name);

    // Zygisk: prefer an active (enabled) variant over a disabled one.
    const zygCandidates = [zNext, reZy].filter(Boolean);
    let zygisk = { variant: 'Not installed', version: '', on: false };
    if (zygCandidates.length) zygisk = zygCandidates.find(z => z.on) || zygCandidates[0];
    else if (primary && primary.name === 'Magisk') zygisk = { variant: 'Magisk Zygisk', version: '', on: true };

    const moduleOff = moduleDisable.trim() !== '';
    const controllerRunning = ctrlPid.trim() !== '';

    sysCache = {
      androidVer: android ? `${android}${sdk ? ` (API ${sdk})` : ''}` : '—',
      sdk,
      abi: abi || '—',
      fingerprint: propOf(props, 'ro.build.fingerprint'),
      kernel: kernel.trim() || '—',
      roots, primary, secondary,
      rootEnv: primary ? primary.name : 'Unknown',
      rootVersion: primary ? primary.version : '',
      rootVersionLabel: primary ? `${primary.name}${primary.version ? ' ' + primary.version : ''}` : '—',
      zygisk,
      zygiskLabel: zygisk.version
        ? `${zygisk.variant} (${/^v/i.test(zygisk.version) ? zygisk.version : 'v' + zygisk.version})`
        : zygisk.variant,
      version: cleanVer(fieldOf(modProp, 'version')),
      versionCode: fieldOf(modProp, 'versionCode'),
      author: fieldOf(modProp, 'author'),
      description: fieldOf(modProp, 'description'),
      moduleActive: !moduleOff,
      controllerRunning,
    };
    writeSysCache(sysCache);
    return sysCache;
  }

  /* ─── Installed packages (Set of package names) ─────────────────────────
     The host's package API differs by environment, so every call below is
     async-tolerant (await Promise.resolve — MMRL WebUI-X interfaces are
     Promise-based) and we try, in order: the KernelSU `ksu` API, the WebUI-X
     `$packageManager`, then a `pm` shell fallback. A diagnostic line is logged
     so the in-app Console shows exactly which interface answered. */
  let installedCache = null;

  /* Module interface via the SANITIZED module id (MMRL WebUI-X).
     https://mmrl.dev/guide/webuix/sanitized-ids — the host injects the module's
     interface under `$<sanitized id>`, where every char outside [a-zA-Z0-9_] in
     the module id is replaced with `_`. For module "COPG" that is `$COPG`. */
  const MODULE_ID = 'COPG';
  const SANITIZED_ID = MODULE_ID.replace(/[^a-zA-Z0-9_]/g, '_');
  function moduleInterface() { return w['$' + SANITIZED_ID] || w.$COPG || w.$copg || null; }

  /* Android ApplicationInfo flags (https://mmrl.dev/guide/webuix/application-info-flags) */
  const APP_FLAG_SYSTEM = 0x00000001;
  const APP_FLAG_UPDATED_SYSTEM_APP = 0x00000080;
  function flagsAreSystem(flags) {
    const f = Number(flags) || 0;
    return (f & APP_FLAG_SYSTEM) !== 0 || (f & APP_FLAG_UPDATED_SYSTEM_APP) !== 0;
  }

  const dlog = (m, t) => { try { if (w.logEvent) w.logEvent(m, t || 'info'); } catch (_) {} };

  /* Normalise whatever a package source returns into a clean string[] of
     package names. Handles: a JS array (already parsed), a `{packages:[…]}`
     object, a JSON-string array (ksu.listPackages returns a JSON STRING — see
     kernelsu-alt: it does `JSON.parse(ksu.listPackages(type))`), and a newline
     list from `pm list packages` whose lines look like `package:com.foo`. */
  function normalizePkgList(raw) {
    let arr = [];
    if (Array.isArray(raw)) arr = raw;
    else if (raw && typeof raw === 'object' && Array.isArray(raw.packages)) arr = raw.packages;
    else if (typeof raw === 'string') {
      const s = raw.trim();
      if (s.startsWith('[')) { try { arr = JSON.parse(s); } catch (_) { arr = s.split('\n'); } }
      else arr = s.split('\n');               // `pm list packages` lines
    }
    return arr
      .map(p => (typeof p === 'string' ? p : (p && (p.packageName || p.package)) || ''))
      .map(s => s.replace(/^package:/, '').trim())   // strip `pm` prefix
      .filter(Boolean);
  }

  /* Diagnostic: which package interfaces are present? Logged once. */
  let apisLogged = false;
  function logApis() {
    if (apisLogged) return; apisLogged = true;
    dlog('APIs: ksu=' + (typeof ksu) +
         ' $packageManager=' + (typeof (w.$packageManager)) +
         ' $' + SANITIZED_ID + '=' + (typeof moduleInterface()) +
         ' bridge=' + hasBridge());
  }

  async function getInstalledPackages() {
    if (installedCache) return installedCache;
    logApis();
    let arr = [], via = '';
    // 1) KernelSU API. Per kernelsu-alt, ksu.listPackages(type) is SYNCHRONOUS
    //    and returns a JSON STRING (the lib does JSON.parse(ksu.listPackages(type))).
    //    We await Promise.resolve so a host that returns a Promise still works,
    //    and normalizePkgList parses the JSON-string / array either way.
    try {
      if (typeof ksu !== 'undefined' && typeof ksu.listPackages === 'function') {
        arr = normalizePkgList(await Promise.resolve(ksu.listPackages('all')));
        if (arr.length) via = 'ksu.listPackages';
      }
    } catch (e) { dlog('ksu.listPackages failed: ' + e, 'warn'); }
    // 2) WebUI-X $packageManager (Promise-based on MMRL → must await)
    if (!arr.length && typeof w.$packageManager !== 'undefined' && typeof w.$packageManager.getInstalledPackages === 'function') {
      try {
        arr = normalizePkgList(await Promise.resolve(w.$packageManager.getInstalledPackages(0, 0)));
        if (arr.length) via = '$packageManager.getInstalledPackages';
      } catch (e) { dlog('$packageManager.getInstalledPackages failed: ' + e, 'warn'); }
    }
    // 3) shell pm — NO pipe. Some ksu.exec bridges choke on `|`/`$(...)` (the same
    //    bug that blanked System info), so run plain `pm list packages` and strip
    //    the `package:` prefix in JS (normalizePkgList), like kernelsu-alt's spawn().
    if (!arr.length && hasBridge()) {
      try {
        arr = normalizePkgList(await execCommand('pm list packages'));
        if (arr.length) via = 'pm list packages';
      } catch (e) { dlog('pm list packages failed: ' + e, 'warn'); }
    }
    dlog('Installed packages: ' + arr.length + (via ? ' via ' + via : ' (none)'), arr.length ? 'success' : 'warn');
    installedCache = new Set(arr);
    return installedCache;
  }

  async function isInstalled(cleanName) { return (await getInstalledPackages()).has(cleanName); }

  /* Set of SYSTEM package names — fallback via `pm -s` when app flags aren't
     available from getPackagesInfo / getApplicationInfo. Cached. */
  let systemCache = null;
  async function getSystemPackages() {
    if (systemCache) return systemCache;
    let arr = [];
    if (hasBridge()) {
      // plain command (no pipe) — normalizePkgList strips the `package:` prefix
      try { arr = normalizePkgList(await execCommand('pm list packages -s')); } catch (_) {}
    }
    systemCache = new Set(arr);
    return systemCache;
  }

  /* Best-effort single app label (async-tolerant; KSU then $packageManager). */
  async function getAppLabel(pkg) {
    try {
      if (typeof ksu !== 'undefined' && typeof ksu.getPackageInfo === 'function') {
        const i = await Promise.resolve(ksu.getPackageInfo(pkg));
        if (i && (i.appLabel || i.label)) return i.appLabel || i.label;
      }
      if (typeof w.$packageManager !== 'undefined' && typeof w.$packageManager.getApplicationInfo === 'function') {
        const i = await Promise.resolve(w.$packageManager.getApplicationInfo(pkg, 0, 0));
        if (i) { if (typeof i.getLabel === 'function') return i.getLabel(); if (i.label || i.appLabel) return i.label || i.appLabel; }
      }
    } catch (_) { /* fall through */ }
    return null;
  }

  /* FAST installed-app list for the picker: [{pkg, label, system}] sorted A→Z.
     Only package names are awaited here (cheap), with list.json / package-name
     labels, so the picker shows immediately. Real labels + system flags are
     filled afterwards via enrichApps() (background). */
  async function listInstalledApps() {
    const set = await getInstalledPackages();
    return [...set]
      .map(pkg => ({ pkg, label: names[clean(pkg)] || pkg, system: false }))
      .sort((a, b) => a.label.toLowerCase().localeCompare(b.label.toLowerCase()));
  }

  /* Background enrichment for the picker: real app label + isSystem flag.
     Tries, in order: ksu.getPackagesInfo (batch), $packageManager.getApplicationInfo
     (per-app, reads ApplicationInfo.flags), pm -s for the system set. Returns
     { labels:{pkg->label}, system:Set }. Runs AFTER the list is on screen. */
  async function enrichApps(pkgs) {
    const labels = {};
    const system = new Set();
    let sawSystemFlag = false;

    // (a) KSU batch. Per kernelsu-alt the contract is
    //     ksu.getPackagesInfo(JSON.stringify(pkgs)) → JSON STRING of
    //     [{packageName, appLabel, isSystem, versionName, versionCode, uid}].
    try {
      if (typeof ksu !== 'undefined' && typeof ksu.getPackagesInfo === 'function') {
        let raw = await Promise.resolve(ksu.getPackagesInfo(JSON.stringify(pkgs)));
        if (typeof raw === 'string') { try { raw = JSON.parse(raw); } catch (_) { raw = []; } }
        if (Array.isArray(raw)) raw.forEach((info, i) => {
          if (!info) return;
          const pkg = info.packageName || info.package || pkgs[i];
          const label = info.appLabel || info.label;
          if (pkg && label) labels[pkg] = label;
          let sys = null;
          if (typeof info.isSystem === 'boolean') sys = info.isSystem;
          else if (info.applicationInfo && info.applicationInfo.flags != null) sys = flagsAreSystem(info.applicationInfo.flags);
          else if (info.flags != null) sys = flagsAreSystem(info.flags);
          if (sys !== null) { sawSystemFlag = true; if (sys && pkg) system.add(pkg); }
        });
        dlog('enrich: ksu.getPackagesInfo → ' + Object.keys(labels).length + ' labels', 'info');
      }
    } catch (e) { dlog('enrich ksu.getPackagesInfo failed: ' + e, 'warn'); }

    // (b) WebUI-X per-app fallback for any still-missing labels (bounded)
    if (Object.keys(labels).length === 0 && typeof w.$packageManager !== 'undefined' && typeof w.$packageManager.getApplicationInfo === 'function') {
      let n = 0;
      for (const pkg of pkgs) {
        try {
          const i = await Promise.resolve(w.$packageManager.getApplicationInfo(pkg, 0, 0));
          if (i) {
            const label = (typeof i.getLabel === 'function') ? i.getLabel() : (i.label || i.appLabel);
            if (label) labels[pkg] = label;
            if (i.flags != null) { sawSystemFlag = true; if (flagsAreSystem(i.flags)) system.add(pkg); }
            n++;
          }
        } catch (_) { /* skip this app */ }
      }
      dlog('enrich: $packageManager.getApplicationInfo → ' + n + ' apps', 'info');
    }

    // (c) system-set fallback
    if (!sawSystemFlag) {
      try { (await getSystemPackages()).forEach(p => system.add(p)); } catch (_) {}
    }
    return { labels, system };
  }

  /* ─── Icon URLs (NOT base64) ───
     KsuWebUI's CSP blocks `data:` <img> but ALLOWS remote https <img>, so we let
     the WebView download the icon itself (off the bridge = no UI jank). We only
     use a bridge curl to SCRAPE the Play/F-Droid page for the icon URL (small
     stdout) — then hand the raw URL to an <img src>. The big base64 transfer +
     34KB localStorage write that lagged the UI are gone. */

  /* Scrape the Play page → direct play-lh icon URL (=s128). null on miss. */
  async function fetchPlayIconUrl(pkg) {
    if (!hasBridge()) return null;
    const p = shq(pkg);
    try {
      const found = await execCommand(
        `curl -sL --compressed --max-time 10 'https://play.google.com/store/apps/details?id=${p}&hl=en' 2>/dev/null | grep -o 'https://play-lh.googleusercontent.com/[^"\\\\=]*' | head -1`
      );
      const url = (found || '').trim().split('\n')[0];
      if (!url || !url.startsWith('https://play-lh')) return null;
      return `${url}=s128`;
    } catch (_) { return null; }
  }

  /* F-Droid icon URL fallback (open repo, no Play presence needed). */
  async function fetchFdroidIconUrl(pkg) {
    if (!hasBridge()) return null;
    const p = shq(pkg);
    try {
      const found = await execCommand(
        `curl -sL --compressed --max-time 10 'https://f-droid.org/en/packages/${p}/' 2>/dev/null | grep -o 'https://f-droid.org/repo/[^"]*\\.\\(png\\|webp\\)' | head -1`
      );
      const url = (found || '').trim().split('\n')[0];
      if (!url || !url.startsWith('https://f-droid.org/repo/')) return null;
      return url;
    } catch (_) { return null; }
  }

  /* Unified best-effort icon URL: Play first, then F-Droid. */
  async function fetchAppIconUrl(pkg) {
    return (await fetchPlayIconUrl(pkg)) || (await fetchFdroidIconUrl(pkg)) || null;
  }

  /* ─── Batch icon fetch to local files (device only) ───
     The lag comes from ONE `ksu.exec` (ksud fork) per icon. Instead fire a SINGLE
     detached background shell that downloads ALL missing icons to
     webroot/icons/<pkg>.png, then exits — JS just renders local <img src> (off
     the bridge). Returns fast (the worker is nohup-detached); the UI never waits.
     Files inherit the icons dir's system_file context (+ explicit chmod/chcon),
     so the WebView can read them and they survive offline. */
  const ICON_DIR_ABS = '/data/adb/modules/COPG/webroot/icons';
  const ICON_SCRIPT = '/data/adb/modules/COPG/icons_fetch.sh';
  // utf8-safe base64 of an ASCII script (avoids all shell-quoting of the body)
  function b64(s) { try { return btoa(unescape(encodeURIComponent(s))); } catch (_) { return btoa(s); } }

  async function batchFetchIcons(pkgs) {
    if (!hasBridge() || !pkgs || !pkgs.length) return false;
    // package names are [A-Za-z0-9._]; filter keeps the shell for-loop injection-safe
    const list = [...new Set(pkgs)].filter(p => /^[A-Za-z0-9._]+$/.test(p));
    if (!list.length) return false;
    const body = [
      '#!/system/bin/sh',
      'ICONS="' + ICON_DIR_ABS + '"',
      'LOCK="/data/adb/modules/COPG/.icons_fetch.lock"',
      'UA="Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 Chrome/120 Mobile"',
      'if ! mkdir "$LOCK" 2>/dev/null; then',
      '  exit 0',
      'fi',
      'trap "rmdir \\"$LOCK\\" 2>/dev/null" EXIT INT TERM',
      'mkdir -p "$ICONS"',
      'chcon u:object_r:system_file:s0 "$ICONS" 2>/dev/null',
      'for p in ' + list.join(' ') + '; do',
      '  f="$ICONS/$p.png"',
      '  [ -s "$f" ] && continue',
      '  u=$(curl -sL --compressed --max-time 10 "https://play.google.com/store/apps/details?id=$p&hl=en" 2>/dev/null | grep -o "https://play-lh.googleusercontent.com/[^\\"=]*" | head -1)',
      '  [ -n "$u" ] && curl -sL --compressed --max-time 10 "${u}=s128" -o "$f" 2>/dev/null',
      '  if [ ! -s "$f" ]; then',
      '    a=$(curl -sL --compressed --max-time 12 -A "$UA" "https://apkpure.net/-/$p" 2>/dev/null | grep -o "app-icon-img\\"[^>]*src=\\"https://image.winudf.com/[^\\"]*\\"" | head -1 | sed "s/.*src=\\"//; s/\\"$//; s/&amp;/\\&/g")',
      '    [ -n "$a" ] && curl -sL --compressed --max-time 12 -A "$UA" "$a" -o "$f" 2>/dev/null',
      '  fi',
      '  if [ ! -s "$f" ]; then',
      '    v=$(curl -sL --compressed --max-time 10 "https://f-droid.org/en/packages/$p/" 2>/dev/null | grep -o "https://f-droid.org/repo/[^\\"]*\\.\\(png\\|webp\\)" | head -1)',
      '    [ -n "$v" ] && curl -sL --compressed --max-time 10 "$v" -o "$f" 2>/dev/null',
      '  fi',
      '  if [ -s "$f" ]; then chmod 644 "$f"; chcon u:object_r:system_file:s0 "$f" 2>/dev/null; else rm -f "$f"; fi',
      'done',
      'touch "$ICONS/.done"',
      '',
    ].join('\n');
    try {
      await writeFileAtomic(ICON_SCRIPT, body);
      // launch detached: the worker runs in the background, this returns at once
      await execCommand(`sh -c 'nohup sh ${ICON_SCRIPT} >/dev/null 2>&1 &'`);
      return true;
    } catch (_) { return false; }
  }

  /* Wipe every cached icon file so they re-download fresh (e.g. a game changed
     its icon). The UI then re-renders + re-batches the missing ones. Device only. */
  async function clearIconCache() {
    if (!hasBridge()) return false;
    try { await execCommand(`rm -f ${ICON_DIR_ABS}/*.png ${ICON_DIR_ABS}/.done`); return true; }
    catch (_) { return false; }
  }

  /* ─── Public API ─── */
  /* Immersive fullscreen toggle — KernelSU / ReZygisk WebUI bridge (`ksu.fullScreen`).
     true = fullscreen (status bar hidden), false = status bar shown. No-op when the
     bridge is absent (browser preview) or the host doesn't expose `fullScreen`. The
     page already pads `env(safe-area-inset-top)` (base.css) so content stays clear of
     the notch/clock while immersive. */
  function setFullscreen(on) {
    try {
      if (typeof ksu !== 'undefined' && typeof ksu.fullScreen === 'function') ksu.fullScreen(!!on);
    } catch (e) { dlog('fullScreen bridge failed: ' + e, 'warn'); }
  }

  w.COPG = {
    MODULE_DIR, CONFIG_PATH, LIST_PATH, BACKUP_DIR,
    execCommand, hasBridge,
    loadAll,
    // selectors
    listDevices, listPackages, nameFor, locate, deviceNameExists,
    // mutations
    upsertDevice, deleteDevice, upsertPackage, deletePackage,
    // persistence
    save, exportText, forceStopPackages,
    // backup / restore
    backupConfig, listBackups, peekBackup, deleteBackup, restoreBackup, restoreFromText, inspectBackup, syncFromGitHub, saveLog,
    // system / device-environment info
    getSystemInfo, readSysCache, setFullscreen, getSysServerStatus, rebootDevice,
    // installed apps + icons (KSU API with pm fallback)
    getInstalledPackages, getSystemPackages, isInstalled, getAppLabel, listInstalledApps, enrichApps,
    fetchPlayIconUrl, fetchFdroidIconUrl, fetchAppIconUrl, batchFetchIcons, clearIconCache,
    // helpers exposed for modals/UI
    clean, tagsOf, hasTag, deviceKeyFromName, pkgKeyOf,
    sdkFromAndroid, androidFromSdk, deriveAndroidId,
    cpuModelOf, setCpuModel, getCpuModels, cpuModelName, importCpuModel,
    gpuModelOf, setGpuModel, getGpuModels, gpuModelName,
    // flags / raw access
    get config()    { return config; },
    get keyOrder()  { return keyOrder; },
    get names()     { return names; },
    get previewUnsaved() { return previewUnsaved; },
    set previewUnsaved(v) { previewUnsaved = v; },
    get installedSet()   { return installedCache || new Set(); },
  };

})(window);
