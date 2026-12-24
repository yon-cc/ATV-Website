/* =====================================================================
   PORTAL DE ASESORES — AT Viaja por el Mundo
   1. Inicio de sesión con Google (nombre, foto y Google Drive).
   2. PIN personal: de él sale la llave de cifrado (AES-256-GCM,
      PBKDF2-SHA256 con 310.000 vueltas). Sin el PIN nada se puede leer.
   3. Motor de IA (Claude Haiku por defecto o Gemini) con clave propia,
      guardada cifrada.
   Todo lo que se guarda en el equipo (cotizaciones, fotos, borradores,
   plantillas) y las copias en Google Drive va cifrado. El portal se
   bloquea solo tras 15 minutos sin uso.
   ===================================================================== */
(() => {
  'use strict';
  const CFG = window.AT_CONFIG || {};
  const LOCK_MIN = CFG.lockMinutes || 15;
  const ENGINES = {
    claude: { name: 'Claude', model: CFG.claudeModel || 'claude-haiku-5-5', keyHint: 'sk-ant-…', where: 'platform.claude.com → API keys' },
    gemini: { name: 'Gemini', model: CFG.geminiModel || 'gemini-2.5-flash', keyHint: 'AIza…', where: 'aistudio.google.com → Get API key' }
  };
  const $ = s => document.getElementById(s);
  const te = new TextEncoder(), td = new TextDecoder();
  const b64 = u8 => { let s = ''; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000)); return btoa(s) };
  const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const LX = { get: k => { try { return localStorage.getItem(k) } catch (e) { return null } }, set: (k, v) => { try { v == null ? localStorage.removeItem(k) : localStorage.setItem(k, v) } catch (e) {} } };

  /* ---------- cifrado ---------- */
  let CK = null, SUB = null;   // llave en memoria (no exportable) y usuario de Google
  async function deriveKey(pin, sub) {
    const base = await crypto.subtle.importKey('raw', te.encode(pin), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: te.encode('AT-portal-v1:' + sub), iterations: 310000 }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function enc(value, key = CK) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, te.encode(JSON.stringify(value))));
    return { __atenc: 1, iv: b64(iv), d: b64(ct) };
  }
  async function dec(box, key = CK) {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(box.iv) }, key, unb64(box.d));
    return JSON.parse(td.decode(pt));
  }
  const isBox = v => v && typeof v === 'object' && v.__atenc === 1;

  /* almacenamiento del cotizador (IndexedDB) cifrado de forma transparente */
  const _get = IDB.get, _set = IDB.set;
  IDB.set = async (k, v) => { if (!CK) return; return _set(k, await enc(v)) };
  IDB.get = async k => {
    const v = await _get(k);
    if (!isBox(v)) return v;
    if (!CK) return undefined;
    try { return await dec(v) } catch (e) { return undefined }   // de otro asesor o PIN distinto
  };

  /* ---------- 3. motor de IA ---------- */
  function makeDirectSample(ai) {
    const eng = ENGINES[ai.engine] || ENGINES.claude, model = ai.model || eng.model;
    const JSYS = 'Respondes ÚNICAMENTE con un objeto JSON válido: sin texto antes ni después, sin bloques de código ni comentarios. Comillas dobles escapadas dentro de los textos.';
    const call = async (prompt, opts = {}, json = false, quick = false) => {
      const imgs = [];
      for (const b of (opts.images || []).slice(0, 20)) imgs.push(await blobToB64(b));
      const text = typeof prompt === 'string' ? prompt : JSON.stringify(prompt);
      let r, d = {};
      const send = (thinkOff) => {
        if (ai.engine === 'gemini') {
          const gc = { maxOutputTokens: 32768 }; if (json) gc.responseMimeType = 'application/json';
          return fetch(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`, {
            method: 'POST', signal: opts.signal, referrerPolicy: 'no-referrer',
            headers: { 'Content-Type': 'application/json', 'x-goog-api-key': ai.key },
            body: JSON.stringify({ ...(json ? { systemInstruction: { parts: [{ text: JSYS }] } } : {}), contents: [{ role: 'user', parts: [...imgs.map(i => ({ inline_data: { mime_type: i.media_type, data: i.data } })), { text }] }], generationConfig: gc })
          });
        }
        const body = { model, max_tokens: 20000, messages: [{ role: 'user', content: [...imgs.map(i => ({ type: 'image', source: { type: 'base64', media_type: i.media_type, data: i.data } })), { type: 'text', text }] }] };
        if (json) body.system = JSYS;
        if (thinkOff) body.thinking = { type: 'disabled' };
        return fetch('https://api.anthropic.com/v1/messages', {
          method: 'POST', signal: opts.signal, referrerPolicy: 'no-referrer',
          headers: { 'Content-Type': 'application/json', 'x-api-key': ai.key, 'anthropic-version': '2023-06-01', 'anthropic-dangerous-direct-browser-access': 'true' },
          body: JSON.stringify(body)
        });
      };
      try {
        r = await send(quick);
        if (quick && r.status === 400) r = await send(false);   // si el modelo no acepta apagar el razonamiento
      } catch (e) { if (e && e.name === 'AbortError') throw { code: 'cancelled' }; throw { code: 'network' } }
      try { d = await r.json() } catch (e) {}
      if (r.status === 401 || r.status === 403 || (r.status === 400 && /api.?key/i.test(JSON.stringify(d)))) throw { code: 'bad_key' };
      if (r.status === 429 || r.status === 529) throw { code: 'rate_limited' };
      if (!r.ok) throw { code: 'upstream', message: (d.error && (d.error.message || d.error.type)) || '' };
      const cand = ((d.candidates || [])[0] || {});
      const out = ai.engine === 'gemini'
        ? (cand.content || { parts: [] }).parts.filter(p => !p.thought).map(p => p.text || '').join('')
        : (d.content || []).filter(c => c.type === 'text').map(c => c.text).join('');
      return { text: out, truncated: d.stop_reason === 'max_tokens' || cand.finishReason === 'MAX_TOKENS' };
    };
    const parse = t => {
      try { return parseJSONText(t) } catch (e) {}
      let x = String(t || '').replace(/```(?:json)?/gi, ''); const a = x.indexOf('{'); if (a >= 0) x = x.slice(a);
      if (window.JSONRepair) {
        const b = x.lastIndexOf('}');
        for (const v of [b > 0 ? x.slice(0, b + 1) : x, x]) {
          try { let o = JSON.parse(JSONRepair.jsonrepair(v)); if (Array.isArray(o)) o = o.find(z => z && typeof z === 'object' && !Array.isArray(z)); if (o && typeof o === 'object') return o } catch (e) {}
        }
      }
      throw { code: 'invalid_json' };
    };
    const f = (p, o) => call(p, o);
    f.json = async (p, o = {}) => {
      let r = await call(p, o, true);
      try { if (r.truncated) throw 0; return parse(r.text) } catch (e) {
        if (o.signal && o.signal.aborted) throw { code: 'cancelled' };
        window.ATP_LAST_RAW = (r.text || '').slice(0, 4000);
        r = await call((typeof p === 'string' ? p : JSON.stringify(p)) + '\n\nIMPORTANTE: tu respuesta anterior no fue un JSON válido. Responde SOLO con el objeto JSON completo y válido. Textos cortos.', o, true, true);
        return parse(r.text);
      }
    };
    f.limits = async () => ({ images: { maxCount: 20 } });
    f.isApi = true;
    return f;
  }
  let AI = null;
  const aiKeyName = () => 'atp_ai_' + SUB;
  async function loadAI() { const raw = LX.get(aiKeyName()); if (!raw) return null; try { return await dec(JSON.parse(raw)) } catch (e) { return null } }
  async function saveAI(ai) { LX.set(aiKeyName(), JSON.stringify(await enc(ai))) }
  window.ATP_SAMPLE = () => AI ? makeDirectSample(AI) : null;
  LX.set('atp_ai', null);  // versión anterior guardaba la clave sin cifrar: se elimina

  /* ---------- 1. Google ---------- */
  const G = { token: null, exp: 0, user: null, folder: null, tc: null };
  const SCOPES = 'openid email profile https://www.googleapis.com/auth/drive.file';
  const gReady = () => new Promise((res, rej) => {
    if (window.google && google.accounts && google.accounts.oauth2) return res();
    const s = document.createElement('script'); s.src = 'https://accounts.google.com/gsi/client'; s.async = true;
    s.onload = () => res(); s.onerror = () => rej(new Error('gsi')); document.head.appendChild(s);
  });
  function getToken(prompt) {
    return new Promise(async (res, rej) => {
      try { await gReady() } catch (e) { return rej({ code: 'gsi' }) }
      if (!G.tc) G.tc = google.accounts.oauth2.initTokenClient({ client_id: CFG.googleClientId, scope: SCOPES, callback: () => {} });
      G.tc.callback = r => { if (r.error) return rej({ code: r.error }); G.token = r.access_token; G.exp = Date.now() + (Number(r.expires_in || 3600) - 120) * 1000; res(G.token) };
      G.tc.error_callback = e => rej({ code: (e && e.type) || 'popup' });
      G.tc.requestAccessToken({ prompt: prompt || '', login_hint: (G.user && G.user.email) || LX.get('atp_last_email') || undefined });
    });
  }
  const token = async () => (G.token && Date.now() < G.exp) ? G.token : getToken('');
  async function gfetch(url, opt = {}) {
    const go = t => fetch(url, { ...opt, referrerPolicy: 'no-referrer', headers: { ...(opt.headers || {}), Authorization: 'Bearer ' + t } });
    let r = await go(await token());
    if (r.status === 401) { G.token = null; r = await go(await token()) }
    return r;
  }
  async function photoData(url) {
    if (!url) return '';
    try {
      const b = await (await fetch(url.replace(/=s\d+(-c)?$/, '') + '=s256-c', { referrerPolicy: 'no-referrer' })).blob();
      return await new Promise(r => { const fr = new FileReader(); fr.onload = () => r(fr.result); fr.onerror = () => r(''); fr.readAsDataURL(b) });
    } catch (e) { return '' }
  }

  /* ---------- Google Drive (todo cifrado salvo los PDF/imágenes para el cliente) ---------- */
  const FOLDER_NAME = 'Cotizaciones AT';
  async function folderId() {
    if (G.folder) return G.folder;
    const q = encodeURIComponent(`name='${FOLDER_NAME}' and mimeType='application/vnd.google-apps.folder' and trashed=false`);
    const r = await (await gfetch(`https://www.googleapis.com/drive/v3/files?q=${q}&fields=files(id)&spaces=drive`)).json();
    if (r.files && r.files[0]) return (G.folder = r.files[0].id);
    const c = await (await gfetch('https://www.googleapis.com/drive/v3/files?fields=id', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: FOLDER_NAME, mimeType: 'application/vnd.google-apps.folder' }) })).json();
    return (G.folder = c.id);
  }
  async function upload(name, blob, existingId, props) {
    const meta = existingId ? { name } : { name, parents: [await folderId()], appProperties: props || {} };
    const fd = new FormData();
    fd.append('metadata', new Blob([JSON.stringify(meta)], { type: 'application/json' }));
    fd.append('file', blob);
    const url = existingId ? `https://www.googleapis.com/upload/drive/v3/files/${existingId}?uploadType=multipart&fields=id,modifiedTime` : 'https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,modifiedTime';
    const r = await gfetch(url, { method: existingId ? 'PATCH' : 'POST', body: fd });
    if (r.status === 404 && existingId) return upload(name, blob, null, props);
    if (!r.ok) throw { code: 'drive', status: r.status };
    return r.json();
  }
  async function listByProp(prop) {
    const fid = await folderId();
    const q = encodeURIComponent(`'${fid}' in parents and trashed=false and appProperties has { key='${prop}' and value='1' }`);
    const r = await (await gfetch(`https://www.googleapis.com/drive/v3/files?q=${q}&fields=files(id,name,modifiedTime,appProperties)&pageSize=500`)).json();
    return r.files || [];
  }
  const encBlob = async v => new Blob([JSON.stringify({ app: 'Portal AT', v: 2, box: await enc(v) })], { type: 'application/octet-stream' });
  async function readBox(id) { const d = await (await gfetch(`https://www.googleapis.com/drive/v3/files/${id}?alt=media`)).json(); return dec(d.box) }

  /* PIN: verificación local y en Drive (para entrar desde otro equipo con el mismo PIN) */
  const verKey = () => 'atp_v_' + SUB;
  async function driveVerifier() { try { const f = await listByProp('atKey'); return f[0] || null } catch (e) { return null } }

  /* ===== Sincronización con Google Drive (v4.8) =====
     • Cada foto se sube UNA vez, cifrada, en su propio archivo (sin límite de 5 MB: subida reanudable).
     • Cada cotización se sube cifrada y liviana (con referencias a sus fotos).
     • La biblioteca (hoteles, stop over, actividades, plantillas y logos de aerolíneas) va en su propio archivo.
     • Si algo falla, no se detiene todo: sigue con lo demás y lo reintenta solo. */
  const syncKey = () => 'atp_sync_' + SUB, phKey = () => 'atp_ph_' + SUB, libKey = () => 'atp_lib_' + SUB;
  const jget = k => { try { return JSON.parse(LX.get(k) || '{}') } catch (e) { return {} } };
  const syncMap = () => jget(syncKey()), saveMap = m => LX.set(syncKey(), JSON.stringify(m));
  const phMap = () => jget(phKey()), savePh = m => LX.set(phKey(), JSON.stringify(m));
  let syncT = 0, syncing = false, pullT = 0, autoOn = false, needToken = false, pending = 0;
  const scheduleSync = (ms = 1500) => { clearTimeout(syncT); syncT = setTimeout(syncNow, ms) };
  const tokenOk = () => G.token && Date.now() < G.exp;
  const refsOf = (o, set = new Set()) => { const w = x => { if (typeof x === 'string') { if (x.startsWith(MREF)) set.add(x.slice(3)) } else if (Array.isArray(x)) x.forEach(w); else if (x && typeof x === 'object') Object.values(x).forEach(w) }; w(o); return set };
  const clone = o => JSON.parse(JSON.stringify(o));
  async function bigUpload(name, blob, existingId, props) {
    if (blob.size < 4 * 1048576) return upload(name, blob, existingId, props);
    const meta = existingId ? { name } : { name, parents: [await folderId()], appProperties: props || {} };
    const init = await gfetch(existingId ? `https://www.googleapis.com/upload/drive/v3/files/${existingId}?uploadType=resumable&fields=id,modifiedTime` : 'https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&fields=id,modifiedTime',
      { method: existingId ? 'PATCH' : 'POST', headers: { 'Content-Type': 'application/json; charset=UTF-8', 'X-Upload-Content-Type': 'application/octet-stream', 'X-Upload-Content-Length': String(blob.size) }, body: JSON.stringify(meta) });
    if (init.status === 404 && existingId) return bigUpload(name, blob, null, props);
    const loc = init.ok && init.headers.get('Location'); if (!loc) throw { code: 'drive', status: init.status };
    const r = await fetch(loc, { method: 'PUT', body: blob });
    if (!r.ok) throw { code: 'drive', status: r.status };
    return r.json();
  }
  async function listAll(prop) {
    const fid = await folderId(), out = []; let pt = '';
    const q = encodeURIComponent(`'${fid}' in parents and trashed=false and appProperties has { key='${prop}' and value='1' }`);
    do {
      const r = await (await gfetch(`https://www.googleapis.com/drive/v3/files?q=${q}&fields=nextPageToken,files(id,name,modifiedTime,appProperties)&pageSize=1000${pt ? '&pageToken=' + encodeURIComponent(pt) : ''}`)).json();
      if (r.error) throw { code: 'drive', status: r.error.code };
      out.push(...(r.files || [])); pt = r.nextPageToken || '';
    } while (pt);
    return out;
  }
  /* sube las fotos que falten en Drive */
  const phBusy = new Map();
  async function pushPhoto(h, ph) {
    if (ph[h]) return true;
    if (phBusy.has(h)) return phBusy.get(h);
    const p = (async () => {
      let d = MCACHE.get(h); if (!d) { try { d = await IDB.get('at_m_' + h) } catch (e) { d = null } }
      if (!d) return true;                               // no existe en este equipo
      const f = await bigUpload(`foto-${h}.atenc`, await encBlob(d), null, { atPhoto: '1', h }); ph[h] = f.id; savePh(ph); return true;
    })().catch(e => { if (e && (e.status === 401 || e.status === 403)) throw e; return false }).finally(() => phBusy.delete(h));
    phBusy.set(h, p); return p;
  }
  /* sube las fotos que falten en Drive; devuelve cuántas fallaron */
  async function pushPhotos(hs, ph) { let fails = 0; for (const h of hs) if (!(await pushPhoto(h, ph))) fails++; return fails }
  /* biblioteca: hoteles, stop over, actividades, plantillas y logos de aerolíneas */
  const libData = () => ({ v: 1, hoteles: ST.get(LS_HLIB, []) || [], plantillas: ST.get(LS_TPL, []) || [], aerolineas: lsGet(AIRL, {}) || {}, ocultas: hiddenTpl() });
  const libSig = l => mHash(JSON.stringify([l.hoteles, l.plantillas, Object.keys(l.aerolineas).sort(), Object.values(l.aerolineas).map(v => String(v).length), l.ocultas]));
  async function syncNow() {
    if (syncing || !CK || !me || !me.google) return;
    if (!tokenOk()) { needToken = true; return setSync('bad', 'Toca aquí para reconectar tu Drive y seguir guardando') }
    syncing = true; needToken = false;
    let fails = 0, done = 0;
    try {
      const map = syncMap(), ph = phMap();
      for (const [n, v] of Object.entries(map)) if (v && v.del && v.id && !v.gone) {
        try { const r = await gfetch(`https://www.googleapis.com/drive/v3/files/${v.id}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ trashed: true }) }); if (r.ok || r.status === 404) { v.gone = 1; saveMap(map) } } catch (e) {}
      }
      const list = savedList().filter(q => q && q.quote && q.quote.number);
      list.forEach(q => { const e = map[q.quote.number]; if (e && e.del) { delete map[q.quote.number] } });
      const todo = list.filter(q => !(map[q.quote.number] && map[q.quote.number].s === (q.savedAt || '') && map[q.quote.number].f === 2));
      pending = todo.length;
      const one = async q0 => {
        const num = q0.quote.number;
        try {
          const q = (await dehydrate(clone(q0))) || q0;     // liviana: solo referencias a las fotos
          if (await pushPhotos(refsOf(q), ph)) { fails++; return }   // no se sube la cotización sin sus fotos
          const f = await bigUpload(`${num.replace(/[^\w-]/g, '')}.atenc`, await encBlob(q), map[num] && map[num].id, { atQuote: '1', f: '2' });
          map[num] = { id: f.id, s: q0.savedAt || '', m: f.modifiedTime, f: 2 }; saveMap(map); done++; pending--;
          setSync('busy', `Guardando en tu Drive… ${done} de ${todo.length}`);
        } catch (e) { if (e && (e.status === 401 || e.status === 403)) throw e; fails++ }
      };
      if (todo.length) setSync('busy', `Guardando en tu Drive… 0 de ${todo.length}`);
      for (let i = 0; i < todo.length; i += 3) await Promise.all(todo.slice(i, i + 3).map(one));
      /* biblioteca */
      const lib = libData(), sig = libSig(lib), li = jget(libKey());
      if (li.sig !== sig) {
        setSync('busy', 'Guardando hoteles, plantillas y aerolíneas en tu Drive…');
        const f1 = await pushPhotos(refsOf(lib), ph);
        if (f1) fails++;
        else { const f = await bigUpload('biblioteca.atenc', await encBlob(lib), li.id, { atLib: '1' }); LX.set(libKey(), JSON.stringify({ id: f.id, sig, m: f.modifiedTime })) }
      }
      if (fails) { setSync('bad', `${fails} sin subir todavía; se reintenta solo en un minuto`); scheduleSync(60000) }
      else setSync('ok', `Todo guardado y cifrado en tu Drive · ${list.length} cotizaci${list.length === 1 ? 'ón' : 'ones'}`);
    } catch (e) {
      if (e && (e.status === 401 || e.status === 403)) { needToken = true; G.token = null; setSync('bad', 'Toca aquí para reconectar tu Drive y seguir guardando') }
      else { setSync('bad', 'No se pudo guardar en Drive. Se reintenta solo en un minuto.'); scheduleSync(60000) }
    }
    syncing = false;
  }
  /* trae fotos que faltan en este equipo */
  let phIndex = null;
  async function pullPhotos(hs) {
    const miss = [];
    for (const h of hs) { if (MCACHE.has(h)) continue; let d = null; try { d = await IDB.get('at_m_' + h) } catch (e) {} if (!d) miss.push(h) }
    if (!miss.length) return 0;
    if (!phIndex) { phIndex = {}; (await listAll('atPhoto')).forEach(f => { if (f.appProperties && f.appProperties.h) phIndex[f.appProperties.h] = f.id }) }
    const ph = phMap(); let n = 0;
    for (const h of miss) { const id = phIndex[h]; if (!id) continue; try { const d = await readBox(id); if (d) { await IDB.set('at_m_' + h, d); MCACHE.set(h, d); ph[h] = id; n++ } } catch (e) {} }
    savePh(ph); return n;
  }
  /* trae lo nuevo o cambiado desde cualquier otro equipo */
  async function pullNow() {
    if (syncing || !CK || !me || !me.google) return;
    if (!tokenOk()) { needToken = true; return setSync('bad', 'Toca aquí para reconectar tu Drive y seguir guardando') }
    syncing = true; phIndex = null;
    let changed = 0;
    try {
      setSync('busy', 'Revisando tu Drive…');
      const files = await listAll('atQuote'), map = syncMap(), byId = {};
      Object.entries(map).forEach(([num, v]) => { byId[v.id] = num });
      const list = savedList(); let k = 0;
      for (const f of files) {
        k++;
        const known = byId[f.id] && map[byId[f.id]];
        if (known && (known.del || known.m === f.modifiedTime)) continue;
        if (files.length > 5) setSync('busy', `Trayendo tus cotizaciones de Drive… ${k} de ${files.length}`);
        let q; try { q = await readBox(f.id) } catch (e) { continue }
        const num = q && q.quote && q.quote.number; if (!num) continue;
        await pullPhotos(refsOf(q));
        const i = list.findIndex(x => x.quote && x.quote.number === num);
        const local = i >= 0 ? list[i] : null;
        const remoteNewer = !local || String(q.savedAt || '') > String(local.savedAt || '');
        if (remoteNewer) {
          const c = (await dehydrate(clone(q))) || q;
          if (i >= 0) list[i] = c; else list.push(c);
          changed++;
        }
        map[num] = { id: f.id, s: remoteNewer ? (q.savedAt || '') : ((known && known.s) || ''), m: f.modifiedTime, f: (f.appProperties && f.appProperties.f === '2') ? 2 : 1 };
      }
      /* lo que el asesor borró en otro equipo también se quita aquí (si aquí no se cambió después) */
      const live = new Set(files.map(f => f.id));
      for (const [num, v] of Object.entries(map)) {
        if (!v || !v.id || v.del || live.has(v.id)) continue;
        const i = list.findIndex(x => x.quote && x.quote.number === num);
        if (i >= 0 && String(list[i].savedAt || '') === String(v.s || '')) { list.splice(i, 1); changed++ }
        delete map[num];
      }
      saveMap(map);
      if (changed) {
        list.sort((a, b) => String(b.savedAt || '').localeCompare(String(a.savedAt || '')));
        syncing = false; await ST.setAsync(LS.saved, list); syncing = true;
        if (me) { me.count = list.length; saveProfiles() }
        try { refreshLoad() } catch (e) {}
      }
      /* biblioteca de otros equipos: se suma a la de este */
      const libs = await listAll('atLib'), li = jget(libKey());
      const lf = libs.sort((a, b) => String(b.modifiedTime).localeCompare(String(a.modifiedTime)))[0];
      if (lf && lf.modifiedTime !== li.m) {
        let r = null; try { r = await readBox(lf.id) } catch (e) {}
        if (r) {
          await pullPhotos(refsOf(r));
          const kH = e => e.id || [lkind(e), lname(e), e.dest || ''].join('|'), kT = t => t.id || t.name;
          const H = (ST.get(LS_HLIB, []) || []).slice(), hs = new Set(H.map(kH)); (r.hoteles || []).forEach(e => { if (e && !hs.has(kH(e))) { H.push(e); hs.add(kH(e)) } });
          const T = (ST.get(LS_TPL, []) || []).slice(), ts = new Set(T.map(kT)); (r.plantillas || []).forEach(e => { if (e && !ts.has(kT(e))) { T.push(e); ts.add(kT(e)) } });
          const A = lsGet(AIRL, {}) || {}; Object.entries(r.aerolineas || {}).forEach(([a, v]) => { if (v && !A[a]) A[a] = v });
          syncing = false; await ST.setAsync(LS_HLIB, H); await ST.setAsync(LS_TPL, T); lsSet(AIRL, A); syncing = true;
          if (Array.isArray(r.ocultas) && r.ocultas.length) lsSet('at_tpl_hidden', [...new Set([...hiddenTpl(), ...r.ocultas])]);
          LX.set(libKey(), JSON.stringify({ ...li, id: lf.id, m: lf.modifiedTime, sig: '' }));   // se vuelve a subir la unión
          try { renderLibs() } catch (e) {}
        }
      }
      setSync('ok', changed ? `${changed} cotizaci${changed > 1 ? 'ones' : 'ón'} traída${changed > 1 ? 's' : ''} de tu Drive` : 'Todo al día con tu Drive');
    } catch (e) {
      if (e && (e.status === 401 || e.status === 403)) { needToken = true; G.token = null; setSync('bad', 'Toca aquí para reconectar tu Drive y seguir guardando') }
      else setSync('bad', 'No se pudo revisar tu Drive. Se reintenta en un momento.');
    }
    syncing = false;
    scheduleSync();
  }
  function startAutoSync() {
    try { navigator.storage && navigator.storage.persist && navigator.storage.persist() } catch (e) {}
    try { navigator.storage && navigator.storage.estimate && navigator.storage.estimate().then(es => { if (es && es.quota && es.quota < 200 * 1048576) setSync('bad', 'Parece una ventana privada: lo de este equipo se borra al cerrarla. Tu Drive sí lo guarda.') }) } catch (e) {}
    pullNow();
    if (autoOn) return; autoOn = true;
    pullT = setInterval(() => { if (document.visibilityState === 'visible') pullNow() }, 60000);
    addEventListener('focus', () => pullNow());
    document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') pullNow() });
    addEventListener('beforeunload', e => { if (pending > 0 || syncing) { e.preventDefault(); e.returnValue = 'Todavía se están guardando cotizaciones en tu Drive.' } });
  }
  /* reconectar Drive con un toque (Google pide el permiso dentro de un clic) */
  async function reconnect() {
    try { setSync('busy', 'Reconectando tu Drive…'); await getToken(''); needToken = false; await pullNow() }
    catch (e) { setSync('bad', 'No se pudo reconectar. Permite ventanas emergentes y vuelve a tocar aquí.') }
  }
  /* aviso visible del estado de Drive, abajo a la izquierda */
  function chip() {
    let c = $('atpCloud'); if (c) return c;
    c = document.createElement('button'); c.type = 'button'; c.id = 'atpCloud';
    c.style.cssText = 'position:fixed;left:14px;bottom:calc(14px + env(safe-area-inset-bottom,0px));z-index:45;display:flex;align-items:center;gap:8px;max-width:min(92vw,420px);padding:9px 14px;border:0;border-radius:999px;background:rgba(13,48,99,.92);color:#fff;font:600 12.5px/1.3 inherit;box-shadow:0 10px 30px -10px rgba(0,0,0,.45);cursor:pointer;text-align:left';
    c.onclick = () => { if (needToken || c.dataset.st === 'bad') reconnect(); else pullNow() };
    document.body.appendChild(c); return c;
  }
  let syncText = '';
  function setSync(st, t) {
    syncText = t; const d = $('atpDot'); if (d) d.className = 'atp-dot' + (st === 'ok' ? '' : ' ' + st);
    const b = $('btnEngine'); if (b) b.title = 'Motor de IA · ' + t;
    const e = $('atpState'); if (e) e.textContent = (st === 'bad' ? '⚠️ ' : '🔒 ') + t;
    if (me && CK) { const c = chip(); c.dataset.st = st; c.textContent = (st === 'bad' ? '⚠️ ' : st === 'busy' ? '☁️ ' : '✅ ') + t; c.style.background = st === 'bad' ? 'rgba(170,40,40,.95)' : 'rgba(13,48,99,.92)' }
  }

  /* ---------- conexión con el cotizador ---------- */
  ST.setAsync = async (k, v) => {
    if (me && me.google && k === LS.saved && Array.isArray(CACHE[k]) && Array.isArray(v) && !syncing) {
      const now = new Set(v.map(q => q && q.quote && q.quote.number)), map = syncMap(); let del = 0;
      CACHE[k].forEach(q => { const n = q && q.quote && q.quote.number; if (n && !now.has(n) && map[n] && map[n].id && !map[n].del) { map[n].del = 1; del++ } });
      if (del) saveMap(map);
    }
    CACHE[k] = v;
    try { await IDB.set(k, v) } catch (e) { return false }   // nunca se guarda sin cifrar
    if (me && me.google && (k === LS.saved || k === LS_HLIB || k === LS_TPL) && !syncing) scheduleSync();
    return true;
  };
  const _saveFile = saveFile;
  saveFile = async (blob, ext, name) => {
    const r = await _saveFile(blob, ext, name);
    if (CK && G.token && me && me.google && CFG.copyFilesToDrive !== false && /^(pdf|png|jpe?g)$/i.test(ext || ''))
      upload(name || fname(ext), blob, null, { atFile: '1' }).catch(() => {});
    return r;
  };

  /* ---------- pantallas ---------- */
  const views = ['atpS1', 'atpS2', 'atpS3'];
  function step(n) {
    $('atp').hidden = false;
    views.forEach((v, i) => { $(v).hidden = i + 1 !== n });
    ['atpDot1', 'atpDot2', 'atpDot3'].forEach((d, i) => { $(d).classList.toggle('on', i + 1 <= n); $(d).classList.toggle('done', i + 1 < n) });
    ['atpMsg1', 'atpMsg2', 'atpMsg3'].forEach(m => { $(m).textContent = ''; $(m).className = 'atp-msg' });
    if (n === 1) {
      $('atpGoogle').disabled = !CFG.googleClientId;
      if (!CFG.googleClientId) bad('atpMsg1', 'Falta configurar el ID de cliente de Google en asesores/config.js.');
    }
    if (n === 2) {
      $('atpWho').innerHTML = `${G.user.picture ? `<img src="${esc(G.user.picture)}" alt="" referrerpolicy="no-referrer">` : ''}<span><b>${esc(G.user.name || '')}</b><small>${esc(G.user.email || '')}</small></span>`;
      $('atpPin').value = ''; $('atpPin2').value = '';
      $('atpPinNew').hidden = !pinIsNew;
      $('atpPinT').textContent = pinIsNew ? 'Crea tu PIN de seguridad' : 'Escribe tu PIN';
      $('atpPinL').textContent = pinIsNew
        ? 'Con este PIN se cifran tus cotizaciones en este equipo y en tu Drive. Usa el mismo PIN en todos tus equipos. Si lo olvidas, las cotizaciones cifradas no se pueden recuperar.'
        : 'Tus cotizaciones están cifradas. Escribe tu PIN para abrirlas.';
      $('atpUnlock').textContent = pinIsNew ? 'Crear PIN y continuar' : 'Desbloquear';
      setTimeout(() => $('atpPin').focus(), 60);
    }
    if (n === 3) {
      document.querySelectorAll('[name=atpEng]').forEach(r => r.checked = r.value === ((AI && AI.engine) || 'claude'));
      $('atpKey').value = ''; paintEng(); setTimeout(() => $('atpKey').focus(), 60);
      const inApp = !!(me && CK); $('atpSkip').hidden = !inApp; $('atpState').hidden = !inApp;
      $('atp').classList.toggle('inapp', inApp);
      const cur = AI && ENGINES[AI.engine];
      $('atpCur').hidden = !cur; if (cur) $('atpCurT').textContent = cur.name + ' activo';
      document.querySelectorAll('.atp-eng label').forEach(l => l.classList.toggle('act', !!(AI && l.querySelector('input').value === AI.engine)));
      $('atpS3T').textContent = cur ? 'Cambiar motor de IA' : 'Motor de IA';
      $('atpTest').textContent = inApp ? 'Guardar y probar' : 'Probar y entrar';
      if (inApp) $('atpState').textContent = ($('atpDot').classList.contains('bad') ? '⚠️ ' : '🔒 ') + (syncText || 'Todo guardado y cifrado en tu Drive');
    }
  }
  const bad = (id, t) => { $(id).className = 'atp-msg bad'; $(id).textContent = t };
  const info = (id, t) => { $(id).className = 'atp-msg'; $(id).textContent = t };
  function paintEng() {
    const e = document.querySelector('[name=atpEng]:checked'), eng = ENGINES[e ? e.value : 'claude'];
    $('atpKey').placeholder = (AI ? 'Clave nueva de ' + eng.name + ' (' + eng.keyHint + ')' : eng.keyHint); $('atpWhere').textContent = 'La sacas en ' + eng.where + '.';
  }
  document.addEventListener('change', e => { if (e.target && e.target.name === 'atpEng') paintEng() });

  let pinIsNew = false, driveVer = null, tries = 0;
  async function googleLogin() {
    info('atpMsg1', 'Abriendo Google…');
    try {
      await getToken('select_account');
      const r = await gfetch('https://www.googleapis.com/oauth2/v3/userinfo'); if (!r.ok) throw { code: 'userinfo' };
      G.user = await r.json(); SUB = G.user.sub; LX.set('atp_last_email', G.user.email || '');
      LX.set('atp_last', JSON.stringify({ sub: G.user.sub, name: G.user.name, email: G.user.email, picture: G.user.picture || '' }));
      info('atpMsg1', 'Revisando tu llave de seguridad…');
      driveVer = await driveVerifier();
      pinIsNew = !LX.get(verKey()) && !driveVer;
      tries = 0; step(2);
    } catch (e) {
      bad('atpMsg1', e.code === 'popup_closed' || e.code === 'access_denied' ? 'Cerraste la ventana de Google o no diste permiso. Vuelve a intentarlo.'
        : e.code === 'popup_failed_to_open' ? 'El navegador bloqueó la ventana de Google. Permite ventanas emergentes para esta página.'
        : e.code === 'gsi' ? 'No cargó el servicio de Google. Revisa tu internet.'
        : 'No se pudo iniciar sesión. Si tu correo no está autorizado, pídele al administrador que lo agregue.');
    }
  }
  /* conecta Google sin pedir otra vez la cuenta (dentro del clic de Desbloquear) */
  async function quietGoogle() {
    try {
      await getToken('');
      const r = await gfetch('https://www.googleapis.com/oauth2/v3/userinfo'); if (!r.ok) return false;
      const u = await r.json(); if (u.sub !== SUB) { G.token = null; return 'other' }
      G.user = u; return true;
    } catch (e) { return false }
  }
  async function unlock() {
    const pin = $('atpPin').value.trim();
    if (!/^\d{6,}$/.test(pin)) return bad('atpMsg2', 'El PIN debe tener al menos 6 números.');
    if (pinIsNew && pin !== $('atpPin2').value.trim()) return bad('atpMsg2', 'Los dos PIN no coinciden.');
    if (pinIsNew && /^(\d)\1+$|^(012345|123456|654321|111111|000000)/.test(pin)) return bad('atpMsg2', 'Ese PIN es muy fácil. Usa otro.');
    $('atpUnlock').disabled = true; info('atpMsg2', 'Abriendo…');
    try {
      const key = await deriveKey(pin, SUB);
      const local = LX.get(verKey());
      let ok = false;
      if (local) { try { ok = (await dec(JSON.parse(local), key)) === 'AT-ok' } catch (e) {} }
      else if (driveVer) { try { ok = (await readBoxWith(driveVer.id, key)) === 'AT-ok' } catch (e) {} }
      else ok = true; // PIN nuevo
      if (!ok) { tries++; $('atpUnlock').disabled = false; return bad('atpMsg2', tries >= 5 ? 'PIN incorrecto. Si lo olvidaste, tus cotizaciones cifradas no se pueden abrir: habla con el administrador.' : 'PIN incorrecto.') }
      CK = key;
      if (!G.token) { const g = await quietGoogle(); if (g === 'other') { CK = null; $('atpUnlock').disabled = false; return bad('atpMsg2', 'La cuenta de Google abierta no es la tuya. Toca “Usar otra cuenta de Google”.') } }
      if (!local) LX.set(verKey(), JSON.stringify(await enc('AT-ok')));
      if (!driveVer && G.token) { try { await upload('llave-portal.atenc', await encBlob('AT-ok'), null, { atKey: '1' }) } catch (e) {} }
      AI = await loadAI();
      $('atpUnlock').disabled = false;
      if (AI && AI.key) return enter(); else step(3);
    } catch (e) { $('atpUnlock').disabled = false; bad('atpMsg2', 'No se pudo abrir. Intenta de nuevo.') }
  }
  async function readBoxWith(id, key) { const d = await (await gfetch(`https://www.googleapis.com/drive/v3/files/${id}?alt=media`)).json(); return dec(d.box, key) }

  async function saveEngine() {
    const e = document.querySelector('[name=atpEng]:checked'), engine = e ? e.value : 'claude', key = $('atpKey').value.trim();
    if (!key) return bad('atpMsg3', 'Pega la clave del motor de IA.');
    const ai = { engine, key, model: ENGINES[engine].model };
    info('atpMsg3', 'Probando conexión…'); $('atpTest').disabled = true;
    try {
      const r = await makeDirectSample(ai)('Responde solo: OK');
      if (!/ok/i.test(r.text)) throw { code: 'upstream' };
      AI = ai; await saveAI(ai); $('atpKey').value = '';
      $('atpTest').disabled = false;
      if (me && CK) { sampleFn = makeDirectSample(AI); paintBtn(); showApp(); try { aiFix(false); aiStatus(`${ENGINES[AI.engine].name} conectado.`) } catch (_) {} } else enter();
    } catch (err) {
      $('atpTest').disabled = false;
      bad('atpMsg3', err.code === 'bad_key' ? 'La clave no es válida. Revísala y vuelve a pegarla.'
        : err.code === 'network' ? 'Sin conexión con el motor de IA. Revisa tu internet.'
        : err.code === 'rate_limited' ? 'El motor está ocupado o sin saldo. Revisa el saldo en la consola.'
        : 'No se pudo conectar' + (err.message ? ': ' + err.message : '.'));
    }
  }

  function paintBtn() {
    const b = $('btnEngine'); if (!b) return; const l = b.querySelector('.lbltxt'), on = !!(AI && AI.key && ENGINES[AI.engine]);
    const name = on ? ENGINES[AI.engine].name : 'Motor IA', st = on ? 'Activado' : 'Desactivado';
    if (l) l.innerHTML = '<b>' + name + '</b><small>' + st + '</small>';
    b.classList.toggle('off', !on); b.setAttribute('aria-label', 'Motor de IA: ' + name + ' ' + st.toLowerCase());
  }
  const showApp = () => { $('atp').hidden = true; document.documentElement.classList.add('atp-in') };
  async function enter() {
    sampleFn = makeDirectSample(AI); maxShots = 20; paintBtn();
    try { aiFix(false); aiStatus(`${ENGINES[AI.engine].name} conectado. Sube tus archivos y toca Armar cotización.`) } catch (_) {}
    const id = 'g_' + SUB;
    let p = profiles.find(x => x.id === id);
    if (!p) { p = { id, name: G.user.name || '', phone: '', pin: '' }; profiles.push(p) }
    p.name = p.name || G.user.name || ''; p.email = G.user.email; p.google = true;
    if (G.user.picture) { const ph = await photoData(G.user.picture); if (ph) p.photo = ph }
    saveProfiles();
    showApp();
    await startSession(p);
    $('btnEngine').hidden = false;
    armLock();
    if (G.token) startAutoSync(); else setSync('bad', 'Drive sin conectar. Bloquea y vuelve a entrar para reconectar.');
  }
  /* ---------- bloqueo ---------- */
  let lockT = 0;
  function armLock() {
    const reset = () => { clearTimeout(lockT); lockT = setTimeout(() => lock('Se bloqueó por inactividad.'), LOCK_MIN * 60000) };
    ['pointerdown', 'keydown', 'wheel', 'touchstart'].forEach(ev => addEventListener(ev, reset, { passive: true }));
    reset();
  }
  async function lock(msg) {
    try { await flushDraft() } catch (e) {}
    CK = null; AI = null; G.token = null;
    try { sessionStorage.setItem('atp_msg', msg || 'Portal bloqueado.') } catch (e) {}
    location.replace(location.pathname);   // borra de la memoria todo lo abierto
  }

  /* ---------- eventos ---------- */
  $('atpGoogle').onclick = googleLogin;
  $('atpUnlock').onclick = unlock;
  [$('atpPin'), $('atpPin2')].forEach(i => i.addEventListener('keydown', e => { if (e.key === 'Enter') unlock() }));
  $('atpOther').onclick = () => { LX.set('atp_last', null); lock('Elige tu cuenta de Google.') };
  $('atpTest').onclick = saveEngine;
  $('atpKey').addEventListener('keydown', e => { if (e.key === 'Enter') saveEngine() });
  $('atpSkip').onclick = () => { if (AI) showApp() };
  $('btnEngine').onclick = () => step(3);
  $('btnUser').addEventListener('click', e => { e.stopImmediatePropagation(); e.preventDefault(); lock('Sesión cerrada.') }, true);
  addEventListener('pagehide', () => { CK = null });

  /* ---------- arranque ---------- */
  gate.hidden = true;
  const last = (() => { try { return JSON.parse(LX.get('atp_last') || 'null') } catch (e) { return null } })();
  if (last && last.sub && LX.get('atp_v_' + last.sub) && CFG.googleClientId) {
    G.user = last; SUB = last.sub; pinIsNew = false; driveVer = null; step(2);
  } else step(1);

  try { const m = sessionStorage.getItem('atp_msg'); if (m) { info($('atpS2').hidden ? 'atpMsg1' : 'atpMsg2', m); sessionStorage.removeItem('atp_msg') } } catch (e) {}
})();
