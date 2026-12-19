/* =====================================================================
   PORTAL DE ASESORES — AT Viaja por el Mundo
   Paso 1: Motor de IA (Claude Haiku por defecto, o Gemini) con clave propia.
   Paso 2: Inicio de sesión con Google (foto, nombre) y cotizaciones
           guardadas en su Google Drive (carpeta "Cotizaciones AT")
           y también en este equipo.
   La clave de IA se guarda solo en este navegador. Nunca va al repositorio.
   ===================================================================== */
(() => {
  const CFG = window.AT_CONFIG || {};
  const ENGINES = {
    claude: { name: 'Claude', model: CFG.claudeModel || 'claude-haiku-5-5', keyHint: 'sk-ant-…', where: 'platform.claude.com → API keys' },
    gemini: { name: 'Gemini', model: CFG.geminiModel || 'gemini-2.5-flash', keyHint: 'AIza…', where: 'aistudio.google.com → Get API key' }
  };
  const AIK = 'atp_ai';
  const $ = s => document.getElementById(s);
  const getAI = () => { try { return JSON.parse(localStorage.getItem(AIK) || 'null') } catch (e) { return null } };
  const setAI = v => { try { v ? localStorage.setItem(AIK, JSON.stringify(v)) : localStorage.removeItem(AIK) } catch (e) {} };

  /* ---------- 1. Motor de IA: llamada directa desde el navegador ---------- */
  function makeDirectSample(ai) {
    const eng = ENGINES[ai.engine] || ENGINES.claude;
    const model = ai.model || eng.model;
    const call = async (prompt, opts = {}) => {
      const imgs = [];
      for (const b of (opts.images || []).slice(0, 20)) imgs.push(await blobToB64(b));
      const text = typeof prompt === 'string' ? prompt : JSON.stringify(prompt);
      let r, d = {};
      try {
        if (ai.engine === 'gemini') {
          r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`, {
            method: 'POST', signal: opts.signal,
            headers: { 'Content-Type': 'application/json', 'x-goog-api-key': ai.key },
            body: JSON.stringify({ contents: [{ role: 'user', parts: [...imgs.map(i => ({ inline_data: { mime_type: i.media_type, data: i.data } })), { text }] }], generationConfig: { maxOutputTokens: 8192 } })
          });
        } else {
          r = await fetch('https://api.anthropic.com/v1/messages', {
            method: 'POST', signal: opts.signal,
            headers: { 'Content-Type': 'application/json', 'x-api-key': ai.key, 'anthropic-version': '2023-06-01', 'anthropic-dangerous-direct-browser-access': 'true' },
            body: JSON.stringify({ model, max_tokens: 8192, messages: [{ role: 'user', content: [...imgs.map(i => ({ type: 'image', source: { type: 'base64', media_type: i.media_type, data: i.data } })), { type: 'text', text }] }] })
          });
        }
      } catch (e) {
        if (e && e.name === 'AbortError') throw { code: 'cancelled' };
        throw { code: 'network' };
      }
      try { d = await r.json() } catch (e) {}
      if (r.status === 401 || r.status === 403 || (r.status === 400 && /api key|API_KEY/i.test(JSON.stringify(d)))) throw { code: 'bad_key' };
      if (r.status === 429) throw { code: 'rate_limited' };
      if (!r.ok) throw { code: 'upstream', message: (d.error && (d.error.message || d.error.type)) || '' };
      const out = ai.engine === 'gemini'
        ? ((d.candidates && d.candidates[0] && d.candidates[0].content && d.candidates[0].content.parts) || []).map(p => p.text || '').join('')
        : (d.content || []).filter(c => c.type === 'text').map(c => c.text).join('');
      return { text: out, truncated: d.stop_reason === 'max_tokens' };
    };
    const f = (p, o) => call(p, o);
    f.json = async (p, o) => parseJSONText((await call(p, o)).text);
    f.limits = async () => ({ images: { maxCount: 20 } });
    f.isApi = true;
    return f;
  }
  window.ATP_SAMPLE = () => { const ai = getAI(); return ai && ai.key ? makeDirectSample(ai) : null };

  /* ---------- 2. Google: sesión, foto y Drive ---------- */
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
      G.tc.callback = r => {
        if (r.error) return rej({ code: r.error });
        G.token = r.access_token; G.exp = Date.now() + (Number(r.expires_in || 3600) - 120) * 1000; res(G.token);
      };
      G.tc.error_callback = e => rej({ code: (e && e.type) || 'popup' });
      const hint = (G.user && G.user.email) || localStorage.getItem('atp_last_email') || undefined;
      G.tc.requestAccessToken({ prompt: prompt || '', login_hint: hint });
    });
  }
  async function token() { if (G.token && Date.now() < G.exp) return G.token; return getToken('') }
  async function gfetch(url, opt = {}) {
    const t = await token();
    const r = await fetch(url, { ...opt, headers: { ...(opt.headers || {}), Authorization: 'Bearer ' + t } });
    if (r.status === 401) { G.token = null; const t2 = await token(); return fetch(url, { ...opt, headers: { ...(opt.headers || {}), Authorization: 'Bearer ' + t2 } }) }
    return r;
  }
  async function userinfo() { const r = await gfetch('https://www.googleapis.com/oauth2/v3/userinfo'); if (!r.ok) throw { code: 'userinfo' }; return r.json() }
  async function photoData(url) {
    if (!url) return '';
    try {
      const b = await (await fetch(url.replace(/=s\d+-c$/, '') + '=s256-c')).blob();
      return await new Promise(r => { const fr = new FileReader(); fr.onload = () => r(fr.result); fr.onerror = () => r(''); fr.readAsDataURL(b) });
    } catch (e) { return '' }
  }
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
    const url = existingId
      ? `https://www.googleapis.com/upload/drive/v3/files/${existingId}?uploadType=multipart&fields=id`
      : 'https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id';
    const r = await gfetch(url, { method: existingId ? 'PATCH' : 'POST', body: fd });
    if (r.status === 404 && existingId) return upload(name, blob, null, props);
    if (!r.ok) throw { code: 'drive', status: r.status };
    return (await r.json()).id;
  }
  const safe = s => String(s || '').replace(/[\\/:*?"<>|]/g, '').replace(/\s+/g, ' ').trim().slice(0, 90);

  /* ---------- sincronizar cotizaciones guardadas con Drive ---------- */
  const SYNCK = () => 'atp_sync_' + (me && me.id);
  const syncMap = () => { try { return JSON.parse(localStorage.getItem(SYNCK()) || '{}') } catch (e) { return {} } };
  const saveMap = m => { try { localStorage.setItem(SYNCK(), JSON.stringify(m)) } catch (e) {} };
  let syncT = 0, syncing = false;
  function scheduleSync() { clearTimeout(syncT); syncT = setTimeout(syncNow, 2500) }
  async function syncNow() {
    if (syncing || !me || !me.google) return; syncing = true; setSync('Guardando en tu Drive…');
    try {
      const list = savedList(), map = syncMap(); let n = 0;
      for (const q of list) {
        const num = q.quote && q.quote.number; if (!num) continue;
        const stamp = q.savedAt || '';
        if (map[num] && map[num].s === stamp) continue;
        const full = await fullQuote(q);
        const blob = new Blob([JSON.stringify({ app: 'Cotizador AT', version: 1, quote: full })], { type: 'application/json' });
        const id = await upload(`${safe(num)} · ${safe(qName(q))}.json`, blob, map[num] && map[num].id, { atQuote: num });
        map[num] = { id, s: stamp }; saveMap(map); n++;
      }
      setSync(n ? `En tu Drive ✓ (${n} actualizada${n > 1 ? 's' : ''})` : 'En tu Drive ✓');
    } catch (e) { setSync('No se pudo guardar en Drive. Tus cotizaciones siguen en este equipo.', true) }
    syncing = false;
  }
  async function pullFromDrive() {
    setSync('Trayendo tus cotizaciones de Drive…');
    try {
      const fid = await folderId();
      const q = encodeURIComponent(`'${fid}' in parents and trashed=false and mimeType='application/json'`);
      const r = await (await gfetch(`https://www.googleapis.com/drive/v3/files?q=${q}&fields=files(id,name,appProperties)&pageSize=200`)).json();
      const files = (r.files || []).filter(f => f.appProperties && f.appProperties.atQuote);
      const list = savedList(), map = syncMap(); let added = 0;
      for (const f of files) {
        const num = f.appProperties.atQuote;
        if (list.some(x => x.quote && x.quote.number === num)) continue;
        const d = await (await gfetch(`https://www.googleapis.com/drive/v3/files/${f.id}?alt=media`)).json();
        if (!d || !d.quote) continue;
        const c = (await dehydrate(JSON.parse(JSON.stringify(d.quote)))) || d.quote;
        list.push(c); map[num] = { id: f.id, s: c.savedAt || '' }; added++;
      }
      if (added) {
        list.sort((a, b) => String(b.savedAt || '').localeCompare(String(a.savedAt || '')));
        await ST.setAsync(LS.saved, list.slice(0, 200)); saveMap(map);
        try { refreshLoad() } catch (e) {}
      }
      setSync(added ? `${added} cotización${added > 1 ? 'es' : ''} traída${added > 1 ? 's' : ''} de tu Drive ✓` : 'En tu Drive ✓');
    } catch (e) { setSync('No se pudo leer tu Drive.', true) }
  }
  function setSync(t, bad) { const el = $('atpSync'); if (el) { el.textContent = t; el.classList.toggle('bad', !!bad) } }

  /* ---------- conectar con el cotizador ---------- */
  const _set = ST.setAsync.bind(ST);
  ST.setAsync = async (k, v) => { const r = await _set(k, v); if (me && me.google && k === LS.saved) scheduleSync(); return r };
  const _saveFile = saveFile;
  saveFile = async (blob, ext, name) => {
    const r = await _saveFile(blob, ext, name);
    if (me && me.google && /^(pdf|png|jpg|jpeg)$/i.test(ext || '')) {
      upload(name || fname(ext), blob).then(() => setSync('Archivo guardado también en tu Drive ✓')).catch(() => {});
    }
    return r;
  };

  /* ---------- pantallas ---------- */
  function step(n) {
    $('atp').hidden = false;
    $('atpS1').hidden = n !== 1; $('atpS2').hidden = n !== 2;
    $('atpDot1').classList.toggle('on', n >= 1); $('atpDot2').classList.toggle('on', n >= 2);
    $('atpDot1').classList.toggle('done', n > 1);
    if (n === 1) {
      const ai = getAI() || { engine: 'claude' };
      document.querySelectorAll('[name=atpEng]').forEach(r => r.checked = r.value === (ai.engine || 'claude'));
      $('atpKey').value = ai.key || ''; paintEng(); $('atpMsg1').textContent = '';
    }
    if (n === 2) {
      const ai = getAI(); $('atpEngSum').textContent = ai ? `${ENGINES[ai.engine].name} conectado (${ai.model || ENGINES[ai.engine].model})` : '';
      $('atpMsg2').className = CFG.googleClientId ? 'atp-msg' : 'atp-msg bad'; $('atpMsg2').textContent = CFG.googleClientId ? '' : 'Falta configurar el ID de cliente de Google en asesores/config.js. Pídeselo al administrador.';
      $('atpGoogle').disabled = !CFG.googleClientId;
    }
  }
  function paintEng() {
    const e = document.querySelector('[name=atpEng]:checked'), eng = ENGINES[e ? e.value : 'claude'];
    $('atpKey').placeholder = eng.keyHint; $('atpWhere').textContent = 'La sacas en ' + eng.where + '.';
  }
  document.addEventListener('change', e => { if (e.target && e.target.name === 'atpEng') paintEng() });

  async function saveEngine() {
    const e = document.querySelector('[name=atpEng]:checked'), engine = e ? e.value : 'claude', key = $('atpKey').value.trim();
    const msg = $('atpMsg1');
    if (!key) { msg.textContent = 'Pega la clave del motor de IA.'; return }
    const ai = { engine, key, model: ENGINES[engine].model };
    msg.className = 'atp-msg'; msg.textContent = 'Probando conexión…'; $('atpTest').disabled = true;
    try {
      const r = await makeDirectSample(ai)('Responde solo: OK');
      if (!/ok/i.test(r.text)) throw { code: 'upstream' };
      setAI(ai); sampleFn = makeDirectSample(ai); maxShots = 20;
      try { aiFix(false); aiStatus(`${ENGINES[engine].name} conectado. Sube tus archivos y toca Armar cotización.`) } catch (_) {}
      step(2);
    } catch (err) {
      msg.className = 'atp-msg bad';
      msg.textContent = err.code === 'bad_key' ? 'La clave no es válida. Revísala y vuelve a pegarla.'
        : err.code === 'network' ? 'Sin conexión con el motor de IA. Revisa tu internet.'
        : err.code === 'rate_limited' ? 'El motor está ocupado o sin saldo. Intenta en un momento o revisa el saldo en la consola.'
        : 'No se pudo conectar' + (err.message ? ': ' + err.message : '.');
    }
    $('atpTest').disabled = false;
  }
  async function googleLogin() {
    const msg = $('atpMsg2'); msg.className = 'atp-msg'; msg.textContent = 'Abriendo Google…';
    try {
      await getToken('select_account');
      const u = await userinfo();
      localStorage.setItem('atp_last_email', u.email || '');
      msg.textContent = 'Cargando tu perfil…';
      const id = 'g_' + u.sub;
      let p = profiles.find(x => x.id === id);
      if (!p) { p = { id, name: u.name || '', phone: '', pin: '' }; profiles.push(p) }
      p.name = p.name || u.name || ''; p.email = u.email; p.google = true;
      const ph = await photoData(u.picture); if (ph) p.photo = ph;
      saveProfiles();
      localStorage.setItem('atp_session', id);
      $('atp').hidden = true;
      await startSession(p);
      paintBadge(u);
      if (!savedList().length) pullFromDrive(); else scheduleSync();
    } catch (e) {
      msg.className = 'atp-msg bad';
      msg.textContent = e.code === 'popup_closed' || e.code === 'access_denied' ? 'Cerraste la ventana de Google. Vuelve a intentarlo.'
        : e.code === 'popup_failed_to_open' ? 'El navegador bloqueó la ventana de Google. Permite las ventanas emergentes para esta página.'
        : 'No se pudo iniciar sesión con Google.';
    }
  }
  function paintBadge(u) {
    $('atpBadge').hidden = false;
    $('atpBadge').innerHTML = `<span class="atp-g">G</span><span>${esc(u.email || '')}</span><b id="atpSync">En tu Drive ✓</b><button type="button" id="atpPull">Traer de Drive</button><button type="button" id="atpAiBtn">Motor de IA</button>`;
    $('atpPull').onclick = pullFromDrive;
    $('atpAiBtn').onclick = () => step(1);
  }
  async function logout() {
    try { await flushDraft() } catch (e) {}
    try { if (G.token && window.google) google.accounts.oauth2.revoke(G.token, () => {}) } catch (e) {}
    G.token = null; G.folder = null; me = null;
    localStorage.removeItem('atp_session'); setKeep(null, false);
    $('atpBadge').hidden = true; step(getAI() ? 2 : 1);
  }

  $('atpTest').onclick = saveEngine;
  $('atpKey').addEventListener('keydown', e => { if (e.key === 'Enter') saveEngine() });
  $('atpGoogle').onclick = googleLogin;
  $('atpBack').onclick = () => step(1);
  $('atpForget').onclick = () => { setAI(null); $('atpKey').value = ''; $('atpMsg1').textContent = 'Clave borrada de este equipo.' };
  $('btnUser').addEventListener('click', e => { e.stopImmediatePropagation(); e.preventDefault(); logout() }, true);

  /* ---------- arranque: siempre pide las dos cosas ---------- */
  gate.hidden = true;
  if (getAI() && getAI().key) { sampleFn = makeDirectSample(getAI()); maxShots = 20 }
  step(getAI() && getAI().key ? 2 : 1);
})();
