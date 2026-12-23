const SESSION_TTL = 8 * 60 * 60 * 1000;
const BODY_LIMIT = 128 * 1024;
const PBKDF2_ITERATIONS = 100_000;
const EMPTY = { users: [], clients: [], cases: [], tasks: [], appointments: [], documents: [], transactions: [], auditLog: [], integrationStatus: {} };
const STATUSES = ['Aguardando', 'Para hoje', 'Em andamento', 'Concluídas'];
const AREAS = ['Cível', 'Trabalhista', 'Família', 'Previdenciário', 'Empresarial', 'Consumidor', 'Outros'];

const json = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY', 'Permissions-Policy': 'camera=(), microphone=(), geolocation=()', 'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'", ...headers } });
const fail = (message, status = 400) => json({ error: message }, status);
const id = () => crypto.randomUUID();
const clean = (v, max = 400) => String(v ?? '').trim().slice(0, max);
const email = v => clean(v, 180).toLowerCase();
const validEmail = v => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
const validDate = v => !v || /^\d{4}-\d{2}-\d{2}$/.test(v);
const hex = bytes => [...new Uint8Array(bytes)].map(x => x.toString(16).padStart(2, '0')).join('');
const unhex = value => Uint8Array.from((value.match(/.{1,2}/g) || []).map(x => parseInt(x, 16)));
const token = (n = 32) => { const b = crypto.getRandomValues(new Uint8Array(n)); return btoa(String.fromCharCode(...b)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, ''); };
const equal = (a, b) => { const x = new TextEncoder().encode(String(a)); const y = new TextEncoder().encode(String(b)); if (x.length !== y.length) return false; let d = 0; for (let i = 0; i < x.length; i++) d |= x[i] ^ y[i]; return d === 0; };
async function passwordHash(password, salt = crypto.getRandomValues(new Uint8Array(16))) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const derived = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' }, key, 256);
  return { salt: hex(salt), hash: hex(derived) };
}
async function checkPassword(password, user) { return equal((await passwordHash(password, unhex(user.salt))).hash, user.hash); }
function base32Encode(bytes) { const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let output='',buffer=0,bits=0;for(const byte of bytes){buffer=(buffer<<8)|byte;bits+=8;while(bits>=5){output+=alphabet[(buffer>>(bits-5))&31];bits-=5;}}if(bits)output+=alphabet[(buffer<<(5-bits))&31];return output; }
function base32Decode(value) { const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let output=[],buffer=0,bits=0;for(const char of String(value||'').toUpperCase().replace(/=|\s/g,'')){const index=alphabet.indexOf(char);if(index<0)throw new Error('Segredo MFA invalido.');buffer=(buffer<<5)|index;bits+=5;if(bits>=8){output.push((buffer>>(bits-8))&255);bits-=8;}}return new Uint8Array(output); }
async function mfaEncryptionKey(env) { const raw=decodeBase64(env.VERTICE_MFA_ENCRYPTION_KEY||'');if(raw.length!==32)throw new Error('Configure VERTICE_MFA_ENCRYPTION_KEY como segredo Base64 de 32 bytes no Cloudflare.');return crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt','decrypt']); }
async function encryptMfaSecret(env,value) { const iv=crypto.getRandomValues(new Uint8Array(12)),key=await mfaEncryptionKey(env),encrypted=await crypto.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode(value));return `${encodeBase64(iv)}.${encodeBase64(encrypted)}`; }
async function decryptMfaSecret(env,value) { const [ivText,dataText]=String(value||'').split('.');if(!ivText||!dataText)throw new Error('Segredo MFA armazenado invalido.');const key=await mfaEncryptionKey(env),plain=await crypto.subtle.decrypt({name:'AES-GCM',iv:decodeBase64(ivText)},key,decodeBase64(dataText));return new TextDecoder().decode(plain); }
async function totpCode(secret,time=Date.now()) { const counter=BigInt(Math.floor(time/30000)),message=new Uint8Array(8);for(let i=7,n=counter;i>=0;i--){message[i]=Number(n&255n);n>>=8n;}const key=await crypto.subtle.importKey('raw',base32Decode(secret),{name:'HMAC',hash:'SHA-1'},false,['sign']),digest=new Uint8Array(await crypto.subtle.sign('HMAC',key,message)),offset=digest[digest.length-1]&15,value=((digest[offset]&127)<<24)|(digest[offset+1]<<16)|(digest[offset+2]<<8)|digest[offset+3];return String(value%1000000).padStart(6,'0'); }
async function verifyTotp(secret,code) { const value=String(code||'').replace(/\s/g,'');if(!/^\d{6}$/.test(value))return false;for(const offset of [-30000,0,30000])if(equal(await totpCode(secret,Date.now()+offset),value))return true;return false; }
async function verifyMfaCredential(env,user,code) { if(user.mfaSecretEncrypted){try{if(await verifyTotp(await decryptMfaSecret(env,user.mfaSecretEncrypted),code))return true;}catch{}}const hash=await sha256(String(code||'').trim().toUpperCase());const codes=Array.isArray(user.mfaRecoveryHashes)?user.mfaRecoveryHashes:[],index=codes.indexOf(hash);if(index<0)return false;codes.splice(index,1);user.mfaRecoveryHashes=codes;return true; }
async function createSession(DB,user,request) { const value=token(),csrfToken=token(24),sessionId=id(),createdAt=new Date().toISOString();await DB.prepare('INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at, created_at, session_id, ip_address, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?, ?)').bind(await sha256(value),user.id,csrfToken,Date.now()+SESSION_TTL,createdAt,sessionId,clean(request.headers.get('CF-Connecting-IP'),80),clean(request.headers.get('User-Agent'),300)).run();return {value,csrf:csrfToken,sessionId}; }
function normalizedRole(role) { return role === 'assistente' || role === 'controladoria' ? 'estagiario' : ['gestor','advogado','estagiario'].includes(role) ? role : 'estagiario'; }
function publicUser(u) { return { id: u.id, name: u.name, email: u.email, role: normalizedRole(u.role), active: u.active }; }
function parseCookies(header = '') { const out = {}; for (const item of header.split(';')) { const i = item.indexOf('='); if (i > 0) { try { out[item.slice(0, i).trim()] = decodeURIComponent(item.slice(i + 1).trim()); } catch {} } } return out; }
function cookie(value, maxAge) { return `vertice_session=${encodeURIComponent(value)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`; }
function challengeCookie(value, maxAge) { return `vertice_login_challenge=${encodeURIComponent(value)}; HttpOnly; Secure; SameSite=Strict; Path=/api/login; Max-Age=${maxAge}`; }
function headersFor(req) { return { 'Set-Cookie': cookie('', 0), 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY', 'Permissions-Policy': 'camera=(), microphone=(), geolocation=()', 'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'" }; }
async function body(req) { const text = await req.text(); if (new TextEncoder().encode(text).length > BODY_LIMIT) throw Object.assign(new Error('A solicitação ficou muito grande.'), { status: 413 }); if (!text) return {}; try { return JSON.parse(text); } catch { throw Object.assign(new Error('Não foi possível ler os dados enviados.'), { status: 400 }); } }
async function loadState(DB) { await DB.prepare("INSERT OR IGNORE INTO app_state (id, version, payload, updated_at) VALUES (1, 0, ?, ?)").bind(JSON.stringify(EMPTY), new Date().toISOString()).run(); const row = await DB.prepare('SELECT version, payload FROM app_state WHERE id = 1').first(); const data = { ...EMPTY, ...JSON.parse(row.payload) }; data.users = data.users.map(u => ({ ...u, role: normalizedRole(u.role) })); return { version: row.version, data }; }
async function saveState(DB, state) { const result = await DB.prepare('UPDATE app_state SET payload = ?, version = version + 1, updated_at = ? WHERE id = 1 AND version = ?').bind(JSON.stringify(state.data), new Date().toISOString(), state.version).run(); if (!result.meta.changes) throw Object.assign(new Error('Os dados foram alterados por outra pessoa. Atualize a tela e tente novamente.'), { status: 409 }); }
const DATAJUD_ENDPOINTS = { TJSC: 'https://api-publica.datajud.cnj.jus.br/api_publica_tjsc/_search', TJPR: 'https://api-publica.datajud.cnj.jus.br/api_publica_tjpr/_search', TJSP: 'https://api-publica.datajud.cnj.jus.br/api_publica_tjsp/_search', TJRJ: 'https://api-publica.datajud.cnj.jus.br/api_publica_tjrj/_search' };
function digits(value) { return String(value || '').replace(/\D/g, ''); }
function dataJudTribunal(court) { const value = String(court || '').toUpperCase().replace(/[^A-Z]/g, ''); for (const code of Object.keys(DATAJUD_ENDPOINTS)) if (value === code || value.includes(code) || value.includes(({TJSC:'SANTACATARINA',TJPR:'PARANA',TJSP:'SAOPAULO',TJRJ:'RIODEJANEIRO'})[code])) return code; return null; }
async function syncDataJud(env, state) {
  if (env.DATAJUD_SYNC_ENABLED !== 'true' || !env.DATAJUD_API_KEY) return { enabled: false, checked: 0, imported: 0, skipped: 'Integração desativada ou sem chave configurada.' };
  const data = state.data; let checked = 0, found = 0, imported = 0, notFound = 0, noMovements = 0, failed = 0; const errors = {};
  const skipped = { archived: 0, missingNumber: 0, invalidNumber: 0, unsupportedCourt: 0 };
  const eligible = data.cases.filter(c => {
    if (c.status === 'Arquivado') { skipped.archived++; return false; }
    if (!clean(c.number, 80)) { skipped.missingNumber++; return false; }
    if (digits(c.number).length !== 20) { skipped.invalidNumber++; return false; }
    if (!dataJudTribunal(c.court)) { skipped.unsupportedCourt++; return false; }
    return true;
  });
  const cursor = (data.integrationStatus?.datajud?.nextIndex || 0) % Math.max(eligible.length, 1);
  const batch = eligible.length > 50 ? [...eligible.slice(cursor, cursor + 50), ...eligible.slice(0, Math.max(0, cursor + 50 - eligible.length))] : eligible;
  for (const c of batch) {
    const tribunal = dataJudTribunal(c.court), number = digits(c.number);
    if (!tribunal || number.length !== 20 || c.status === 'Arquivado') continue;
    checked++;
    try {
      const response = await fetch(DATAJUD_ENDPOINTS[tribunal], { method: 'POST', headers: { 'Authorization': `APIKey ${env.DATAJUD_API_KEY}`, 'Content-Type': 'application/json', 'Accept': 'application/json' }, body: JSON.stringify({ size: 20, query: { match: { numeroProcesso: clean(c.number, 40) } }, sort: [{ dataHoraUltimaAtualizacao: { order: 'desc' } }] }), signal: AbortSignal.timeout(12000) });
      if (!response.ok) { failed++; const status = String(response.status); errors[status] = (errors[status] || 0) + 1; continue; }
      const result = await response.json(), hit = result?.hits?.hits?.[0], source = hit?._source;
      if (!source) { notFound++; continue; }
      found++;
      c.movements = Array.isArray(c.movements) ? c.movements : [];
      const existing = new Set(c.movements.map(m => m.externalKey).filter(Boolean));
      const receivedMovements = Array.isArray(source.movimentos) ? source.movimentos : [];
      if (!receivedMovements.length) noMovements++;
      for (const movement of receivedMovements.slice(-20)) {
        const summary = clean(movement.nome || movement.descricao || 'Movimentação sem descrição', 1000);
        const occurredAt = String(movement.dataHora || '').slice(0, 10);
        const externalKey = await sha256(`${tribunal}|${number}|${movement.codigo || ''}|${movement.dataHora || ''}|${summary}`);
        if (existing.has(externalKey)) continue;
        c.movements.push({ id: id(), externalKey, summary, occurredAt: validDate(occurredAt) ? occurredAt : new Date().toISOString().slice(0, 10), source: `DataJud CNJ · ${tribunal}`, sourceReference: clean(hit._id || '', 300), receivedAt: new Date().toISOString(), reviewStatus: 'Pendente de conferencia', reviewedById: '', reviewedAt: '', reviewNote: '', recordedById: 'datajud', externalCode: clean(movement.codigo || '', 80) });
        existing.add(externalKey); imported++;
      }
      c.dataJudLastCheckedAt = new Date().toISOString();
    } catch { failed++; errors.timeoutOrNetwork = (errors.timeoutOrNetwork || 0) + 1; }
  }
  const nextIndex = eligible.length ? (cursor + batch.length) % eligible.length : 0;
  data.integrationStatus = { ...(data.integrationStatus || {}), datajud: { enabled: true, checkedAt: new Date().toISOString(), eligible: eligible.length, checked, found, imported, notFound, noMovements, failed, errors, skipped, nextIndex } };
  await saveState(env.DB, state);
  return { enabled: true, eligible: eligible.length, checked, found, imported, notFound, noMovements, failed, errors, skipped };
}
function googleConfigured(env) { return ['GOOGLE_CLIENT_ID','GOOGLE_CLIENT_SECRET','GOOGLE_REDIRECT_URI','GOOGLE_TOKEN_ENCRYPTION_KEY'].every(key => String(env[key] || '').trim().length > 0); }
function decodeBase64(value) { return Uint8Array.from(atob(value), char => char.charCodeAt(0)); }
function encodeBase64(value) { return btoa(String.fromCharCode(...new Uint8Array(value))); }
async function googleEncryptionKey(env) {
  const bytes = decodeBase64(env.GOOGLE_TOKEN_ENCRYPTION_KEY || '');
  if (bytes.length !== 32) throw new Error('GOOGLE_TOKEN_ENCRYPTION_KEY precisa ser uma chave Base64 de 32 bytes.');
  return crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
}
async function encryptGoogleToken(env, value) {
  const iv = crypto.getRandomValues(new Uint8Array(12)), key = await googleEncryptionKey(env);
  const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(value));
  return `${encodeBase64(iv)}.${encodeBase64(cipher)}`;
}
async function decryptGoogleToken(env, value) {
  const [ivText, cipherText] = String(value || '').split('.');
  if (!ivText || !cipherText) throw new Error('Credencial Google armazenada em formato inválido.');
  const key = await googleEncryptionKey(env), plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: decodeBase64(ivText) }, key, decodeBase64(cipherText));
  return new TextDecoder().decode(plain);
}
async function googleTokenRequest(body) {
  const response = await fetch('https://oauth2.googleapis.com/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(body), signal: AbortSignal.timeout(15000) });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(`Google OAuth respondeu HTTP ${response.status}${result.error ? ` (${clean(result.error, 80)})` : ''}.`);
  return result;
}
async function handleGoogleCallback(request, env) {
  const url = new URL(request.url), stateValue = clean(url.searchParams.get('state'), 200), code = clean(url.searchParams.get('code'), 4000);
  const redirect = result => Response.redirect(`${url.origin}/?google_calendar=${result}`, 303);
  try {
    if (!googleConfigured(env)) return redirect('not_configured');
    if (url.searchParams.has('error')) return redirect('denied');
    if (!stateValue || !code) return redirect('invalid');
    const stateHash = await sha256(stateValue), row = await env.DB.prepare('SELECT user_id, expires_at FROM google_calendar_oauth_states WHERE state_hash = ?').bind(stateHash).first();
    if (!row || row.expires_at < Date.now()) return redirect('invalid');
    await env.DB.prepare('DELETE FROM google_calendar_oauth_states WHERE state_hash = ?').bind(stateHash).run();
    const tokens = await googleTokenRequest({ code, client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET, redirect_uri: env.GOOGLE_REDIRECT_URI, grant_type: 'authorization_code' });
    const profileResponse = await fetch('https://openidconnect.googleapis.com/v1/userinfo', { headers: { Authorization: `Bearer ${tokens.access_token}` }, signal: AbortSignal.timeout(10000) });
    const profile = profileResponse.ok ? await profileResponse.json().catch(() => ({})) : {};
    const accountEmail = profile.email_verified ? clean(profile.email, 180).toLowerCase() : '';
    const existing = await env.DB.prepare('SELECT refresh_token_encrypted, account_email FROM google_calendar_connections WHERE user_id = ?').bind(row.user_id).first();
    const encryptedRefresh = tokens.refresh_token ? await encryptGoogleToken(env, tokens.refresh_token) : existing?.refresh_token_encrypted;
    if (!encryptedRefresh) return redirect('token_missing');
    await env.DB.prepare(`INSERT INTO google_calendar_connections (user_id, refresh_token_encrypted, account_email, connected_at, last_synced_at, last_sync_count, last_sync_error)
      VALUES (?, ?, ?, ?, NULL, 0, NULL) ON CONFLICT(user_id) DO UPDATE SET refresh_token_encrypted=excluded.refresh_token_encrypted, account_email=COALESCE(NULLIF(excluded.account_email, ''), google_calendar_connections.account_email), connected_at=excluded.connected_at, last_sync_error=NULL`)
      .bind(row.user_id, encryptedRefresh, accountEmail || existing?.account_email || '', new Date().toISOString()).run();
    return redirect('connected');
  } catch (error) {
    console.error('Google Calendar callback failed', error instanceof Error ? error.message : String(error));
    return redirect('error');
  }
}
async function googleAccessToken(env, connection) {
  const refreshToken = await decryptGoogleToken(env, connection.refresh_token_encrypted);
  const tokens = await googleTokenRequest({ client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET, refresh_token: refreshToken, grant_type: 'refresh_token' });
  return tokens.access_token;
}
async function googleApiRequest(accessToken, path, method = 'GET', payload) {
  const response = await fetch(`https://www.googleapis.com/calendar/v3${path}`, { method, headers: { Authorization: `Bearer ${accessToken}`, ...(payload ? { 'Content-Type': 'application/json' } : {}) }, ...(payload ? { body: JSON.stringify(payload) } : {}), signal: AbortSignal.timeout(20000) });
  if (response.status === 204) return null;
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(`Google Calendar respondeu HTTP ${response.status}${result.error?.message ? `: ${clean(result.error.message, 180)}` : ''}.`);
  return result;
}
function googleEventFromAppointment(appointment) {
  const start = `${appointment.date}T${appointment.time}:00-03:00`;
  const end = new Date(Date.parse(start) + appointment.duration * 60000).toISOString();
  return { summary: appointment.title, description: appointment.notes || '', start: { dateTime: start, timeZone: 'America/Sao_Paulo' }, end: { dateTime: end, timeZone: 'America/Sao_Paulo' }, extendedProperties: { private: { verticeAppointmentId: appointment.id, verticeType: appointment.type || 'Atendimento' } } };
}
function saoPauloDate(date) { const parts = Object.fromEntries(new Intl.DateTimeFormat('en-US', { timeZone: 'America/Sao_Paulo', year: 'numeric', month: '2-digit', day: '2-digit' }).formatToParts(date).map(part => [part.type, part.value])); return `${parts.year}-${parts.month}-${parts.day}`; }
async function writeAppointmentToGoogle(env, userId, appointment, method = 'POST') {
  const connection = await env.DB.prepare('SELECT * FROM google_calendar_connections WHERE user_id = ?').bind(userId).first();
  if (!connection) return { synced: false };
  const accessToken = await googleAccessToken(env, connection), payload = googleEventFromAppointment(appointment);
  const path = appointment.googleEventId ? `/calendars/primary/events/${encodeURIComponent(appointment.googleEventId)}` : '/calendars/primary/events';
  const result = await googleApiRequest(accessToken, path, method, method === 'DELETE' ? undefined : payload);
  if (method === 'DELETE') return { synced: true };
  appointment.googleEventId = result.id;
  appointment.googleSyncedAt = new Date().toISOString();
  return { synced: true };
}
function googleEventValues(userId, event) {
  const start = event.start?.dateTime || event.start?.date, end = event.end?.dateTime || event.end?.date;
  if (!event.id || !start || !end) return null;
  return { userId, calendarId: 'primary', eventId: clean(event.id, 1024), title: clean(event.summary || 'Sem título', 300), description: clean(event.description || '', 8000), location: clean(event.location || '', 1000), start, end, timeZone: clean(event.start?.timeZone || event.end?.timeZone || '', 100), allDay: event.start?.date ? 1 : 0, visibility: clean(event.visibility || 'default', 30), status: clean(event.status || 'confirmed', 30), htmlLink: clean(event.htmlLink || '', 2000), updated: clean(event.updated || '', 80) };
}
async function syncGoogleCalendar(env, state, userId, connection) {
  const accessToken = await googleAccessToken(env, connection); let pageToken = '', nextSyncToken = '', synced = 0, deleted = 0, pages = 0;
  for (const appointment of state.data.appointments.filter(item => item.responsibleId === userId && !item.googleEventId)) {
    const created = await googleApiRequest(accessToken, '/calendars/primary/events', 'POST', googleEventFromAppointment(appointment));
    appointment.googleEventId = created.id;
    appointment.googleSyncedAt = new Date().toISOString();
    synced++;
    await saveState(env.DB, state); state.version++;
  }
  let syncToken = connection.sync_token || '';
  while (true) {
    if (++pages > 40) throw new Error('A agenda tem mais de 100 mil itens; a sincronização precisa ser dividida.');
    const params = new URLSearchParams({ maxResults: '2500', singleEvents: 'true', showDeleted: 'true' });
    if (syncToken) params.set('syncToken', syncToken);
    if (pageToken) params.set('pageToken', pageToken);
    const response = await fetch(`https://www.googleapis.com/calendar/v3/calendars/primary/events?${params}`, { headers: { Authorization: `Bearer ${accessToken}` }, signal: AbortSignal.timeout(20000) });
    if (response.status === 410 && syncToken) {
      await env.DB.prepare('DELETE FROM google_calendar_events WHERE user_id = ?').bind(userId).run();
      syncToken = ''; pageToken = ''; pages = 0; continue;
    }
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(`Google Calendar respondeu HTTP ${response.status}${payload.error?.message ? `: ${clean(payload.error.message, 180)}` : ''}.`);
    const statements = [];
    for (const event of payload.items || []) {
      if (event.status === 'cancelled') {
        const linked = state.data.appointments.find(item => item.responsibleId === userId && item.googleEventId === event.id);
        if (linked) state.data.appointments = state.data.appointments.filter(item => item.id !== linked.id);
        statements.push(env.DB.prepare('DELETE FROM google_calendar_events WHERE user_id = ? AND calendar_id = ? AND event_id = ?').bind(userId, 'primary', clean(event.id, 1024))); deleted++; continue;
      }
      const value = googleEventValues(userId, event); if (!value) continue;
      const linked = state.data.appointments.find(item => item.responsibleId === userId && item.googleEventId === event.id);
      if (linked && event.start?.dateTime && event.end?.dateTime) {
        const startDate = new Date(event.start.dateTime);
        linked.title = value.title;
        linked.date = saoPauloDate(startDate);
        linked.time = new Intl.DateTimeFormat('en-GB', { timeZone: 'America/Sao_Paulo', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).format(startDate);
        linked.duration = Math.max(15, Math.round((Date.parse(event.end.dateTime) - Date.parse(event.start.dateTime)) / 60000));
        linked.type = clean(event.extendedProperties?.private?.verticeType || linked.type, 60);
        linked.notes = clean(event.description || '', 500);
        linked.googleSyncedAt = value.updated;
        synced++;
        continue;
      }
      statements.push(env.DB.prepare(`INSERT INTO google_calendar_events (user_id, calendar_id, event_id, title, description, location, start_value, end_value, time_zone, all_day, visibility, status, html_link, event_updated)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(user_id, calendar_id, event_id) DO UPDATE SET title=excluded.title, description=excluded.description, location=excluded.location, start_value=excluded.start_value, end_value=excluded.end_value, time_zone=excluded.time_zone, all_day=excluded.all_day, visibility=excluded.visibility, status=excluded.status, html_link=excluded.html_link, event_updated=excluded.event_updated`)
        .bind(value.userId, value.calendarId, value.eventId, value.title, value.description, value.location, value.start, value.end, value.timeZone, value.allDay, value.visibility, value.status, value.htmlLink, value.updated)); synced++;
    }
    for (let i = 0; i < statements.length; i += 100) await env.DB.batch(statements.slice(i, i + 100));
    pageToken = payload.nextPageToken || ''; nextSyncToken = payload.nextSyncToken || nextSyncToken;
    if (!pageToken) break;
  }
  await saveState(env.DB, state); state.version++;
  if (nextSyncToken) await env.DB.prepare('UPDATE google_calendar_connections SET sync_token = ?, last_synced_at = ?, last_sync_count = ?, last_sync_error = NULL WHERE user_id = ?').bind(nextSyncToken, new Date().toISOString(), synced, userId).run();
  else await env.DB.prepare('UPDATE google_calendar_connections SET last_synced_at = ?, last_sync_count = ?, last_sync_error = NULL WHERE user_id = ?').bind(new Date().toISOString(), synced, userId).run();
  return { synced, deleted, pages, lastSyncedAt: new Date().toISOString() };
}
function googleAppointment(row, data, viewer) {
  const owner = data.users.find(item => item.id === row.user_id), ownsDetails = viewer.id === row.user_id;
  const start = row.start_value || '', end = row.end_value || '', date = start.slice(0, 10), time = row.all_day ? 'Dia inteiro' : (start.slice(11, 16) || 'Dia inteiro');
  const duration = row.all_day ? 1440 : Math.max(15, Math.round((Date.parse(end) - Date.parse(start)) / 60000) || 30);
  const notes = ownsDetails ? [row.description, row.location, row.html_link].filter(Boolean).join('\n') : 'Detalhes privados; visíveis apenas para a pessoa titular da agenda.';
  return { id: `google-${row.event_id}`, title: ownsDetails ? row.title : 'Indisponível · Google Calendar', date, time, duration, type: 'Google Calendar', clientId: '', caseId: '', responsibleId: row.user_id, responsibleName: owner?.name || 'Conta desativada', notes, source: 'google', allDay: !!row.all_day, visibility: ownsDetails ? row.visibility : 'private' };
}
async function readBody(req) { return body(req); }
function activeUser(data, userId) { return data.users.find(u => u.id === userId && u.active); }
function recordTransfer(data, { entityType, entityId, fromUserId, toUserId, byUserId, reason }) { const entry = { id: id(), entityType, entityId, fromUserId, toUserId, byUserId, reason: clean(reason, 500), createdAt: new Date().toISOString() }; data.auditLog.push(entry); if (data.auditLog.length > 10000) data.auditLog.splice(0, data.auditLog.length - 10000); return entry; }
function historyForUi(data, items = []) { return items.map(item => ({ ...item, fromName: data.users.find(u => u.id === item.fromUserId)?.name || 'Conta desativada', toName: data.users.find(u => u.id === item.toUserId)?.name || 'Conta desativada', byName: data.users.find(u => u.id === item.byUserId)?.name || 'Equipe' })); }
function taskForUi(data, task) { return { ...task, clientName: data.clients.find(c => c.id === task.clientId)?.name || '', caseTitle: data.cases.find(c => c.id === task.caseId)?.title || '', ownerName: data.users.find(u => u.id === task.ownerId)?.name || '', createdByName: data.users.find(u => u.id === task.createdById)?.name || '' }; }
function fullTasks(data) { return data.tasks.map(t => taskForUi(data, t)); }
function canTransferCase(user, record) { return user.role === 'gestor' || (user.role === 'advogado' && record.responsibleId === user.id); }
export function canEditTask(data, user, task) { return user.role === 'gestor' || task.ownerId === user.id || (user.role === 'advogado' && data.cases.some(c => c.id === task.caseId && c.responsibleId === user.id)); }
export function visibleTasks(data, user) { if (user.role === 'gestor') return data.tasks; if (user.role === 'advogado') return data.tasks.filter(t => t.ownerId === user.id || data.cases.some(c => c.id === t.caseId && c.responsibleId === user.id)); return data.tasks.filter(t => t.ownerId === user.id); }
export function visibleCases(data, user) { if (user.role === 'gestor') return data.cases; if (user.role === 'advogado') return data.cases.filter(c => c.responsibleId === user.id); return data.cases.filter(c => data.tasks.some(t => t.ownerId === user.id && t.caseId === c.id)).map(c => ({ ...c, deadline: '', deadlineTime: '', deadlineStatus: 'Indisponivel' })); }
export function visibleClientIds(data, user) {
  if (user.role === 'gestor') return new Set(data.clients.map(client => client.id));
  const ids = new Set();
  for (const task of visibleTasks(data, user)) {
    if (task.clientId) ids.add(task.clientId);
    const caseRecord = data.cases.find(item => item.id === task.caseId);
    if (caseRecord?.clientId) ids.add(caseRecord.clientId);
  }
  for (const caseRecord of visibleCases(data, user)) if (caseRecord.clientId) ids.add(caseRecord.clientId);
  return ids;
}
export function canAccessCase(data, user, caseId) { return !caseId || visibleCases(data, user).some(item => item.id === caseId); }
export const managerOnly = user => user.role === 'gestor';
export function getRetentionReview(data, policies, activeHolds, now = new Date()) {
  const sources={clients:['client','Cliente','name'],cases:['case','Processo','title'],tasks:['task','Tarefa','title'],documents:['document','Documento','name'],appointments:['appointment','Compromisso','title'],financial:['transaction','Lancamento financeiro','description']};
  const held=new Set((activeHolds||[]).map(item=>item.entity_type+':'+item.entity_id)),candidates=[];let scanned=0,heldCount=0,missingDateCount=0;
  for(const policy of policies||[]){const months=Number(policy.retentionMonths??policy.retention_months);if(!policy.enabled||!Number.isInteger(months)||months<1)continue;const source=sources[policy.category];if(!source||policy.basis==='manual')continue;const [entityType,label,displayKey]=source;
    for(const record of data[policy.category==='financial'?'transactions':policy.category]||[]){scanned++;const rawDate=policy.basis==='created'?(record.createdAt||record.created_at):policy.basis==='closed'?(record.closedAt||record.archivedAt):policy.basis==='last_activity'?(record.lastActivityAt||record.updatedAt):'';const anchor=rawDate?new Date(rawDate):null;if(!anchor||Number.isNaN(anchor.getTime())){missingDateCount++;continue;}const cutoff=new Date(now),day=cutoff.getUTCDate();cutoff.setUTCDate(1);cutoff.setUTCMonth(cutoff.getUTCMonth()-months);const lastDay=new Date(Date.UTC(cutoff.getUTCFullYear(),cutoff.getUTCMonth()+1,0)).getUTCDate();cutoff.setUTCDate(Math.min(day,lastDay));if(anchor>cutoff)continue;const key=entityType+':'+record.id;if(held.has(key)){heldCount++;continue;}candidates.push({category:policy.category,categoryLabel:policy.category==='financial'?'Financeiro':label,entityType,id:record.id,label:clean(record[displayKey]||record.name||record.title||record.description||record.id,180),anchorDate:anchor.toISOString(),retentionMonths:months});
    }
  }
  candidates.sort((a,b)=>a.anchorDate.localeCompare(b.anchorDate));return {total:candidates.length,heldCount,missingDateCount,scannedCount:scanned,candidates:candidates.slice(0,100)};
}
export function privacyRequestCanBeCompleted(status, identityVerified) {
  return !['Atendida','Parcialmente atendida'].includes(status) || identityVerified === true || identityVerified === 1;
}
const roleLabel = ['gestor', 'advogado', 'estagiario'];

async function handleApi(request, env) {
  const url = new URL(request.url), route = url.pathname, method = request.method;
  const DB = env.DB;
  const state = await loadState(DB), data = state.data;
  const cookieToken = parseCookies(request.headers.get('cookie') || '').vertice_session;
  let session = null, user = null;
  if (cookieToken) {
    session = await DB.prepare('SELECT token_hash, user_id, csrf_token, expires_at, session_id, created_at, ip_address, user_agent FROM sessions WHERE token_hash = ?').bind(await sha256(cookieToken)).first();
    if (session && session.expires_at > Date.now()) user = data.users.find(u => u.id === session.user_id && u.active) || null;
    if (!user && session) { await DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(session.token_hash).run(); session = null; }
  }
  const reqBody = async () => readBody(request);
  const activePreservation = async (entityType, entityId) => DB.prepare('SELECT record_label,reason FROM preservation_holds WHERE entity_type = ? AND entity_id = ? AND released_at IS NULL LIMIT 1').bind(entityType,entityId).first();
  const requireAuth = () => user ? null : fail('Entre novamente para continuar.', 401);
  const csrf = () => {
    if (!session || !equal(request.headers.get('x-csrf-token') || '', session.csrf_token)) return fail('Sessão expirada ou solicitação inválida. Atualize a página e tente novamente.', 403);
    if (request.headers.get('origin') && request.headers.get('origin') !== url.origin) return fail('Origem da solicitação não permitida.', 403);
    return null;
  };
  const manager = () => managerOnly(user) ? null : fail('Apenas uma pessoa gestora pode fazer isso.', 403);
  const payloadForCase = c => ({ ...c, clientName: data.clients.find(x => x.id === c.clientId)?.name || '', responsibleName: data.users.find(x => x.id === c.responsibleId)?.name || '', transferHistory: historyForUi(data, c.transferHistory) });
  const payloadForDoc = d => ({ ...d, clientName: data.clients.find(c => c.id === d.clientId)?.name || '', caseTitle: data.cases.find(c => c.id === d.caseId)?.title || '' });

  if (route === '/api/setup' && method === 'GET') return json({ required: data.users.length === 0 });
  if (route === '/api/setup' && method === 'POST') {
    if (request.headers.get('origin') && request.headers.get('origin') !== url.origin) return fail('Origem da solicitação não permitida.', 403);
    if (data.users.length) return fail('A conta inicial já foi criada. Use a recuperação de acesso se necessário.', 409);
    const b = await reqBody(), name = clean(b.name, 140), mail = email(b.email), password = String(b.password || '');
    if (name.length < 2) return fail('Informe seu nome.'); if (!validEmail(mail)) return fail('Informe um e-mail válido para o acesso.');
    if (password.length < 12 || password.length > 200) return fail('A senha precisa ter pelo menos 12 caracteres.'); if (!equal(password, b.confirmPassword)) return fail('As senhas não são iguais.');
    const userNew = { id: id(), name, email: mail, role: 'gestor', active: true, mustChangePassword: false, ...await passwordHash(password), createdAt: new Date().toISOString() };
    data.users.push(userNew); await saveState(DB, state);
    const newSession=await createSession(DB,userNew,request);
    return json({ user: publicUser(userNew), csrf: newSession.csrf, mustChangePassword: false }, 201, { 'Set-Cookie': cookie(newSession.value, SESSION_TTL / 1000) });
  }
  if (route === '/api/login' && method === 'POST') {
    if (request.headers.get('origin') && request.headers.get('origin') !== url.origin) return fail('Origem da solicitação não permitida.', 403);
    const b = await reqBody(), mail = email(b.email), ip = request.headers.get('CF-Connecting-IP') || 'unknown', key = await sha256(`${ip}:${mail}`);
    const attempts = await DB.prepare('SELECT attempts, blocked_until FROM login_attempts WHERE attempt_key = ?').bind(key).first();
    if (attempts?.blocked_until > Date.now()) return fail('Muitas tentativas. Aguarde alguns minutos e tente novamente.', 429);
    const found = data.users.find(u => u.email === mail && u.active); const valid = found && typeof b.password === 'string' && await checkPassword(b.password, found);
    if (!valid) { const n = (attempts?.attempts || 0) + 1, until = n >= 5 ? Date.now() + 10 * 60 * 1000 : 0; await DB.prepare('INSERT INTO login_attempts (attempt_key, attempts, blocked_until, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(attempt_key) DO UPDATE SET attempts=excluded.attempts, blocked_until=excluded.blocked_until, updated_at=excluded.updated_at').bind(key, until ? 0 : n, until, Date.now()).run(); return fail('E-mail ou senha não conferem.', 401); }
    await DB.prepare('DELETE FROM login_attempts WHERE attempt_key = ?').bind(key).run();
    if(found.mfaEnabled){await DB.prepare('DELETE FROM login_challenges WHERE expires_at < ?').bind(Date.now()).run();const challenge=token(32);await DB.prepare('INSERT INTO login_challenges (challenge_hash,user_id,attempts,expires_at,created_at) VALUES (?,?,0,?,?)').bind(await sha256(challenge),found.id,Date.now()+5*60*1000,new Date().toISOString()).run();return json({mfaRequired:true},200,{'Set-Cookie':challengeCookie(challenge,300)});}
    const newSession=await createSession(DB,found,request);
    return json({ user: publicUser(found), csrf: newSession.csrf, mustChangePassword: found.mustChangePassword }, 200, { 'Set-Cookie': cookie(newSession.value, SESSION_TTL / 1000) });
  }
  if (route === '/api/login/mfa' && method === 'POST') {
    if (request.headers.get('origin') && request.headers.get('origin') !== url.origin) return fail('Origem da solicitacao nao permitida.',403);
    const challengeValue=parseCookies(request.headers.get('cookie')||'').vertice_login_challenge;
    if(!challengeValue)return fail('A etapa de verificacao expirou. Entre novamente.',401);
    const challengeHash=await sha256(challengeValue),challenge=await DB.prepare('SELECT challenge_hash,user_id,attempts,expires_at FROM login_challenges WHERE challenge_hash=?').bind(challengeHash).first();
    if(!challenge||challenge.expires_at<Date.now()){if(challenge)await DB.prepare('DELETE FROM login_challenges WHERE challenge_hash=?').bind(challengeHash).run();return fail('A etapa de verificacao expirou. Entre novamente.',401);}
    const found=data.users.find(item=>item.id===challenge.user_id&&item.active);if(!found){await DB.prepare('DELETE FROM login_challenges WHERE challenge_hash=?').bind(challengeHash).run();return fail('E-mail ou codigo nao conferem.',401);}
    const b=await reqBody(),before=JSON.stringify(found.mfaRecoveryHashes||[]),valid=await verifyMfaCredential(env,found,b.code);
    if(!valid){const attempts=challenge.attempts+1;if(attempts>=5)await DB.prepare('DELETE FROM login_challenges WHERE challenge_hash=?').bind(challengeHash).run();else await DB.prepare('UPDATE login_challenges SET attempts=? WHERE challenge_hash=?').bind(attempts,challengeHash).run();return fail('Codigo incorreto. Confira o aplicativo autenticador ou o codigo de recuperacao.',401);}
    await DB.prepare('DELETE FROM login_challenges WHERE challenge_hash=?').bind(challengeHash).run();if(before!==JSON.stringify(found.mfaRecoveryHashes||[]))await saveState(DB,state);const newSession=await createSession(DB,found,request);
    const response=json({user:publicUser(found),csrf:newSession.csrf,mustChangePassword:found.mustChangePassword},200,{'Set-Cookie':cookie(newSession.value,SESSION_TTL/1000)});response.headers.append('Set-Cookie',challengeCookie('',0));return response;
  }
  if (route === '/api/session' && method === 'GET') return json(user ? { user: publicUser(user), csrf: session.csrf_token, mustChangePassword: user.mustChangePassword } : { user: null });
  if (!user) return fail('Entre novamente para continuar.', 401);
  if (method !== 'GET') { const denied = csrf(); if (denied) return denied; }
  if (route === '/api/logout' && method === 'POST') { await DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(session.token_hash).run(); return json({ ok: true }, 200, { 'Set-Cookie': cookie('', 0) }); }
  if (route === '/api/password' && method === 'POST') {
    const b = await reqBody(), password = String(b.newPassword || ''); if (password.length < 12 || password.length > 200) return fail('A nova senha deve ter pelo menos 12 caracteres.'); if (!equal(password, b.confirmPassword)) return fail('As senhas não são iguais.');
    Object.assign(user, await passwordHash(password), { mustChangePassword: false }); await saveState(DB, state); await DB.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?').bind(user.id,session.token_hash).run(); await DB.prepare('DELETE FROM login_challenges WHERE user_id = ?').bind(user.id).run(); return json({ ok: true, user: publicUser(user), revokedOtherSessions: true });
  }
  if (user.mustChangePassword) return fail('Troque a senha temporária antes de continuar.', 403);

  if (route === '/api/security/mfa/status' && method === 'GET') return json({ encryptionConfigured: !!String(env.VERTICE_MFA_ENCRYPTION_KEY || '').trim(), enabled: !!user.mfaEnabled, recoveryCodesRemaining: (user.mfaRecoveryHashes || []).length });
  if (route === '/api/security/mfa/setup' && method === 'POST') {
    if (user.mfaEnabled) return fail('A verificacao em duas etapas ja esta ativa.',409);
    try { await mfaEncryptionKey(env); } catch (error) { return fail(error.message,503); }
    const secret=base32Encode(crypto.getRandomValues(new Uint8Array(20))),encrypted=await encryptMfaSecret(env,secret),label=encodeURIComponent(`${user.email} (Vertice)`),issuer=encodeURIComponent('Vertice Gestao Juridica'),uri=`otpauth://totp/${label}?secret=${secret}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30`;
    user.mfaPendingSecretEncrypted=encrypted;user.mfaPendingExpiresAt=Date.now()+10*60*1000;await saveState(DB,state);return json({secret,otpauthUri:uri,expiresInSeconds:600});
  }
  if (route === '/api/security/mfa/enable' && method === 'POST') {
    if (user.mfaEnabled) return fail('A verificacao em duas etapas ja esta ativa.',409);
    if (!user.mfaPendingSecretEncrypted || user.mfaPendingExpiresAt < Date.now()) return fail('Inicie novamente a configuracao do segundo fator.',409);
    const b=await reqBody(),secret=await decryptMfaSecret(env,user.mfaPendingSecretEncrypted);if(!await verifyTotp(secret,b.code))return fail('Codigo incorreto. Confira o aplicativo autenticador e tente novamente.',400);
    const rawCodes=Array.from({length:10},()=>token(8).replace(/[-_]/g,'').slice(0,10).toUpperCase()),hashes=await Promise.all(rawCodes.map(code=>sha256(code)));
    user.mfaEnabled=true;user.mfaSecretEncrypted=user.mfaPendingSecretEncrypted;user.mfaRecoveryHashes=hashes;delete user.mfaPendingSecretEncrypted;delete user.mfaPendingExpiresAt;await saveState(DB,state);return json({ok:true,recoveryCodes:rawCodes});
  }
  if (route === '/api/security/mfa/disable' && method === 'POST') {
    const b=await reqBody();if(!user.mfaEnabled)return fail('A verificacao em duas etapas ja esta desativada.',409);if(!await checkPassword(String(b.password||''),user))return fail('Senha incorreta.',401);
    let secret;try{secret=await decryptMfaSecret(env,user.mfaSecretEncrypted);}catch(error){return fail(error.message,503);}if(!await verifyTotp(secret,b.code))return fail('Codigo do aplicativo incorreto.',401);
    delete user.mfaEnabled;delete user.mfaSecretEncrypted;delete user.mfaRecoveryHashes;delete user.mfaPendingSecretEncrypted;delete user.mfaPendingExpiresAt;await saveState(DB,state);return json({ok:true});
  }
  if (route === '/api/security/sessions' && method === 'GET') {
    const rows=await DB.prepare('SELECT session_id,created_at,expires_at,ip_address,user_agent,token_hash FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY created_at DESC').bind(user.id,Date.now()).all();return json({sessions:(rows.results||[]).map(row=>({id:row.session_id,createdAt:row.created_at,expiresAt:row.expires_at,ipAddress:row.ip_address,userAgent:row.user_agent,current:row.token_hash===session.token_hash}))});
  }
  if (route === '/api/security/sessions/revoke-others' && method === 'POST') { await DB.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?').bind(user.id,session.token_hash).run();await DB.prepare('DELETE FROM login_challenges WHERE user_id = ?').bind(user.id).run();return json({ok:true}); }
  const revokeSession=route.match(/^\/api\/security\/sessions\/([A-Fa-f0-9-]+)$/);
  if(revokeSession&&method==='DELETE'){const target=await DB.prepare('SELECT token_hash FROM sessions WHERE session_id = ? AND user_id = ?').bind(revokeSession[1],user.id).first();if(!target)return fail('Sessao nao encontrada.',404);if(target.token_hash===session.token_hash)return fail('Use Sair para encerrar a sessao atual.',400);await DB.prepare('DELETE FROM sessions WHERE session_id = ? AND user_id = ?').bind(revokeSession[1],user.id).run();return json({ok:true});}

  if (route === '/api/audit-logs' && method === 'GET') {
    if(!managerOnly(user))return fail('Apenas uma pessoa gestora pode consultar a trilha de auditoria.',403);
    const limit=Math.max(1,Math.min(200,Number(url.searchParams.get('limit'))||100)),before=url.searchParams.get('before');
    const rows=before?await DB.prepare('SELECT id,actor_user_id,action,resource,entity_id,description,occurred_at,source_ip,user_agent,outcome,event_hash FROM audit_logs WHERE occurred_at < ? ORDER BY occurred_at DESC LIMIT ?').bind(before,limit).all():await DB.prepare('SELECT id,actor_user_id,action,resource,entity_id,description,occurred_at,source_ip,user_agent,outcome,event_hash FROM audit_logs ORDER BY occurred_at DESC LIMIT ?').bind(limit).all();
    const names=new Map(data.users.map(item=>[item.id,item.name]));return json({events:(rows.results||[]).map(row=>({record_label:auditRecordLabel(row.action,row.resource),description:row.description||auditDescriptionText(row.action,row.resource,row.outcome,''),actor_name:names.get(row.actor_user_id)||'Acesso sem sessao',occurred_at:row.occurred_at,completed:row.outcome>=200&&row.outcome<400}))});
  }
  if(route==='/api/audit-logs/integrity'&&method==='GET'){
    if(!managerOnly(user))return fail('Apenas uma pessoa gestora pode verificar a integridade da auditoria.',403);
    const limit=Math.max(1,Math.min(2000,Number(url.searchParams.get('limit'))||500));
    const rows=await DB.prepare('SELECT id,actor_user_id,action,resource,entity_id,description,occurred_at,source_ip,user_agent,outcome,event_hash FROM audit_logs ORDER BY occurred_at DESC LIMIT ?').bind(limit).all();
    const checked=rows.results||[],invalid=[];for(const row of checked)if(!await auditEventHashMatches(row))invalid.push({label:auditRecordLabel(row.action,row.resource),occurredAt:row.occurred_at});
    return json({checked:checked.length,valid:invalid.length===0,invalidCount:invalid.length,invalid:invalid.slice(0,30),checkedAt:new Date().toISOString(),warning:'A verificacao recalcula os hashes dos eventos selecionados. Ela sinaliza alteracoes no conteudo, mas nao prova que nao houve remocao ou alteracao por administradores da infraestrutura.'});
  }

  if(route==='/api/privacy/requests'&&method==='GET'){
    if(!managerOnly(user))return fail('Apenas a gestao pode consultar solicitacoes de titulares.',403);
    const rows=await DB.prepare('SELECT * FROM privacy_requests ORDER BY received_at DESC LIMIT 300').all();return json({requests:(rows.results||[]).map(row=>({...row,history:JSON.parse(row.history_json||'[]')}))});
  }
  if(route==='/api/privacy/retention'&&method==='GET'){
    if(!managerOnly(user))return fail('Apenas a gestao pode consultar a retencao de dados.',403);
    const categories=[['clients','Clientes'],['cases','Processos'],['tasks','Tarefas'],['documents','Documentos'],['appointments','Agenda'],['financial','Financeiro']];
    const stored=await DB.prepare('SELECT category,retention_months,basis,enabled,updated_at,updated_by_id FROM privacy_retention_policies').all();
    const policyMap=new Map((stored.results||[]).map(row=>[row.category,row]));
    const policies=categories.map(([category,label])=>{const row=policyMap.get(category);return {category,label,retentionMonths:row?.retention_months??null,basis:row?.basis||'manual',enabled:!!row?.enabled,updatedAt:row?.updated_at||null,updatedById:row?.updated_by_id||null};});
    const holdRows=await DB.prepare('SELECT id,entity_type,entity_id,record_label,reason,created_at,created_by_id,released_at,released_by_id,release_note FROM preservation_holds ORDER BY created_at DESC LIMIT 500').all();
    const names=new Map(data.users.map(item=>[item.id,item.name]));
    const holds=(holdRows.results||[]).map(row=>({...row,created_by_name:names.get(row.created_by_id)||'Conta desativada',released_by_name:names.get(row.released_by_id)||''}));
    const definitions=[['client','Cliente','clients','name'],['case','Processo','cases','title'],['task','Tarefa','tasks','title'],['document','Documento','documents','name'],['appointment','Compromisso','appointments','title'],['transaction','Lancamento financeiro','transactions','description']];
    const holdCandidates=definitions.flatMap(([entityType,label,source,key])=>(data[source]||[]).map(record=>({entityType,id:record.id,label:clean(record[key]||record.name||record.title||record.description||record.id,180),typeLabel:label})));
    const googleRows=await DB.prepare('SELECT user_id,event_id,title FROM google_calendar_events WHERE status != ?').bind('cancelled').all();for(const row of googleRows.results||[])holdCandidates.push({entityType:'appointment',id:'google-'+row.event_id,label:clean(row.title||row.event_id,180),typeLabel:'Compromisso Google'});
    const activeHoldRows=await DB.prepare('SELECT entity_type,entity_id FROM preservation_holds WHERE released_at IS NULL').all();const review=getRetentionReview(data,policies,activeHoldRows.results||[]);
    return json({policies,holds,holdCandidates,review});
  }
  const retentionPolicyMatch=route.match(/^\/api\/privacy\/retention\/([\w-]+)$/);
  if(retentionPolicyMatch&&method==='PATCH'){
    if(!managerOnly(user))return fail('Apenas a gestao pode alterar regras de retencao.',403);
    const categories=['clients','cases','tasks','documents','appointments','financial'],bases=['created','closed','last_activity','manual'],category=retentionPolicyMatch[1];
    if(!categories.includes(category))return fail('Categoria de dados invalida.');const b=await reqBody(),enabled=b.enabled===true||b.enabled==='true',months=b.retentionMonths===''||b.retentionMonths==null?null:Number(b.retentionMonths),basis=String(b.basis||'manual');
    if(!bases.includes(basis))return fail('Selecione uma referencia valida.');if(enabled&&(!Number.isInteger(months)||months<1||months>240))return fail('Informe um periodo entre 1 e 240 meses, ou desative a regra.');
    const now=new Date().toISOString();await DB.prepare('INSERT INTO privacy_retention_policies (category,retention_months,basis,enabled,updated_at,updated_by_id) VALUES (?,?,?,?,?,?) ON CONFLICT(category) DO UPDATE SET retention_months=excluded.retention_months,basis=excluded.basis,enabled=excluded.enabled,updated_at=excluded.updated_at,updated_by_id=excluded.updated_by_id').bind(category,months,basis,enabled?1:0,now,user.id).run();return json({ok:true});
  }
  if(route==='/api/privacy/holds'&&method==='POST'){
    if(!managerOnly(user))return fail('Apenas a gestao pode registrar preservacoes.',403);const b=await reqBody(),types={client:['clients','Cliente','name'],case:['cases','Processo','title'],task:['tasks','Tarefa','title'],document:['documents','Documento','name'],appointment:['appointments','Compromisso','title'],transaction:['transactions','Lancamento financeiro','description']},definition=types[b.entityType];
    if(!definition)return fail('Selecione um tipo de registro valido.');const [source,label,key]=definition,record=(data[source]||[]).find(item=>item.id===b.entityId);if(!record)return fail('Registro nao encontrado.',404);const reason=clean(b.reason,1000);if(reason.length<5)return fail('Explique o motivo da preservacao.');
    const holdId=id(),now=new Date().toISOString(),recordLabel=clean(record[key]||record.name||record.title||record.id,180);await DB.prepare('INSERT INTO preservation_holds (id,entity_type,entity_id,record_label,reason,created_at,created_by_id,released_at,released_by_id,release_note) VALUES (?,?,?,?,?,?,?,NULL,NULL,\'\')').bind(holdId,b.entityType,record.id,recordLabel,reason,now,user.id).run();return json({ok:true,id:holdId},201);
  }
  const holdReleaseMatch=route.match(/^\/api\/privacy\/holds\/([A-Fa-f0-9-]+)\/release$/);
  if(holdReleaseMatch&&method==='PATCH'){
    if(!managerOnly(user))return fail('Apenas a gestao pode encerrar uma preservacao.',403);const b=await reqBody(),note=clean(b.releaseNote,1000);if(note.length<5)return fail('Registre o motivo para encerrar a preservacao.');const hold=await DB.prepare('SELECT id,released_at FROM preservation_holds WHERE id=?').bind(holdReleaseMatch[1]).first();if(!hold)return fail('Preservacao nao encontrada.',404);if(hold.released_at)return fail('Esta preservacao ja foi encerrada.',409);await DB.prepare('UPDATE preservation_holds SET released_at=?,released_by_id=?,release_note=? WHERE id=?').bind(new Date().toISOString(),user.id,note,hold.id).run();return json({ok:true});
  }
  if(route==='/api/privacy/requests'&&method==='POST'){
    if(!managerOnly(user))return fail('Apenas a gestao pode registrar solicitacoes.',403);
    const b=await reqBody(),client=b.clientId?data.clients.find(item=>item.id===b.clientId):null;if(b.clientId&&!client)return fail('Cliente nao encontrado.',404);
    const types=['Acesso/exportacao','Correcao','Eliminacao','Informacao','Outro'];if(!types.includes(b.requestType))return fail('Selecione o tipo de solicitacao.');
    const subjectName=clean(b.subjectName||client?.name,140),subjectEmail=email(b.subjectEmail||client?.email||'');if(subjectName.length<2)return fail('Informe o nome do titular.');if(subjectEmail&&!validEmail(subjectEmail))return fail('Confira o e-mail informado.');const description=clean(b.description,1600);if(description.length<5)return fail('Descreva a solicitacao recebida.');
    const now=new Date().toISOString(),record={id:id(),client_id:client?.id||'',subject_name:subjectName,subject_email:subjectEmail,request_type:b.requestType,description,status:'Recebida',received_at:now,updated_at:now,requested_by_id:user.id,resolution_note:'',history_json:JSON.stringify([{status:'Recebida',changedAt:now,changedById:user.id,note:'Solicitacao registrada'}])};
    await DB.prepare('INSERT INTO privacy_requests (id,client_id,subject_name,subject_email,request_type,description,status,received_at,updated_at,requested_by_id,resolution_note,history_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)').bind(record.id,record.client_id,record.subject_name,record.subject_email,record.request_type,record.description,record.status,record.received_at,record.updated_at,record.requested_by_id,record.resolution_note,record.history_json).run();return json({request:{...record,history:JSON.parse(record.history_json)}},201);
  }
  const privacyRequestMatch=route.match(/^\/api\/privacy\/requests\/([A-Fa-f0-9-]+)$/);
  const privacyIdentityMatch=route.match(/^\/api\/privacy\/requests\/([A-Fa-f0-9-]+)\/verify-identity$/);
  if(privacyIdentityMatch&&method==='POST'){
    if(!managerOnly(user))return fail('Apenas a gestao pode conferir a identidade de um titular.',403);const requestRow=await DB.prepare('SELECT id,identity_verified FROM privacy_requests WHERE id=?').bind(privacyIdentityMatch[1]).first();if(!requestRow)return fail('Solicitacao nao encontrada.',404);if(requestRow.identity_verified)return fail('A identidade deste titular ja foi conferida.',409);
    const now=new Date().toISOString(),historyRow=await DB.prepare('SELECT history_json FROM privacy_requests WHERE id=?').bind(requestRow.id).first(),history=JSON.parse(historyRow?.history_json||'[]');history.push({status:'Identidade conferida',changedAt:now,changedById:user.id,note:'Conferencia registrada pela gestao. Nenhum documento ou numero de identificacao foi armazenado.'});await DB.prepare('UPDATE privacy_requests SET identity_verified=1,identity_verified_at=?,identity_verified_by_id=?,updated_at=?,history_json=? WHERE id=?').bind(now,user.id,now,JSON.stringify(history),requestRow.id).run();return json({ok:true,identityVerified:true,verifiedAt:now});
  }
  if(privacyRequestMatch&&method==='PATCH'){
    if(!managerOnly(user))return fail('Apenas a gestao pode atualizar solicitacoes.',403);const row=await DB.prepare('SELECT * FROM privacy_requests WHERE id=?').bind(privacyRequestMatch[1]).first();if(!row)return fail('Solicitacao nao encontrada.',404);
    const b=await reqBody(),statuses=['Recebida','Em analise','Aguardando titular','Atendida','Parcialmente atendida','Indeferida'];if(!statuses.includes(b.status))return fail('Selecione uma situacao valida.');if(!privacyRequestCanBeCompleted(b.status,row.identity_verified))return fail('Confira a identidade do titular antes de marcar o pedido como atendido.',409);const note=clean(b.resolutionNote,1600);if(['Atendida','Parcialmente atendida','Indeferida'].includes(b.status)&&note.length<5)return fail('Registre a providencia ou justificativa da decisao.');const now=new Date().toISOString(),history=JSON.parse(row.history_json||'[]');history.push({status:b.status,changedAt:now,changedById:user.id,note});await DB.prepare('UPDATE privacy_requests SET status=?,updated_at=?,resolution_note=?,history_json=? WHERE id=?').bind(b.status,now,note,JSON.stringify(history),row.id).run();return json({ok:true});
  }
  const privacyExportMatch=route.match(/^\/api\/privacy\/export\/([A-Fa-f0-9-]+)$/);
  if(privacyExportMatch&&method==='GET'){
    if(!managerOnly(user))return fail('Apenas a gestao pode preparar uma exportacao de dados.',403);const client=data.clients.find(item=>item.id===privacyExportMatch[1]);if(!client)return fail('Cliente nao encontrado.',404);const verifiedRequest=await DB.prepare('SELECT id FROM privacy_requests WHERE client_id=? AND request_type=? AND identity_verified=1 LIMIT 1').bind(client.id,'Acesso/exportacao').first();if(!verifiedRequest)return fail('Registre um pedido de acesso/exportacao e confira a identidade do titular antes de preparar o arquivo.',409);const cases=data.cases.filter(item=>item.clientId===client.id),caseIds=new Set(cases.map(item=>item.id));
    return json({exportedAt:new Date().toISOString(),reviewBeforeDelivery:true,reviewWarning:'Revise informacoes de terceiros, sigilo profissional, documentos e dados que nao devam ser entregues. Este arquivo nao e enviado automaticamente ao titular.',client,cases,tasks:data.tasks.filter(item=>item.clientId===client.id||caseIds.has(item.caseId)),documents:data.documents.filter(item=>item.clientId===client.id||caseIds.has(item.caseId)),appointments:data.appointments.filter(item=>item.clientId===client.id||caseIds.has(item.caseId)),financialEntries:data.transactions.filter(item=>item.clientId===client.id||caseIds.has(item.caseId))});
  }

  if (method === 'POST' && ['/api/tasks','/api/appointments','/api/documents'].includes(route)) {
    const requested = await request.clone().json().catch(() => ({}));
    const linkedCase = requested.caseId ? data.cases.find(item => item.id === requested.caseId) : null;
    if (requested.caseId && (!linkedCase || !canAccessCase(data,user,requested.caseId))) return fail('Você não tem acesso a esse processo.',403);
    if (requested.caseId && requested.clientId && linkedCase.clientId && requested.clientId !== linkedCase.clientId) return fail('O cliente informado não corresponde ao processo selecionado.',400);
    const clientId = requested.clientId || linkedCase?.clientId || '';
    if (clientId && !visibleClientIds(data,user).has(clientId)) return fail('Você não tem acesso a esse cliente.',403);
    if (route === '/api/documents' && user.role === 'estagiario') return fail('Estagiários não podem registrar documentos.',403);
    if (route === '/api/documents' && user.role !== 'gestor' && !requested.caseId) return fail('Vincule o documento a um processo autorizado.',403);
    if (route === '/api/appointments' && user.role === 'advogado' && requested.responsibleId && requested.responsibleId !== user.id) return fail('Advogados podem agendar compromissos apenas para si. A gestora pode agendar para a equipe.',403);
  }

  if (route === '/api/integrations/datajud' && method === 'GET') return json({ available: env.DATAJUD_SYNC_ENABLED === 'true' && !!env.DATAJUD_API_KEY, lastRun: data.integrationStatus?.datajud || null, note: 'A consulta importa movimentações para conferência. Ela não cadastra nem confirma prazos.' });
  if (route === '/api/integrations/datajud/sync' && method === 'POST') {
    if (!managerOnly(user)) return fail('Apenas uma pessoa gestora pode iniciar a sincronização.', 403);
    if (env.DATAJUD_SYNC_ENABLED !== 'true' || !env.DATAJUD_API_KEY) return fail('DataJud ainda não está habilitado. Configure a chave secreta e DATAJUD_SYNC_ENABLED no Cloudflare.', 503);
    const result = await syncDataJud(env, state);
    return json(result);
  }
  if (route === '/api/integrations/google/status' && method === 'GET') {
    const connection = await DB.prepare('SELECT account_email, connected_at, last_synced_at, last_sync_count, last_sync_error FROM google_calendar_connections WHERE user_id = ?').bind(user.id).first();
    const missingConfig = ['GOOGLE_CLIENT_ID','GOOGLE_CLIENT_SECRET','GOOGLE_REDIRECT_URI','GOOGLE_TOKEN_ENCRYPTION_KEY'].filter(key => !String(env[key] || '').trim());
    return json({ configured: missingConfig.length === 0, missingConfig, connected: !!connection, accountEmail: connection?.account_email || null, lastSyncedAt: connection?.last_synced_at || null, lastSyncCount: connection?.last_sync_count || 0, lastError: connection?.last_sync_error || null });
  }
  if (route === '/api/integrations/google/connect' && method === 'GET') {
    if (!googleConfigured(env)) return fail('Integração Google ainda não configurada no Cloudflare.', 503);
    await DB.prepare('DELETE FROM google_calendar_oauth_states WHERE expires_at < ?').bind(Date.now()).run();
    const stateValue = token(32), stateHash = await sha256(stateValue);
    await DB.prepare('INSERT INTO google_calendar_oauth_states (state_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)').bind(stateHash, user.id, Date.now() + 10 * 60 * 1000, new Date().toISOString()).run();
    const authorization = new URL('https://accounts.google.com/o/oauth2/v2/auth');
    authorization.search = new URLSearchParams({ client_id: env.GOOGLE_CLIENT_ID, redirect_uri: env.GOOGLE_REDIRECT_URI, response_type: 'code', scope: 'openid email https://www.googleapis.com/auth/calendar.events', access_type: 'offline', prompt: 'consent select_account', include_granted_scopes: 'true', state: stateValue }).toString();
    return Response.redirect(authorization.toString(), 302);
  }
  if (route === '/api/integrations/google/sync' && method === 'POST') {
    if (!googleConfigured(env)) return fail('Google Calendar ainda não está configurado no Cloudflare.', 503);
    const connection = await DB.prepare('SELECT * FROM google_calendar_connections WHERE user_id = ?').bind(user.id).first();
    if (!connection) return fail('Conecte sua conta Google antes de sincronizar.', 409);
    try { return json({ ok: true, ...await syncGoogleCalendar(env, state, user.id, connection) }); }
    catch (error) { await DB.prepare('UPDATE google_calendar_connections SET last_sync_error = ? WHERE user_id = ?').bind(clean(error.message, 300), user.id).run(); return fail(error.message || 'Não foi possível sincronizar a agenda Google.', 502); }
  }
  if (route === '/api/integrations/google/disconnect' && method === 'POST') {
    const existing = await DB.prepare('SELECT refresh_token_encrypted FROM google_calendar_connections WHERE user_id = ?').bind(user.id).first();
    if (existing) { try { const refreshToken = await decryptGoogleToken(env, existing.refresh_token_encrypted); await fetch('https://oauth2.googleapis.com/revoke', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ token: refreshToken }), signal: AbortSignal.timeout(8000) }); } catch {} }
    await DB.batch([DB.prepare('DELETE FROM google_calendar_connections WHERE user_id = ?').bind(user.id), DB.prepare('DELETE FROM google_calendar_events WHERE user_id = ?').bind(user.id), DB.prepare('DELETE FROM google_calendar_oauth_states WHERE user_id = ?').bind(user.id)]);
    return json({ ok: true });
  }

  if (route === '/api/dashboard' && method === 'GET') { const tasks=visibleTasks(data,user),cases=visibleCases(data,user),appointments=user.role==='gestor'?data.appointments:data.appointments.filter(x=>x.responsibleId===user.id),today=new Date().toISOString().slice(0,10);return json({clients:data.clients.length,cases:cases.filter(c=>c.status!=='Arquivado').length,openTasks:tasks.filter(t=>t.status!=='Concluídas').length,deadlinesToday:cases.filter(c=>c.deadline===today&&c.deadlineStatus!=='Cumprido').length+tasks.filter(t=>t.dueDate===today&&t.status!=='Concluídas').length,appointmentsToday:appointments.filter(x=>x.date===today).length,tasks:tasks.sort((x,y)=>(x.dueDate||'9999').localeCompare(y.dueDate||'9999')).slice(0,8)}); }
  if (route === '/api/clients' && method === 'GET') { const allowed=visibleClientIds(data,user),context=new Set([...visibleCases(data,user).map(item=>item.clientId),...visibleTasks(data,user).map(item=>item.clientId)].filter(Boolean));const clients=data.clients.filter(client=>allowed.has(client.id)).sort((a,b)=>a.name.localeCompare(b.name,'pt-BR'));return json({clients:clients.map(client=>user.role==='gestor'||(user.role==='advogado'&&context.has(client.id))?client:{...client,notes:''})}); }
  if (route === '/api/clients' && method === 'POST') { if(user.role==='estagiario')return fail('Estagiarios nao podem cadastrar clientes.',403);const b=await reqBody(), name=clean(b.name,140), mail=email(b.email); if(name.length<2)return fail('Informe o nome do cliente.');if(mail&&!validEmail(mail))return fail('Confira o e-mail informado.');const record={id:id(),name,phone:clean(b.phone,40),email:mail,notes:clean(b.notes,1000),createdAt:new Date().toISOString()};data.clients.push(record);await saveState(DB,state);return json({client:record},201); }
  if (route === '/api/team-options' && method === 'GET') { const users = data.users.filter(u => u.active && (user.role === 'gestor' || user.role === 'advogado' || u.id === user.id)); return json({ users: users.map(({id,name,role,active}) => ({id,name,role:normalizedRole(role),active})) }); }
  if (route === '/api/cases' && method === 'GET') return json({ cases: visibleCases(data,user).slice().sort((a,b)=>b.createdAt.localeCompare(a.createdAt)).map(payloadForCase) });
  if (route === '/api/cases' && method === 'POST') { if (user.role === 'estagiario') return fail('Estagiarios colaboram nas tarefas, mas o cadastro de processos fica com a gestora ou o advogado.',403); const b=await reqBody(),title=clean(b.title,180); if(title.length<3)return fail('Informe o nome ou assunto do processo.'); if(!data.clients.some(c=>c.id===b.clientId))return fail('Selecione um cliente cadastrado.'); if(b.deadline&&!validDate(b.deadline))return fail('Informe uma data valida.'); if(b.deadlineTime&&!/^[0-2]\d:[0-5]\d$/.test(b.deadlineTime))return fail('Informe um horario valido.'); const requested=activeUser(data,b.responsibleId)||(user.role==='advogado'?user:null); const responsible=user.role==='advogado'?user:requested; if(!responsible||responsible.role!=='advogado')return fail('O responsavel pelo prazo processual deve ser um advogado ativo.'); const record={id:id(),title,number:clean(b.number,80),clientId:b.clientId,area:AREAS.includes(b.area)?b.area:'Outros',court:clean(b.court,100),system:['eproc','Projudi','PJe','e-SAJ/SAJ','EJUD','Outro'].includes(b.system)?b.system:'Outro',instance:['1º grau','2º grau','Tribunal superior','Outro'].includes(b.instance)?b.instance:'1º grau',movements:[],status:clean(b.status,50)||'Em andamento',deadline:b.deadline||'',deadlineTime:b.deadlineTime||'',deadlineStatus:b.deadline?'Pendente':'',deadlineSource:'Cadastro manual',responsibleId:responsible.id,transferHistory:[],createdAt:new Date().toISOString()}; data.cases.push(record); await saveState(DB,state); return json({case:payloadForCase(record)},201); }
  const caseMatch=route.match(/^\/api\/cases\/([\w-]+)$/); if(caseMatch&&method==='PATCH'){const c=data.cases.find(x=>x.id===caseMatch[1]);if(!c)return fail('Process not found.',404);if(!(user.role==='gestor'||(user.role==='advogado'&&c.responsibleId===user.id)))return fail('Only the manager or responsible lawyer can change this deadline.',403);const b=await reqBody();if(Object.hasOwn(b,'deadline')){if(b.deadline&&!validDate(b.deadline))return fail('Enter a valid date.');c.deadline=b.deadline||'';c.deadlineStatus=c.deadline?'Pendente':'';}if(Object.hasOwn(b,'deadlineTime')){if(b.deadlineTime&&!/^[0-2]\d:[0-5]\d$/.test(b.deadlineTime))return fail('Enter a valid time.');c.deadlineTime=b.deadlineTime||'';}if(b.deadlineStatus){if(!['Pendente','Cumprido'].includes(b.deadlineStatus))return fail('Invalid deadline status.');c.deadlineStatus=b.deadlineStatus;}await saveState(DB,state);return json({case:payloadForCase(c)});}
  const movementRoute=route.match(/^\/api\/cases\/([\w-]+)\/movements$/);if(movementRoute){const c=data.cases.find(x=>x.id===movementRoute[1]);if(!c)return fail('Process not found.',404);if(!visibleCases(data,user).some(x=>x.id===c.id))return fail('Access denied.',403);c.movements=c.movements||[];if(method==='GET')return json({movements:c.movements.slice().sort((a,b)=>b.receivedAt.localeCompare(a.receivedAt))});if(method==='POST'){if(user.role==='estagiario')return fail('Somente gestora ou advogado podem registrar movimentacoes.',403);const b=await reqBody(),summary=clean(b.summary,1000),occurredAt=clean(b.occurredAt,40);if(summary.length<5)return fail('Descreva a movimentacao recebida.');if(occurredAt&&!/^\d{4}-\d{2}-\d{2}$/.test(occurredAt))return fail('Informe uma data valida.');const item={id:id(),summary,occurredAt:occurredAt||new Date().toISOString().slice(0,10),source:clean(b.source,100)||c.system||'Cadastro manual',sourceReference:clean(b.sourceReference,300),receivedAt:new Date().toISOString(),reviewStatus:'Pendente de conferencia',reviewedById:'',reviewedAt:'',reviewNote:'',recordedById:user.id};c.movements.push(item);await saveState(DB,state);return json({movement:item},201);}}
  const reviewRoute=route.match(/^\/api\/cases\/([\w-]+)\/movements\/([\w-]+)$/);if(reviewRoute&&method==='PATCH'){const c=data.cases.find(x=>x.id===reviewRoute[1]),m=c?.movements?.find(x=>x.id===reviewRoute[2]);if(!c||!m)return fail('Movement not found.',404);if(!(user.role==='gestor'||(user.role==='advogado'&&c.responsibleId===user.id)))return fail('Somente gestora ou advogado responsavel pode conferir.',403);const b=await reqBody(),decision=b.reviewStatus;if(!['Conferido','Divergencia'].includes(decision))return fail('Selecione Conferido ou Divergencia.');const note=clean(b.reviewNote,1000);if(decision==='Divergencia'&&note.length<5)return fail('Descreva a divergencia encontrada.');m.reviewStatus=decision;m.reviewedById=user.id;m.reviewedAt=new Date().toISOString();m.reviewNote=note;await saveState(DB,state);return json({movement:m});}
  const caseTransfer=route.match(/^\/api\/cases\/([\w-]+)\/transfer$/);if(caseTransfer&&method==='POST'){const c=data.cases.find(x=>x.id===caseTransfer[1]);if(!c)return fail('Case not found.',404);if(!canTransferCase(user,c))return fail('Only the manager or responsible lawyer can transfer this case.',403);const b=await reqBody(),target=activeUser(data,b.responsibleId),reason=clean(b.reason,500);if(!target||target.role!=='advogado')return fail('Choose an active lawyer to receive the case.');if(target.id===c.responsibleId)return fail('This case already belongs to that lawyer.');if(reason.length<3)return fail('Enter the transfer reason.');const previous=c.responsibleId;c.transferHistory=c.transferHistory||[];c.responsibleId=target.id;c.transferHistory.push({...recordTransfer(data,{entityType:'case',entityId:c.id,fromUserId:previous,toUserId:target.id,byUserId:user.id,reason}),transferTasks:b.transferTasks!==false});let movedTasks=0;if(b.transferTasks!==false){for(const t of data.tasks){if(t.caseId===c.id&&t.status!=='Concluídas'&&t.ownerId!==target.id){const from=t.ownerId;t.ownerId=target.id;t.assignmentHistory=t.assignmentHistory||[];t.assignmentHistory.push(recordTransfer(data,{entityType:'task',entityId:t.id,fromUserId:from,toUserId:target.id,byUserId:user.id,reason:'Case transfer: '+reason}));movedTasks++;}}}await saveState(DB,state);return json({ok:true,case:payloadForCase(c),movedTasks});}
  if(route==='/api/tasks'&&method==='GET')return json({tasks:visibleTasks(data,user).map(t=>({...taskForUi(data,t),assignmentHistory:historyForUi(data,t.assignmentHistory)})).sort((a,b)=>(a.dueDate||'9999').localeCompare(b.dueDate||'9999'))});
  if(route==='/api/tasks'&&method==='POST'){const b=await reqBody(),title=clean(b.title,180);if(title.length<3)return fail('Enter a task title.');if(b.caseId&&!data.cases.some(c=>c.id===b.caseId))return fail('Choose a valid case.');if(b.dueDate&&!validDate(b.dueDate))return fail('Enter a valid date.');if(b.dueTime&&!/^[0-2]\d:[0-5]\d$/.test(b.dueTime))return fail('Enter a valid time.');const requestedOwner=activeUser(data,b.ownerId)||user;const owner=requestedOwner.id;if(user.role==='estagiario'&&owner!==user.id)return fail('Interns can create tasks only for themselves.',403);if(user.role==='advogado'&&!['advogado','estagiario'].includes(requestedOwner.role))return fail('Lawyers can assign tasks to lawyers or interns.',403);const rec={id:id(),title,caseId:b.caseId||'',clientId:b.clientId||data.cases.find(c=>c.id===b.caseId)?.clientId||'',ownerId:owner,createdById:user.id,dueDate:b.dueDate||'',dueTime:b.dueTime||'',status:STATUSES.includes(b.status)?b.status:'Aguardando',priority:b.priority==='Alta'?'Alta':'Normal',assignmentHistory:[],createdAt:new Date().toISOString()};data.tasks.push(rec);await saveState(DB,state);return json({task:taskForUi(data,rec)},201);}
  const taskMatch=route.match(/^\/api\/tasks\/([\w-]+)$/);if(taskMatch&&method==='PATCH'){const t=data.tasks.find(x=>x.id===taskMatch[1]);if(!t)return fail('Task not found.',404);if(!canEditTask(data,user,t))return fail('You can update only your assigned tasks or tasks in your cases.',403);const b=await reqBody();if(b.status&&!STATUSES.includes(b.status))return fail('Invalid status.');if(b.status)t.status=b.status;if(b.priority)t.priority=b.priority==='Alta'?'Alta':'Normal';await saveState(DB,state);return json({task:taskForUi(data,t)});}
  const taskTransfer=route.match(/^\/api\/tasks\/([\w-]+)\/transfer$/);if(taskTransfer&&method==='POST'){const t=data.tasks.find(x=>x.id===taskTransfer[1]);if(!t)return fail('Task not found.',404);if(!(user.role==='gestor'||(user.role==='advogado'&&(t.ownerId===user.id||data.cases.some(c=>c.id===t.caseId&&c.responsibleId===user.id)))))return fail('Only the manager or responsible lawyer can transfer this task.',403);if(t.status==='Concluídas')return fail('Completed tasks cannot be transferred.');const b=await reqBody(),target=activeUser(data,b.ownerId),reason=clean(b.reason,500);if(!target||!['advogado','estagiario'].includes(target.role))return fail('Choose an active lawyer or intern to receive the task.');if(target.id===t.ownerId)return fail('This task already belongs to that person.');if(reason.length<3)return fail('Enter the transfer reason.');const from=t.ownerId;t.ownerId=target.id;t.assignmentHistory=t.assignmentHistory||[];t.assignmentHistory.push(recordTransfer(data,{entityType:'task',entityId:t.id,fromUserId:from,toUserId:target.id,byUserId:user.id,reason}));await saveState(DB,state);return json({task:taskForUi(data,t)});}
  if(route==='/api/appointments'&&method==='GET'){
    const appointments=user.role==='gestor'?data.appointments:data.appointments.filter(a=>a.responsibleId===user.id);
    const googleRows=await DB.prepare(user.role==='gestor'?'SELECT * FROM google_calendar_events WHERE status != ? ORDER BY start_value':'SELECT * FROM google_calendar_events WHERE user_id = ? AND status != ? ORDER BY start_value').bind(...(user.role==='gestor'?['cancelled']:[user.id,'cancelled'])).all();
    const combined=[...appointments.map(a=>({...a,clientName:data.clients.find(c=>c.id===a.clientId)?.name||'',caseTitle:data.cases.find(c=>c.id===a.caseId)?.title||'',responsibleName:data.users.find(u=>u.id===a.responsibleId)?.name||''})),...(googleRows.results||[]).map(row=>googleAppointment(row,data,user))];
    return json({appointments:combined.sort((a,b)=>(a.date+a.time).localeCompare(b.date+b.time))});
  }
  if(route==='/api/appointments'&&method==='POST'){
    const b=await reqBody(),title=clean(b.title,180);if(title.length<3)return fail('Informe o titulo do compromisso.');if(!validDate(b.date)||!b.date||!/^[0-2]\d:[0-5]\d$/.test(b.time||''))return fail('Informe data e horario validos.');if(b.clientId&&!data.clients.some(c=>c.id===b.clientId))return fail('Selecione um cliente valido.');if(b.caseId&&!data.cases.some(c=>c.id===b.caseId))return fail('Selecione um processo valido.');
    const responsible=activeUser(data,b.responsibleId)||user;if(user.role==='estagiario'&&responsible.id!==user.id)return fail('Estagiarios so podem agendar para si.',403);
    const rec={id:id(),title,date:b.date,time:b.time,duration:Math.min(480,Math.max(15,Number(b.duration)||30)),type:['Audiencia','Atendimento','Reuniao','Prazo interno'].includes(b.type)?b.type:'Atendimento',clientId:b.clientId||'',caseId:b.caseId||'',responsibleId:responsible.id,notes:clean(b.notes,500),createdAt:new Date().toISOString()};data.appointments.push(rec);let googleSync=null;
    if(googleConfigured(env)){try{googleSync=await writeAppointmentToGoogle(env,responsible.id,rec);}catch(error){googleSync={synced:false,error:clean(error.message,220)};}}
    await saveState(DB,state);return json({appointment:rec,googleSync},201);
  }
  const appointmentMatch=route.match(/^\/api\/appointments\/(.+)$/);
  if(appointmentMatch&&['PATCH','DELETE'].includes(method)){
    const appointmentId=decodeURIComponent(appointmentMatch[1]);
    if(appointmentId.startsWith('google-')){
      const eventId=appointmentId.slice(7),row=await DB.prepare('SELECT * FROM google_calendar_events WHERE user_id = ? AND event_id = ?').bind(user.id,eventId).first();
      if(!row&&user.role!=='gestor')return fail('Compromisso nao encontrado.',404);
      const ownerId=row?.user_id||user.id;if(user.role!=='gestor'&&ownerId!==user.id)return fail('Acesso negado.',403);
      const ownerConnection=await DB.prepare('SELECT * FROM google_calendar_connections WHERE user_id = ?').bind(ownerId).first();if(!ownerConnection)return fail('A conta Google responsavel nao esta conectada.',409);
      const accessToken=await googleAccessToken(env,ownerConnection);
      if(method==='DELETE'){const preservation=await activePreservation('appointment',appointmentId);if(preservation)return fail('Este compromisso esta sob preservacao e nao pode ser excluido. Consulte a gestao antes de prosseguir.',409);await googleApiRequest(accessToken,`/calendars/primary/events/${encodeURIComponent(eventId)}`,'DELETE');await DB.prepare('DELETE FROM google_calendar_events WHERE user_id = ? AND event_id = ?').bind(ownerId,eventId).run();return json({ok:true,googleSync:{synced:true}});}
      const b=await reqBody(),title=clean(b.title,180);if(title.length<3||!validDate(b.date)||!/^[0-2]\d:[0-5]\d$/.test(b.time||''))return fail('Confira titulo, data e horario.');
      const rec={id:appointmentId,title,date:b.date,time:b.time,duration:Math.min(480,Math.max(15,Number(b.duration)||30)),type:clean(b.type,60)||'Atendimento',notes:clean(b.notes,500)};
      const payload=googleEventFromAppointment(rec);await googleApiRequest(accessToken,`/calendars/primary/events/${encodeURIComponent(eventId)}`,'PUT',payload);
      const linked={...row,title,description:rec.notes,start_value:payload.start.dateTime,end_value:payload.end.dateTime,event_updated:new Date().toISOString()};
      await DB.prepare('UPDATE google_calendar_events SET title = ?, description = ?, start_value = ?, end_value = ?, event_updated = ? WHERE user_id = ? AND event_id = ?').bind(linked.title,linked.description,linked.start_value,linked.end_value,linked.event_updated,ownerId,eventId).run();return json({appointment:{...googleAppointment(linked,data,user),type:rec.type},googleSync:{synced:true}});
    }
    const appointment=data.appointments.find(item=>item.id===appointmentId);if(!appointment)return fail('Compromisso nao encontrado.',404);
    if(user.role!=='gestor'&&appointment.responsibleId!==user.id)return fail('Acesso negado.',403);
    if(method==='DELETE'){const preservation=await activePreservation('appointment',appointment.id);if(preservation)return fail('Este compromisso esta sob preservacao e nao pode ser excluido. Consulte a gestao antes de prosseguir.',409);if(appointment.googleEventId&&googleConfigured(env)){try{await writeAppointmentToGoogle(env,appointment.responsibleId,appointment,'DELETE');}catch(error){return fail(`Nao foi possivel excluir no Google Calendar: ${clean(error.message,180)}`,502);}}data.appointments=data.appointments.filter(item=>item.id!==appointment.id);await saveState(DB,state);return json({ok:true,googleSync:{synced:!!appointment.googleEventId&&googleConfigured(env)}});}
    const b=await reqBody(),title=clean(b.title,180);if(title.length<3||!validDate(b.date)||!/^[0-2]\d:[0-5]\d$/.test(b.time||''))return fail('Confira titulo, data e horario.');
    if(b.responsibleId&&b.responsibleId!==appointment.responsibleId)return fail('Para alterar o responsavel, crie um novo compromisso para a pessoa escolhida.');
    appointment.title=title;appointment.date=b.date;appointment.time=b.time;appointment.duration=Math.min(480,Math.max(15,Number(b.duration)||30));appointment.type=clean(b.type,60)||'Atendimento';appointment.notes=clean(b.notes,500);
    let googleSync={synced:false};if(googleConfigured(env)){try{googleSync=await writeAppointmentToGoogle(env,appointment.responsibleId,appointment,appointment.googleEventId?'PUT':'POST');}catch(error){googleSync={synced:false,error:clean(error.message,220)};}}await saveState(DB,state);return json({appointment,googleSync});
  }
  if(route==='/api/documents'&&method==='GET'){const allowedCases=new Set(visibleCases(data,user).map(item=>item.id));const documents=user.role==='gestor'?data.documents:data.documents.filter(item=>item.caseId&&allowedCases.has(item.caseId));return json({documents:documents.slice().sort((a,b)=>b.date.localeCompare(a.date)).map(payloadForDoc)});}
  if(route==='/api/documents'&&method==='POST'){const b=await reqBody(),title=clean(b.title,180);if(title.length<2)return fail('Informe o nome do documento.');if(!validDate(b.date)||!b.date)return fail('Informe a data do documento.');if(b.clientId&&!data.clients.some(c=>c.id===b.clientId))return fail('Selecione um cliente válido.');if(b.caseId&&!data.cases.some(c=>c.id===b.caseId))return fail('Selecione um processo válido.');const rec={id:id(),title,kind:clean(b.kind,60)||'Outro',date:b.date,clientId:b.clientId||'',caseId:b.caseId||'',reference:clean(b.reference,500),createdAt:new Date().toISOString()};data.documents.push(rec);await saveState(DB,state);return json({document:rec},201);}
  if(route==='/api/finance'&&method==='GET'){if(!managerOnly(user))return fail('O financeiro está disponível apenas para o perfil gestor.',403);const tx=data.transactions.slice().sort((a,b)=>b.date.localeCompare(a.date));const income=tx.filter(x=>x.type==='Receita').reduce((s,x)=>s+x.amountCents,0),expenses=tx.filter(x=>x.type==='Despesa').reduce((s,x)=>s+x.amountCents,0);return json({transactions:tx.map(x=>({...x,clientName:data.clients.find(c=>c.id===x.clientId)?.name||'',caseTitle:data.cases.find(c=>c.id===x.caseId)?.title||''})),income,expenses,balance:income-expenses});}
  if(route==='/api/finance'&&method==='POST'){if(!managerOnly(user))return fail('Apenas uma pessoa gestora pode fazer isso.',403);const b=await reqBody(),description=clean(b.description,180),amount=Number(b.amount);if(description.length<2)return fail('Informe a descrição do lançamento.');if(!['Receita','Despesa'].includes(b.type))return fail('Selecione receita ou despesa.');if(!Number.isFinite(amount)||amount<=0||amount>100000000)return fail('Informe um valor maior que zero.');if(!validDate(b.date)||!b.date)return fail('Informe uma data válida.');if(b.clientId&&!data.clients.some(c=>c.id===b.clientId))return fail('Selecione um cliente válido.');if(b.caseId&&!data.cases.some(c=>c.id===b.caseId))return fail('Selecione um processo válido.');const rec={id:id(),description,type:b.type,category:clean(b.category,80)||'Geral',amountCents:Math.round(amount*100),date:b.date,clientId:b.clientId||'',caseId:b.caseId||'',createdBy:user.id,createdAt:new Date().toISOString()};data.transactions.push(rec);await saveState(DB,state);return json({transaction:rec},201);}
  if(route==='/api/reports'&&method==='GET'){if(!managerOnly(user))return fail('Relatórios estão disponíveis apenas para o perfil gestor.',403);const casesByArea={},tasksByStatus={};for(const c of data.cases)casesByArea[c.area]=(casesByArea[c.area]||0)+1;for(const t of data.tasks)tasksByStatus[t.status]=(tasksByStatus[t.status]||0)+1;const income=data.transactions.filter(x=>x.type==='Receita').reduce((s,x)=>s+x.amountCents,0),expenses=data.transactions.filter(x=>x.type==='Despesa').reduce((s,x)=>s+x.amountCents,0);return json({casesByArea,tasksByStatus,clients:data.clients.length,cases:data.cases.length,appointments:data.appointments.length,documentRecords:data.documents.length,income,expenses,balance:income-expenses});}
  if(route==='/api/users'&&method==='GET'){if(!managerOnly(user))return fail('Apenas uma pessoa gestora pode fazer isso.',403);return json({users:data.users.map(publicUser)});}
  if(route==='/api/users'&&method==='POST'){if(!managerOnly(user))return fail('Apenas uma pessoa gestora pode fazer isso.',403);const b=await reqBody(),name=clean(b.name,140),mail=email(b.email),password=String(b.tempPassword||'');if(name.length<2)return fail('Informe o nome da pessoa da equipe.');if(!validEmail(mail))return fail('Informe um e-mail válido.');if(data.users.some(u=>u.email===mail))return fail('Já existe uma conta com esse e-mail.',409);if(password.length<12)return fail('A senha temporária deve ter pelo menos 12 caracteres.');const u={id:id(),name,email:mail,role:roleLabel.includes(b.role)?b.role:'estagiario',active:true,mustChangePassword:true,...await passwordHash(password),createdAt:new Date().toISOString()};data.users.push(u);await saveState(DB,state);return json({user:publicUser(u)},201);}
  const bulk=route.match(/^\/api\/users\/([\w-]+)\/transfer-work$/);if(bulk&&method==='POST'){if(!managerOnly(user))return fail('Apenas uma pessoa gestora pode fazer isso.',403);const source=data.users.find(u=>u.id===bulk[1]);if(!source)return fail('Conta de origem não encontrada.',404);const b=await reqBody(),target=activeUser(data,b.targetUserId),moveCases=b.transferCases===true,moveTasks=b.transferTasks===true,deactivate=b.deactivateSource===true,reason=clean(b.reason,500);if(!target||target.id===source.id)return fail('Selecione uma conta de destino ativa diferente.');if(!moveCases&&!moveTasks)return fail('Marque os processos e/ou as tarefas que deseja transferir.');if(reason.length<3)return fail('Informe o motivo da transferência.');if(moveCases&&target.role!=='advogado')return fail('Processos devem ser encaminhados a um advogado.');if(deactivate&&(source.id===user.id||(source.role==='gestor'&&data.users.filter(u=>u.active&&u.role==='gestor').length<=1)))return fail('Não é possível desativar essa conta sem manter outro gestor ativo.');let movedCases=0,movedTasks=0;if(moveCases)for(const c of data.cases)if(c.responsibleId===source.id&&c.status!=='Arquivado'){c.responsibleId=target.id;c.transferHistory=c.transferHistory||[];c.transferHistory.push(recordTransfer(data,{entityType:'case',entityId:c.id,fromUserId:source.id,toUserId:target.id,byUserId:user.id,reason}));movedCases++;}if(moveTasks)for(const t of data.tasks)if(t.ownerId===source.id&&t.status!=='Concluídas'){t.ownerId=target.id;t.assignmentHistory=t.assignmentHistory||[];t.assignmentHistory.push(recordTransfer(data,{entityType:'task',entityId:t.id,fromUserId:source.id,toUserId:target.id,byUserId:user.id,reason}));movedTasks++;}if(deactivate){if(data.cases.some(c=>c.responsibleId===source.id&&c.status!=='Arquivado')||data.tasks.some(t=>t.ownerId===source.id&&t.status!=='Concluídas'))return fail('Ainda há trabalho aberto com essa pessoa. Transfira as pendências restantes antes de desativar.');source.active=false;}await saveState(DB,state);return json({ok:true,movedCases,movedTasks,deactivated:!source.active});}
  const userMatch=route.match(/^\/api\/users\/([\w-]+)$/);if(userMatch&&method==='PATCH'){if(!managerOnly(user))return fail('Apenas uma pessoa gestora pode fazer isso.',403);const b=await reqBody(),u=data.users.find(x=>x.id===userMatch[1]);if(!u)return fail('Conta não encontrada.',404);if(u.id===user.id&&b.active===false)return fail('Você não pode desativar sua própria conta.');if(b.active===false){if(data.cases.some(c=>c.responsibleId===u.id&&c.status!=='Arquivado')||data.tasks.some(t=>t.ownerId===u.id&&t.status!=='Concluídas'))return fail('Transfira processos e tarefas pendentes antes de desativar esta conta.');if(u.role==='gestor'&&data.users.filter(x=>x.active&&x.role==='gestor').length<=1)return fail('O escritório precisa manter ao menos uma conta gestora ativa.');}if(typeof b.active==='boolean')u.active=b.active;await saveState(DB,state);return json({user:publicUser(u)});}
  return fail('Recurso não encontrado.',404);
}

async function sha256(value) { return hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value))); }
export async function auditEventHashMatches(row) {
  const current={id:row.id,actor_user_id:row.actor_user_id||null,action:row.action,resource:row.resource,entity_id:row.entity_id||null,description:row.description||'',occurred_at:row.occurred_at,source_ip:row.source_ip||'',user_agent:row.user_agent||'',outcome:Number(row.outcome)||0};
  if(await sha256(JSON.stringify(current))===row.event_hash)return true;
  const legacy={id:current.id,actor_user_id:current.actor_user_id,action:current.action,resource:current.resource,entity_id:current.entity_id,occurred_at:current.occurred_at,source_ip:current.source_ip,user_agent:current.user_agent,outcome:current.outcome};
  return await sha256(JSON.stringify(legacy))===row.event_hash;
}
async function recordAuditEvent(DB, event) {
  const row={id:id(),actor_user_id:event.actorUserId||null,action:event.action,resource:event.resource,entity_id:event.entityId||null,description:clean(event.description,1200),occurred_at:new Date().toISOString(),source_ip:clean(event.ip,80),user_agent:clean(event.userAgent,300),outcome:Number(event.outcome)||0};
  row.event_hash=await sha256(JSON.stringify(row));
  await DB.prepare('INSERT INTO audit_logs (id,actor_user_id,action,resource,entity_id,description,occurred_at,source_ip,user_agent,outcome,event_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?)').bind(row.id,row.actor_user_id,row.action,row.resource,row.entity_id,row.description,row.occurred_at,row.source_ip,row.user_agent,row.outcome,row.event_hash).run();
}
function auditAction(method, path) {
  if(path.startsWith('/api/privacy/export/'))return 'EXPORT';if(path==='/api/login')return 'LOGIN';if(path==='/api/login/mfa')return 'LOGIN_MFA';if(path==='/api/logout')return 'LOGOUT';if(path==='/api/password')return 'UPDATE';if(path.endsWith('/sync'))return 'SYNC';if(path.includes('/transfer'))return 'TRANSFER';if(path.includes('/sessions/revoke'))return 'REVOKE';if(path.endsWith('/connect'))return 'CONNECT';
  return ({GET:'READ',POST:'CREATE',PUT:'UPDATE',PATCH:'UPDATE',DELETE:'DELETE'})[method]||'REQUEST';
}
function auditTypeLabel(resource){const p=String(resource||'');if(p.includes('login'))return 'acesso';if(p.includes('privacy'))return 'solicitacao de titular';if(p.includes('appointments'))return 'compromisso';if(p.includes('tasks'))return 'tarefa';if(p.includes('cases')&&p.includes('movements'))return 'movimentacao do processo';if(p.includes('cases'))return 'processo ou prazo';if(p.includes('clients'))return 'cliente';if(p.includes('documents'))return 'documento';if(p.includes('finance'))return 'lancamento financeiro';if(p.includes('users'))return 'conta da equipe';if(p.includes('sessions'))return 'sessao';if(p.includes('datajud'))return 'consulta processual';if(p.includes('google'))return 'Google Calendar';if(p.includes('audit'))return 'auditoria';if(p.includes('dashboard'))return 'Meu dia';if(p.includes('reports'))return 'relatorio';return 'sistema';}
function auditRecordLabel(action,resource){const p=String(resource||'');if(action==='EXPORT')return 'Exportacao de dados preparada';if(action==='LOGIN')return 'Acesso ao sistema';if(action==='LOGIN_MFA')return 'Verificacao de acesso';if(action==='LOGOUT')return 'Saida do sistema';if(action==='GOOGLE_OAUTH_CALLBACK'||action==='CONNECT')return 'Conexao com Google Calendar';if(action==='SYNC')return 'Sincronizacao de dados';if(action==='REVOKE')return 'Sessoes encerradas';if(p.includes('/cases/')&&p.includes('/movements'))return action==='READ'?'Consulta de movimentacoes':'Movimentacao registrada';if(p.includes('/cases/')&&action==='UPDATE')return 'Prazo processual alterado';if(p.includes('/cases')&&action==='CREATE')return 'Processo cadastrado';if(p.includes('/tasks/')&&action==='TRANSFER')return 'Tarefa transferida';if(p.includes('/tasks')&&action==='CREATE')return 'Tarefa criada';if(p.includes('/tasks')&&action==='UPDATE')return 'Tarefa atualizada';if(p.includes('/tasks')&&action==='DELETE')return 'Tarefa excluida';if(p.includes('/appointments')&&action==='CREATE')return 'Compromisso agendado';if(p.includes('/appointments')&&action==='UPDATE')return 'Compromisso alterado';if(p.includes('/appointments')&&action==='DELETE')return 'Compromisso excluido';if(p.includes('/clients')&&action==='CREATE')return 'Cliente cadastrado';if(p.includes('/documents')&&action==='CREATE')return 'Documento registrado';if(p.includes('/finance')&&action==='CREATE')return 'Lancamento financeiro registrado';if(p.includes('/users')&&action==='CREATE')return 'Conta da equipe criada';if(action==='TRANSFER')return 'Registro transferido';if(action==='READ')return 'Consulta de '+auditTypeLabel(p);if(action==='CREATE')return 'Novo registro de '+auditTypeLabel(p);if(action==='UPDATE')return 'Registro alterado';if(action==='DELETE')return 'Registro excluido';return 'Atividade no sistema';}
function auditDescriptionText(action,resource,outcome,detail){if(detail)return detail;const t=auditTypeLabel(resource);if(action==='EXPORT')return 'Arquivo preparado para revisao interna antes de qualquer entrega.';if(action==='LOGIN')return outcome<400?'Acesso realizado com sucesso.':'Tentativa de acesso nao concluida.';if(action==='LOGIN_MFA')return outcome<400?'Verificacao adicional concluida.':'Verificacao adicional nao concluida.';if(action==='LOGOUT')return 'A pessoa encerrou a sessao.';if(action==='SYNC')return outcome<400?'Os dados foram sincronizados.':'A sincronizacao nao foi concluida.';if(action==='TRANSFER')return 'O item foi transferido para outra pessoa da equipe.';if(action==='REVOKE')return 'Outras sessoes foram encerradas.';if(action==='CONNECT')return outcome<400?'A conexao foi iniciada.':'A conexao nao foi concluida.';if(action==='READ')return 'A pessoa consultou a area de '+t+'.';if(action==='CREATE')return outcome<400?'Um novo registro de '+t+' foi criado.':'Nao foi possivel criar o registro de '+t+'.';if(action==='UPDATE')return outcome<400?'As informacoes de '+t+' foram atualizadas.':'Nao foi possivel atualizar as informacoes de '+t+'.';if(action==='DELETE')return outcome<400?'O registro de '+t+' foi excluido.':'Nao foi possivel excluir o registro de '+t+'.';return outcome<400?'Acao concluida.':'Acao nao concluida.';}
function auditEntityDetails(path,action,beforeState,result){
 const data=beforeState?.data||beforeState;const entityId=String(path||'').match(/[0-9a-f]{8}-[0-9a-f-]{27,}/i)?.[0]||'';const p=String(path||'');
 let record=result?.task||result?.case||result?.appointment||result?.client||result?.document||result?.transaction||result?.movement||result?.request||result?.user||null;let old=null;
 if(data&&entityId)old=data.tasks?.find(x=>x.id===entityId)||data.cases?.find(x=>x.id===entityId)||data.appointments?.find(x=>x.id===entityId)||data.clients?.find(x=>x.id===entityId)||data.documents?.find(x=>x.id===entityId)||data.transactions?.find(x=>x.id===entityId)||null;
 record=record||old;if(!record)return {entityId,description:''};const idValue=record.id||entityId;let description='';
 if(p.includes('/privacy/export/'))description='Arquivo de dados de '+clean(record.name,140)+' preparado para revisao interna.';else if(p.includes('/privacy'))description='Solicitacao de titular registrada ou atualizada para acompanhamento.';
 else if(p.includes('appointments')){const date=record.date?new Date(record.date+'T00:00:00').toLocaleDateString('pt-BR'):'';const owner=record.responsibleName||data?.users?.find(x=>x.id===record.responsibleId)?.name;description='Compromisso "'+clean(record.title,150)+'"'+(date?' em '+date:'')+(record.time?' as '+record.time:'')+(owner?'; responsavel: '+clean(owner,100):'')+'.';}
 else if(p.includes('tasks')){const owner=record.ownerName||data?.users?.find(x=>x.id===record.ownerId)?.name;if(action==='UPDATE'&&old&&old.status!==record.status)description='Tarefa "'+clean(record.title,150)+'": situacao alterada de '+clean(old.status,40)+' para '+clean(record.status,40)+'.';else if(action==='TRANSFER'&&old&&old.ownerId!==record.ownerId){const from=data?.users?.find(x=>x.id===old.ownerId)?.name;description='Tarefa "'+clean(record.title,150)+'" transferida'+(from?' de '+clean(from,100):'')+(owner?' para '+clean(owner,100):'')+'.';}else description='Tarefa "'+clean(record.title,150)+'"'+(owner?'; atribuida a '+clean(owner,100):'')+(record.dueDate?'; prazo '+record.dueDate:'')+(record.dueTime?' as '+record.dueTime:'')+'.';}
 else if(p.includes('cases')){if(p.endsWith('/movements')&&record.summary)description='Movimentacao registrada: '+clean(record.summary,240)+'.';else if(action==='UPDATE'&&old&&old.deadline!==record.deadline)description='Prazo do processo '+(record.number?clean(record.number,50)+' ':'')+clean(record.title,140)+' alterado de '+(old.deadline||'sem data')+' para '+(record.deadline||'sem data')+'.';else if(action==='TRANSFER'&&old&&old.responsibleId!==record.responsibleId)description='Responsavel pelo processo '+(record.number?clean(record.number,50)+' ':'')+clean(record.title,140)+' alterado de '+(data?.users?.find(x=>x.id===old.responsibleId)?.name||'')+' para '+(record.responsibleName||'').trim()+'.';else description='Processo '+(record.number?clean(record.number,50)+' — ':'')+clean(record.title,160)+'.';}
 else if(p.includes('clients'))description='Cliente "'+clean(record.name,160)+'".';
 else if(p.includes('documents'))description='Documento "'+clean(record.title,160)+'"'+(record.date?'; data '+record.date:'')+'.';
 else if(p.includes('finance'))description='Lancamento "'+clean(record.description,160)+'".';
 else if(p.includes('users'))description='Conta da equipe de '+clean(record.name,140)+'.';
 if(action==='DELETE'&&description)description=description.replace(/\.$/,'')+' foi excluido.';return {entityId:idValue,description};
}
function auditResource(path) { return path.replace(/\/[0-9a-f]{8}-[0-9a-f-]{27,}/gi,'/:id').replace(/\/google-[^/]+/g,'/:external-event').slice(0,180); }
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === '/api/integrations/google/callback' && request.method === 'GET') {
      let actorUserId=null;try{const stateValue=url.searchParams.get('state');if(stateValue){const oauthState=await env.DB.prepare('SELECT user_id FROM google_calendar_oauth_states WHERE state_hash = ?').bind(await sha256(stateValue)).first();actorUserId=oauthState?.user_id||null;}}catch{}
      const callbackResponse=await handleGoogleCallback(request,env);try{await recordAuditEvent(env.DB,{actorUserId,action:'GOOGLE_OAUTH_CALLBACK',resource:'/api/integrations/google/callback',description:callbackResponse.status<400?'Conexao com Google Calendar concluida.':'Conexao com Google Calendar nao concluida.',ip:request.headers.get('CF-Connecting-IP'),userAgent:request.headers.get('User-Agent'),outcome:callbackResponse.status});}catch(error){console.error('Audit event could not be persisted',{path:url.pathname,message:error instanceof Error?error.message:String(error)});}return callbackResponse;
    }
    if (!url.pathname.startsWith('/api/')) { const asset = await env.ASSETS.fetch(request); const headers = new Headers(asset.headers); headers.set('X-Content-Type-Options', 'nosniff'); headers.set('Referrer-Policy', 'no-referrer'); headers.set('X-Frame-Options', 'DENY'); headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()'); headers.set('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"); return new Response(asset.body, { status: asset.status, statusText: asset.statusText, headers }); }
    try {
      let actorUserId=null,beforeState=null;
      try { const sessionToken=parseCookies(request.headers.get('cookie')||'').vertice_session;if(sessionToken){const current=await env.DB.prepare('SELECT user_id FROM sessions WHERE token_hash = ? AND expires_at > ?').bind(await sha256(sessionToken),Date.now()).first();actorUserId=current?.user_id||null;} } catch {}
      if(actorUserId&&((['POST','PUT','PATCH','DELETE'].includes(request.method)&&(/^\/api\/(tasks|cases|clients|appointments|documents|finance|users)(\/|$)/.test(url.pathname)||url.pathname.startsWith('/api/privacy/'))))){try{beforeState=await loadState(env.DB);}catch{}}
      const response=await handleApi(request, env);
      try {
        let resultBody=null;if(request.method!=='GET')resultBody=await response.clone().json().catch(()=>null);else if(url.pathname.startsWith('/api/privacy/export/'))resultBody=await response.clone().json().catch(()=>null);
        if(!actorUserId&&response.status<400&&['/api/login','/api/login/mfa','/api/setup'].includes(url.pathname))actorUserId=resultBody?.user?.id||null;
        const action=auditAction(request.method,url.pathname),resource=auditResource(url.pathname),detail=auditEntityDetails(url.pathname,action,beforeState,resultBody);
        await recordAuditEvent(env.DB,{actorUserId,action,resource,entityId:detail.entityId||resultBody?.client?.id||resultBody?.task?.id||resultBody?.case?.id||url.pathname.match(/[0-9a-f]{8}-[0-9a-f-]{27,}/i)?.[0]||'',description:auditDescriptionText(action,resource,response.status,response.status<400?detail.description:''),ip:request.headers.get('CF-Connecting-IP'),userAgent:request.headers.get('User-Agent'),outcome:response.status});
      } catch(error) { console.error('Audit event could not be persisted', { path:url.pathname, message:error instanceof Error?error.message:String(error) }); }
      return response;
    } catch (error) {
      const internalMessage=error instanceof Error?error.message:String(error);
      if(url.pathname==='/api/privacy/retention'&&/no such table: (privacy_retention_policies|preservation_holds)/i.test(internalMessage))return fail('A migração 0008 de retenção ainda não foi aplicada ao D1 remoto. Execute npm run cf:d1:migrate:remote e aguarde o deploy antes de abrir esta seção.',503);
      if (!error?.status || error.status >= 500) console.error('Vértice API internal error', { path:url.pathname, message:error instanceof Error?error.message:String(error), stack:error instanceof Error?error.stack:undefined });
      return fail(error.status ? error.message : 'Ocorreu um erro interno. Tente novamente.', error.status || 500);
    }
  },
  async scheduled(controller, env, ctx) {
    ctx.waitUntil((async () => {
      if (env.DATAJUD_SYNC_ENABLED === 'true' && env.DATAJUD_API_KEY) {
        const state = await loadState(env.DB);
        await syncDataJud(env, state);
      }
      if (googleConfigured(env)) {
        const connections = await env.DB.prepare('SELECT user_id FROM google_calendar_connections').all();
        for (const item of connections.results || []) {
          const connection = await env.DB.prepare('SELECT * FROM google_calendar_connections WHERE user_id = ?').bind(item.user_id).first();
          if (!connection) continue;
          try { const state = await loadState(env.DB); await syncGoogleCalendar(env, state, item.user_id, connection); }
          catch (error) { await env.DB.prepare('UPDATE google_calendar_connections SET last_sync_error = ? WHERE user_id = ?').bind(clean(error.message, 300), item.user_id).run(); }
        }
      }
    })());
  }
};
