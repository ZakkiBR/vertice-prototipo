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
function normalizedRole(role) { return role === 'assistente' || role === 'controladoria' ? 'estagiario' : ['gestor','advogado','estagiario'].includes(role) ? role : 'estagiario'; }
function publicUser(u) { return { id: u.id, name: u.name, email: u.email, role: normalizedRole(u.role), active: u.active }; }
function parseCookies(header = '') { const out = {}; for (const item of header.split(';')) { const i = item.indexOf('='); if (i > 0) { try { out[item.slice(0, i).trim()] = decodeURIComponent(item.slice(i + 1).trim()); } catch {} } } return out; }
function cookie(value, maxAge) { return `vertice_session=${encodeURIComponent(value)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`; }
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
async function readBody(req) { return body(req); }
function activeUser(data, userId) { return data.users.find(u => u.id === userId && u.active); }
function recordTransfer(data, { entityType, entityId, fromUserId, toUserId, byUserId, reason }) { const entry = { id: id(), entityType, entityId, fromUserId, toUserId, byUserId, reason: clean(reason, 500), createdAt: new Date().toISOString() }; data.auditLog.push(entry); if (data.auditLog.length > 10000) data.auditLog.splice(0, data.auditLog.length - 10000); return entry; }
function historyForUi(data, items = []) { return items.map(item => ({ ...item, fromName: data.users.find(u => u.id === item.fromUserId)?.name || 'Conta desativada', toName: data.users.find(u => u.id === item.toUserId)?.name || 'Conta desativada', byName: data.users.find(u => u.id === item.byUserId)?.name || 'Equipe' })); }
function taskForUi(data, task) { return { ...task, clientName: data.clients.find(c => c.id === task.clientId)?.name || '', caseTitle: data.cases.find(c => c.id === task.caseId)?.title || '', ownerName: data.users.find(u => u.id === task.ownerId)?.name || '', createdByName: data.users.find(u => u.id === task.createdById)?.name || '' }; }
function fullTasks(data) { return data.tasks.map(t => taskForUi(data, t)); }
function canTransferCase(user, record) { return user.role === 'gestor' || (user.role === 'advogado' && record.responsibleId === user.id); }
function canEditTask(data, user, task) { return user.role === 'gestor' || task.ownerId === user.id || (user.role === 'advogado' && data.cases.some(c => c.id === task.caseId && c.responsibleId === user.id)); }
function visibleTasks(data, user) { if (user.role === 'gestor') return data.tasks; if (user.role === 'advogado') return data.tasks.filter(t => t.ownerId === user.id || data.cases.some(c => c.id === t.caseId && c.responsibleId === user.id)); return data.tasks.filter(t => t.ownerId === user.id); }
function visibleCases(data, user) { if (user.role === 'gestor') return data.cases; if (user.role === 'advogado') return data.cases.filter(c => c.responsibleId === user.id); return data.cases.filter(c => data.tasks.some(t => t.ownerId === user.id && t.caseId === c.id)).map(c => ({ ...c, deadline: '', deadlineTime: '', deadlineStatus: 'Indisponivel' })); }
const managerOnly = user => user.role === 'gestor';
const roleLabel = ['gestor', 'advogado', 'estagiario'];

async function handleApi(request, env) {
  const url = new URL(request.url), route = url.pathname, method = request.method;
  const DB = env.DB;
  const state = await loadState(DB), data = state.data;
  const cookieToken = parseCookies(request.headers.get('cookie') || '').vertice_session;
  let session = null, user = null;
  if (cookieToken) {
    session = await DB.prepare('SELECT token_hash, user_id, csrf_token, expires_at FROM sessions WHERE token_hash = ?').bind(await sha256(cookieToken)).first();
    if (session && session.expires_at > Date.now()) user = data.users.find(u => u.id === session.user_id && u.active) || null;
    if (!user && session) { await DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(session.token_hash).run(); session = null; }
  }
  const reqBody = async () => readBody(request);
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
    const t = token(), csrfToken = token(24); await DB.prepare('INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at, created_at) VALUES (?, ?, ?, ?, ?)').bind(await sha256(t), userNew.id, csrfToken, Date.now() + SESSION_TTL, new Date().toISOString()).run();
    return json({ user: publicUser(userNew), csrf: csrfToken, mustChangePassword: false }, 201, { 'Set-Cookie': cookie(t, SESSION_TTL / 1000) });
  }
  if (route === '/api/login' && method === 'POST') {
    if (request.headers.get('origin') && request.headers.get('origin') !== url.origin) return fail('Origem da solicitação não permitida.', 403);
    const b = await reqBody(), mail = email(b.email), ip = request.headers.get('CF-Connecting-IP') || 'unknown', key = await sha256(`${ip}:${mail}`);
    const attempts = await DB.prepare('SELECT attempts, blocked_until FROM login_attempts WHERE attempt_key = ?').bind(key).first();
    if (attempts?.blocked_until > Date.now()) return fail('Muitas tentativas. Aguarde alguns minutos e tente novamente.', 429);
    const found = data.users.find(u => u.email === mail && u.active); const valid = found && typeof b.password === 'string' && await checkPassword(b.password, found);
    if (!valid) { const n = (attempts?.attempts || 0) + 1, until = n >= 5 ? Date.now() + 10 * 60 * 1000 : 0; await DB.prepare('INSERT INTO login_attempts (attempt_key, attempts, blocked_until, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(attempt_key) DO UPDATE SET attempts=excluded.attempts, blocked_until=excluded.blocked_until, updated_at=excluded.updated_at').bind(key, until ? 0 : n, until, Date.now()).run(); return fail('E-mail ou senha não conferem.', 401); }
    await DB.prepare('DELETE FROM login_attempts WHERE attempt_key = ?').bind(key).run();
    const t = token(), csrfToken = token(24); await DB.prepare('INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at, created_at) VALUES (?, ?, ?, ?, ?)').bind(await sha256(t), found.id, csrfToken, Date.now() + SESSION_TTL, new Date().toISOString()).run();
    return json({ user: publicUser(found), csrf: csrfToken, mustChangePassword: found.mustChangePassword }, 200, { 'Set-Cookie': cookie(t, SESSION_TTL / 1000) });
  }
  if (route === '/api/session' && method === 'GET') return json(user ? { user: publicUser(user), csrf: session.csrf_token, mustChangePassword: user.mustChangePassword } : { user: null });
  if (!user) return fail('Entre novamente para continuar.', 401);
  if (method !== 'GET') { const denied = csrf(); if (denied) return denied; }
  if (route === '/api/logout' && method === 'POST') { await DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(session.token_hash).run(); return json({ ok: true }, 200, { 'Set-Cookie': cookie('', 0) }); }
  if (route === '/api/password' && method === 'POST') {
    const b = await reqBody(), password = String(b.newPassword || ''); if (password.length < 12 || password.length > 200) return fail('A nova senha deve ter pelo menos 12 caracteres.'); if (!equal(password, b.confirmPassword)) return fail('As senhas não são iguais.');
    Object.assign(user, await passwordHash(password), { mustChangePassword: false }); await saveState(DB, state); return json({ ok: true, user: publicUser(user) });
  }
  if (user.mustChangePassword) return fail('Troque a senha temporária antes de continuar.', 403);

  if (route === '/api/integrations/datajud' && method === 'GET') return json({ available: env.DATAJUD_SYNC_ENABLED === 'true' && !!env.DATAJUD_API_KEY, lastRun: data.integrationStatus?.datajud || null, note: 'A consulta importa movimentações para conferência. Ela não cadastra nem confirma prazos.' });
  if (route === '/api/integrations/datajud/sync' && method === 'POST') {
    if (!managerOnly(user)) return fail('Apenas uma pessoa gestora pode iniciar a sincronização.', 403);
    if (env.DATAJUD_SYNC_ENABLED !== 'true' || !env.DATAJUD_API_KEY) return fail('DataJud ainda não está habilitado. Configure a chave secreta e DATAJUD_SYNC_ENABLED no Cloudflare.', 503);
    const result = await syncDataJud(env, state);
    return json(result);
  }

  if (route === '/api/dashboard' && method === 'GET') { const tasks=visibleTasks(data,user),cases=visibleCases(data,user),appointments=user.role==='gestor'?data.appointments:data.appointments.filter(x=>x.responsibleId===user.id),today=new Date().toISOString().slice(0,10);return json({clients:data.clients.length,cases:cases.filter(c=>c.status!=='Arquivado').length,openTasks:tasks.filter(t=>t.status!=='Concluídas').length,deadlinesToday:cases.filter(c=>c.deadline===today&&c.deadlineStatus!=='Cumprido').length+tasks.filter(t=>t.dueDate===today&&t.status!=='Concluídas').length,appointmentsToday:appointments.filter(x=>x.date===today).length,tasks:tasks.sort((x,y)=>(x.dueDate||'9999').localeCompare(y.dueDate||'9999')).slice(0,8)}); }
  if (route === '/api/clients' && method === 'GET') return json({ clients: data.clients.slice().sort((a,b)=>a.name.localeCompare(b.name,'pt-BR')) });
  if (route === '/api/clients' && method === 'POST') { const b=await reqBody(), name=clean(b.name,140), mail=email(b.email); if(name.length<2)return fail('Informe o nome do cliente.');if(mail&&!validEmail(mail))return fail('Confira o e-mail informado.');const record={id:id(),name,phone:clean(b.phone,40),email:mail,notes:clean(b.notes,1000),createdAt:new Date().toISOString()};data.clients.push(record);await saveState(DB,state);return json({client:record},201); }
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
  if(route==='/api/appointments'&&method==='GET'){const appointments=user.role==='gestor'?data.appointments:data.appointments.filter(a=>a.responsibleId===user.id);return json({appointments:appointments.slice().sort((a,b)=>(a.date+a.time).localeCompare(b.date+b.time)).map(a=>({...a,clientName:data.clients.find(c=>c.id===a.clientId)?.name||'',caseTitle:data.cases.find(c=>c.id===a.caseId)?.title||'',responsibleName:data.users.find(u=>u.id===a.responsibleId)?.name||''}))});}
  if(route==='/api/appointments'&&method==='POST'){const b=await reqBody(),title=clean(b.title,180);if(title.length<3)return fail('Enter the appointment title.');if(!validDate(b.date)||!b.date||!/^[0-2]\d:[0-5]\d$/.test(b.time||''))return fail('Enter a valid date and time.');if(b.clientId&&!data.clients.some(c=>c.id===b.clientId))return fail('Choose a valid client.');if(b.caseId&&!data.cases.some(c=>c.id===b.caseId))return fail('Choose a valid case.');const responsible=activeUser(data,b.responsibleId)||user;if(user.role==='estagiario'&&responsible.id!==user.id)return fail('Interns can schedule appointments only for themselves.',403);const rec={id:id(),title,date:b.date,time:b.time,duration:Math.min(480,Math.max(15,Number(b.duration)||30)),type:['Audiência','Atendimento','Reunião','Prazo interno'].includes(b.type)?b.type:'Atendimento',clientId:b.clientId||'',caseId:b.caseId||'',responsibleId:responsible.id,notes:clean(b.notes,500),createdAt:new Date().toISOString()};data.appointments.push(rec);await saveState(DB,state);return json({appointment:rec},201);}
  if(route==='/api/documents'&&method==='GET')return json({documents:data.documents.slice().sort((a,b)=>b.date.localeCompare(a.date)).map(payloadForDoc)});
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
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith('/api/')) { const asset = await env.ASSETS.fetch(request); const headers = new Headers(asset.headers); headers.set('X-Content-Type-Options', 'nosniff'); headers.set('Referrer-Policy', 'no-referrer'); headers.set('X-Frame-Options', 'DENY'); headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()'); headers.set('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"); return new Response(asset.body, { status: asset.status, statusText: asset.statusText, headers }); }
    try { return await handleApi(request, env); }
    catch (error) {
      if (!error?.status || error.status >= 500) {
        console.error('Vértice API internal error', {
          path: url.pathname,
          message: error instanceof Error ? error.message : String(error),
          stack: error instanceof Error ? error.stack : undefined
        });
      }
      return fail(error.status ? error.message : 'Ocorreu um erro interno. Tente novamente.', error.status || 500);
    }
  },
  async scheduled(controller, env, ctx) {
    if (env.DATAJUD_SYNC_ENABLED !== 'true' || !env.DATAJUD_API_KEY) return;
    ctx.waitUntil((async () => {
      const state = await loadState(env.DB);
      await syncDataJud(env, state);
    })());
  }
};
