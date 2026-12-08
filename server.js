'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { promisify } = require('node:util');

const scrypt = promisify(crypto.scrypt);
const ROOT = __dirname;
const PUBLIC = path.join(ROOT, 'public');
const DATA_DIR = path.join(ROOT, 'data');
const DATA_FILE = path.join(DATA_DIR, 'vertice-data.json');
const HOST = process.env.HOST || '127.0.0.1';
const PORT = Number(process.env.PORT || 4321);
const SESSION_TTL = 8 * 60 * 60 * 1000;
const BODY_LIMIT = 128 * 1024;
const sessions = new Map();
const loginAttempts = new Map();
let db = { users: [], clients: [], cases: [], tasks: [], appointments: [], documents: [], transactions: [], auditLog: [] };
let writeQueue = Promise.resolve();

const mime = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.svg': 'image/svg+xml' };
const statuses = ['Aguardando', 'Para hoje', 'Em andamento', 'Concluídas'];
const areas = ['Cível', 'Trabalhista', 'Família', 'Previdenciário', 'Empresarial', 'Consumidor', 'Outros'];

function id() { return crypto.randomUUID(); }
function randomToken(bytes = 32) { return crypto.randomBytes(bytes).toString('base64url'); }
function passwordHash(password, salt = crypto.randomBytes(16).toString('hex')) {
  return scrypt(password, salt, 64).then(key => ({ salt, hash: key.toString('hex') }));
}
function safeEqual(a, b) {
  const aa = Buffer.from(String(a)); const bb = Buffer.from(String(b));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}
function clean(value, max = 400) { return String(value ?? '').trim().slice(0, max); }
function email(value) { return clean(value, 180).toLowerCase(); }
function validEmail(value) { return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value); }
function publicUser(user) { return { id: user.id, name: user.name, email: user.email, role: user.role, active: user.active }; }
function send(res, status, data, extraHeaders = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...extraHeaders });
  res.end(JSON.stringify(data));
}
function fail(res, status, message) { send(res, status, { error: message }); }
function parseCookies(header = '') {
  const out = {};
  for (const item of header.split(';')) { const i = item.indexOf('='); if (i > 0) out[item.slice(0, i).trim()] = decodeURIComponent(item.slice(i + 1).trim()); }
  return out;
}
async function readBody(req) {
  let text = ''; let size = 0;
  for await (const chunk of req) { size += chunk.length; if (size > BODY_LIMIT) throw Object.assign(new Error('A solicitação ficou muito grande.'), { status: 413 }); text += chunk.toString('utf8'); }
  if (!text) return {};
  try { return JSON.parse(text); } catch { throw Object.assign(new Error('Não foi possível ler os dados enviados.'), { status: 400 }); }
}
async function saveDb() {
  writeQueue = writeQueue.then(async () => {
    const temp = `${DATA_FILE}.tmp`;
    await fs.promises.writeFile(temp, JSON.stringify(db, null, 2), { mode: 0o600 });
    await fs.promises.rename(temp, DATA_FILE);
    try { await fs.promises.chmod(DATA_FILE, 0o600); } catch {}
  });
  return writeQueue;
}
async function initialize() {
  await fs.promises.mkdir(DATA_DIR, { recursive: true, mode: 0o700 });
  try {
    const parsed = JSON.parse(await fs.promises.readFile(DATA_FILE, 'utf8'));
    db = { users: [], clients: [], cases: [], tasks: [], appointments: [], documents: [], transactions: [], auditLog: [], ...parsed };
  } catch (error) {
    if (error.code !== 'ENOENT') throw new Error('O arquivo de dados não pôde ser lido. Preserve uma cópia antes de restaurar o sistema.');
    await saveDb();
  }
}
function lookupSession(req) {
  const token = parseCookies(req.headers.cookie).vertice_session;
  if (!token) return null;
  const session = sessions.get(token);
  if (!session || session.expiresAt < Date.now()) { sessions.delete(token); return null; }
  const user = db.users.find(item => item.id === session.userId && item.active);
  if (!user) { sessions.delete(token); return null; }
  session.expiresAt = Date.now() + SESSION_TTL;
  return { token, session, user };
}
function setSessionCookie(res, token) {
  res.setHeader('Set-Cookie', `vertice_session=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL / 1000}`);
}
function clearSessionCookie(res) { res.setHeader('Set-Cookie', 'vertice_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0'); }
function requireCsrf(req, res, auth) {
  if (!auth || !safeEqual(req.headers['x-csrf-token'] || '', auth.session.csrf)) { fail(res, 403, 'Sessão expirada ou solicitação inválida. Atualize a página e tente novamente.'); return false; }
  const origin = req.headers.origin;
  if (origin && origin !== `http://${HOST}:${PORT}` && origin !== `http://localhost:${PORT}`) { fail(res, 403, 'Origem da solicitação não permitida.'); return false; }
  return true;
}
function requireManager(res, auth) {
  if (auth.user.role !== 'gestor') { fail(res, 403, 'Apenas uma pessoa gestora pode fazer isso.'); return false; }
  return true;
}
function activeUser(userId) { return db.users.find(item => item.id === userId && item.active); }
function recordTransfer({ entityType, entityId, fromUserId, toUserId, byUserId, reason }) {
  const entry = { id: id(), entityType, entityId, fromUserId, toUserId, byUserId, reason: clean(reason, 500), createdAt: new Date().toISOString() };
  db.auditLog.push(entry);
  if (db.auditLog.length > 10000) db.auditLog.splice(0, db.auditLog.length - 10000);
  return entry;
}
function canTransferCase(auth, record) { return auth.user.role === 'gestor' || (auth.user.role === 'advogado' && record.responsibleId === auth.user.id); }
function canEditTask(auth, task) { return auth.user.role === 'gestor' || auth.user.role === 'controladoria' || task.ownerId === auth.user.id || (auth.user.role === 'advogado' && db.cases.some(c => c.id === task.caseId && c.responsibleId === auth.user.id)); }
function historyForUi(items = []) { return items.map(item => ({ ...item, fromName: db.users.find(u => u.id === item.fromUserId)?.name || 'Conta desativada', toName: db.users.find(u => u.id === item.toUserId)?.name || 'Conta desativada', byName: db.users.find(u => u.id === item.byUserId)?.name || 'Equipe' })); }
function fullTasks() {
  return db.tasks.map(task => ({ ...task, clientName: db.clients.find(c => c.id === task.clientId)?.name || '', caseTitle: db.cases.find(c => c.id === task.caseId)?.title || '', ownerName: db.users.find(u => u.id === task.ownerId)?.name || '' }));
}
function taskForUi(task) { return { ...task, clientName: db.clients.find(c => c.id === task.clientId)?.name || '', caseTitle: db.cases.find(c => c.id === task.caseId)?.title || '', ownerName: db.users.find(u => u.id === task.ownerId)?.name || '' }; }
function validDate(value) { return !value || /^\d{4}-\d{2}-\d{2}$/.test(value); }

async function handleApi(req, res, url) {
  const route = url.pathname;
  const auth = lookupSession(req);
  if (route === '/api/setup' && req.method === 'GET') return send(res, 200, { required: db.users.length === 0 });
  if (route === '/api/setup' && req.method === 'POST') {
    const allowedOrigins = [`http://${HOST}:${PORT}`, `http://localhost:${PORT}`];
    if (!allowedOrigins.includes(req.headers.origin) || ![`${HOST}:${PORT}`, `localhost:${PORT}`].includes(req.headers.host)) return fail(res, 403, 'A configuração inicial só pode ser feita neste computador.');
    if (db.users.length) return fail(res, 409, 'A conta inicial já foi criada. Use a recuperação de acesso se necessário.');
    const body = await readBody(req); const name = clean(body.name, 140); const mail = email(body.email); const password = String(body.password || '');
    if (name.length < 2) return fail(res, 400, 'Informe seu nome.');
    if (!validEmail(mail)) return fail(res, 400, 'Informe um e-mail válido para o acesso.');
    if (password.length < 12 || password.length > 200) return fail(res, 400, 'A senha precisa ter pelo menos 12 caracteres.');
    if (!safeEqual(password, body.confirmPassword)) return fail(res, 400, 'As senhas não são iguais.');
    const creds = await passwordHash(password); const user = { id: id(), name, email: mail, role: 'gestor', active: true, mustChangePassword: false, ...creds, createdAt: new Date().toISOString() };
    db.users.push(user); await saveDb();
    const token = randomToken(); const csrf = randomToken(24); sessions.set(token, { userId: user.id, csrf, expiresAt: Date.now() + SESSION_TTL }); setSessionCookie(res, token);
    return send(res, 201, { user: publicUser(user), csrf, mustChangePassword: false });
  }
  if (route === '/api/login' && req.method === 'POST') {
    const body = await readBody(req); const mail = email(body.email); const key = `${req.socket.remoteAddress || 'local'}:${mail}`;
    const attempts = loginAttempts.get(key) || { count: 0, until: 0 };
    if (attempts.until > Date.now()) return fail(res, 429, 'Muitas tentativas. Aguarde alguns minutos e tente novamente.');
    const user = db.users.find(item => item.email === mail && item.active);
    let valid = false;
    if (user && typeof body.password === 'string') { const derived = await scrypt(body.password, user.salt, 64); valid = safeEqual(derived, Buffer.from(user.hash, 'hex')); }
    if (!valid) {
      attempts.count += 1; if (attempts.count >= 5) { attempts.count = 0; attempts.until = Date.now() + 10 * 60 * 1000; }
      loginAttempts.set(key, attempts); return fail(res, 401, 'E-mail ou senha não conferem.');
    }
    loginAttempts.delete(key);
    const token = randomToken(); const csrf = randomToken(24);
    sessions.set(token, { userId: user.id, csrf, expiresAt: Date.now() + SESSION_TTL });
    setSessionCookie(res, token);
    return send(res, 200, { user: publicUser(user), csrf, mustChangePassword: user.mustChangePassword });
  }
  if (route === '/api/session' && req.method === 'GET') {
    if (!auth) return send(res, 200, { user: null });
    return send(res, 200, { user: publicUser(auth.user), csrf: auth.session.csrf, mustChangePassword: auth.user.mustChangePassword });
  }
  if (!auth) return fail(res, 401, 'Entre novamente para continuar.');
  if (req.method !== 'GET' && !requireCsrf(req, res, auth)) return;
  if (route === '/api/logout' && req.method === 'POST') { sessions.delete(auth.token); clearSessionCookie(res); return send(res, 200, { ok: true }); }
  if (route === '/api/password' && req.method === 'POST') {
    const body = await readBody(req); const newPassword = String(body.newPassword || '');
    if (newPassword.length < 12 || newPassword.length > 200) return fail(res, 400, 'A nova senha deve ter pelo menos 12 caracteres.');
    if (!safeEqual(body.newPassword, body.confirmPassword)) return fail(res, 400, 'As senhas não são iguais.');
    const creds = await passwordHash(newPassword); Object.assign(auth.user, creds, { mustChangePassword: false }); await saveDb();
    return send(res, 200, { ok: true, user: publicUser(auth.user) });
  }
  if (auth.user.mustChangePassword) return fail(res, 403, 'Troque a senha temporária antes de continuar.');
  if (route === '/api/dashboard' && req.method === 'GET') {
    const tasks = fullTasks(); const today = new Date().toISOString().slice(0, 10);
    return send(res, 200, { clients: db.clients.length, cases: db.cases.filter(c => c.status !== 'Arquivado').length, openTasks: db.tasks.filter(t => t.status !== 'Concluídas').length, deadlinesToday: db.tasks.filter(t => t.dueDate === today && t.status !== 'Concluídas').length, appointmentsToday: db.appointments.filter(a => a.date === today).length, tasks: tasks.sort((a,b) => (a.dueDate || '9999').localeCompare(b.dueDate || '9999')).slice(0, 8) });
  }
  if (route === '/api/clients' && req.method === 'GET') return send(res, 200, { clients: db.clients.slice().sort((a,b)=>a.name.localeCompare(b.name,'pt-BR')) });
  if (route === '/api/clients' && req.method === 'POST') {
    const body = await readBody(req); const name = clean(body.name, 140);
    if (name.length < 2) return fail(res, 400, 'Informe o nome do cliente.');
    const record = { id: id(), name, phone: clean(body.phone, 40), email: email(body.email), notes: clean(body.notes, 1000), createdAt: new Date().toISOString() };
    if (record.email && !validEmail(record.email)) return fail(res, 400, 'Confira o e-mail informado.');
    db.clients.push(record); await saveDb(); return send(res, 201, { client: record });
  }
  if (route === '/api/team-options' && req.method === 'GET') return send(res,200,{users:db.users.filter(u=>u.active).map(({id,name,role,active})=>({id,name,role,active}))});
  if (route === '/api/cases' && req.method === 'GET') return send(res, 200, { cases: db.cases.slice().sort((a,b)=>b.createdAt.localeCompare(a.createdAt)).map(c=>({...c,clientName:db.clients.find(x=>x.id===c.clientId)?.name||'',responsibleName:db.users.find(x=>x.id===c.responsibleId)?.name||'',transferHistory:historyForUi(c.transferHistory)})) });
  if (route === '/api/cases' && req.method === 'POST') {
    if(auth.user.role==='assistente')return fail(res,403,'Assistentes podem colaborar nas tarefas; o cadastro do processo fica com a gestora, o advogado ou a controladoria.');
    const body = await readBody(req); const title = clean(body.title, 180);
    if (title.length < 3) return fail(res, 400, 'Informe o nome ou assunto do processo.');
    if (!db.clients.some(c=>c.id===body.clientId)) return fail(res, 400, 'Selecione um cliente cadastrado.');
    if (body.deadline && !validDate(body.deadline)) return fail(res, 400, 'Informe uma data válida.');
    const responsible=activeUser(body.responsibleId)||auth.user;if(!['gestor','advogado'].includes(responsible.role))return fail(res,400,'O responsável pelo processo deve ser gestor(a) ou advogado(a).');
    const record = { id:id(), title, number:clean(body.number,80), clientId:body.clientId, area:areas.includes(body.area)?body.area:'Outros', status:clean(body.status,50)||'Em andamento', deadline:body.deadline||'', responsibleId:responsible.id, transferHistory:[], createdAt:new Date().toISOString() };
    db.cases.push(record); await saveDb(); return send(res,201,{case:{...record,clientName:db.clients.find(c=>c.id===record.clientId).name,responsibleName:db.users.find(u=>u.id===record.responsibleId).name}});
  }
  const caseTransferMatch=route.match(/^\/api\/cases\/([\w-]+)\/transfer$/);
  if(caseTransferMatch&&req.method==='POST'){
    const record=db.cases.find(c=>c.id===caseTransferMatch[1]);if(!record)return fail(res,404,'Processo n�o encontrado.');
    if(!canTransferCase(auth,record))return fail(res,403,'Apenas a gestora ou o advogado respons�vel pode transferir este processo.');
    const body=await readBody(req);const target=activeUser(body.responsibleId);if(!target)return fail(res,400,'Selecione uma conta de destino ativa.');if(!['gestor','advogado'].includes(target.role))return fail(res,400,'O novo responsavel pelo processo deve ser gestor ou advogado.');if(target.id===record.responsibleId)return fail(res,400,'Este processo j� est� com essa pessoa.');
    const reason=clean(body.reason,500);if(reason.length<3)return fail(res,400,'Informe o motivo da transfer�ncia.');
    const fromUserId=record.responsibleId;record.responsibleId=target.id;record.transferHistory=record.transferHistory||[];const entry={...recordTransfer({entityType:'case',entityId:record.id,fromUserId,toUserId:target.id,byUserId:auth.user.id,reason}),transferTasks:body.transferTasks!==false};record.transferHistory.push(entry);
    let movedTasks=0;if(body.transferTasks!==false){for(const task of db.tasks){if(task.caseId===record.id&&task.status!=='Conclu�das'&&task.ownerId!==target.id){const previous=task.ownerId;task.ownerId=target.id;task.assignmentHistory=task.assignmentHistory||[];task.assignmentHistory.push(recordTransfer({entityType:'task',entityId:task.id,fromUserId:previous,toUserId:target.id,byUserId:auth.user.id,reason:`Transfer�ncia junto ao processo: ${reason}`}));movedTasks++;}}}
    await saveDb();return send(res,200,{ok:true,case:{...record,responsibleName:target.name},movedTasks});
  }
  if (route === '/api/tasks' && req.method === 'GET') return send(res,200,{tasks:fullTasks().map(t=>({...t,assignmentHistory:historyForUi(t.assignmentHistory)})).sort((a,b)=>(a.dueDate||'9999').localeCompare(b.dueDate||'9999'))});
  if (route === '/api/tasks' && req.method === 'POST') {
    const body=await readBody(req); const title=clean(body.title,180);
    if(title.length<3)return fail(res,400,'Informe o título da tarefa.');
    if(body.caseId&&!db.cases.some(c=>c.id===body.caseId))return fail(res,400,'Selecione um processo válido.');
    if(body.dueDate&&!validDate(body.dueDate))return fail(res,400,'Informe uma data válida.');
    const requestedOwner=activeUser(body.ownerId)?.id||auth.user.id;if(auth.user.role==='assistente'&&requestedOwner!==auth.user.id)return fail(res,403,'Assistentes podem criar tarefas apenas para si nesta versão.');
    const record={id:id(),title,caseId:body.caseId||'',clientId:body.clientId||db.cases.find(c=>c.id===body.caseId)?.clientId||'',ownerId:requestedOwner,dueDate:body.dueDate||'',status:statuses.includes(body.status)?body.status:'Aguardando',priority:body.priority==='Alta'?'Alta':'Normal',assignmentHistory:[],createdAt:new Date().toISOString()};
    db.tasks.push(record);await saveDb();return send(res,201,{task:taskForUi(record)});
  }
  const taskMatch=route.match(/^\/api\/tasks\/([\w-]+)$/);
  if(taskMatch&&req.method==='PATCH'){
    const body=await readBody(req);const task=db.tasks.find(t=>t.id===taskMatch[1]);if(!task)return fail(res,404,'Tarefa não encontrada.');
    if(!canEditTask(auth,task))return fail(res,403,'Você pode atualizar apenas as tarefas atribuídas a você ou aos seus processos.');
    if(body.status&&!statuses.includes(body.status))return fail(res,400,'Status inválido.');
    if(body.status)task.status=body.status;if(body.priority)task.priority=body.priority==='Alta'?'Alta':'Normal';await saveDb();return send(res,200,{task:taskForUi(task)});
  }
  const taskTransferMatch=route.match(/^\/api\/tasks\/([\w-]+)\/transfer$/);
  if(taskTransferMatch&&req.method==='POST'){
    const task=db.tasks.find(t=>t.id===taskTransferMatch[1]);if(!task)return fail(res,404,'Tarefa n�o encontrada.');
    if(auth.user.role!=='gestor'&&auth.user.role!=='controladoria'&&!(auth.user.role==='advogado'&&task.ownerId===auth.user.id))return fail(res,403,'Apenas a gestora, a controladoria ou o advogado respons�vel pode transferir esta tarefa.');
    if(task.status==='Conclu�das')return fail(res,400,'Tarefas conclu�das n�o podem ser transferidas.');
    const body=await readBody(req);const target=activeUser(body.ownerId);if(!target)return fail(res,400,'Selecione uma conta de destino ativa.');if(target.id===task.ownerId)return fail(res,400,'Esta tarefa j� est� com essa pessoa.');const reason=clean(body.reason,500);if(reason.length<3)return fail(res,400,'Informe o motivo da transfer�ncia.');
    const fromUserId=task.ownerId;task.ownerId=target.id;task.assignmentHistory=task.assignmentHistory||[];task.assignmentHistory.push(recordTransfer({entityType:'task',entityId:task.id,fromUserId,toUserId:target.id,byUserId:auth.user.id,reason}));await saveDb();return send(res,200,{task:taskForUi(task)});
  }
  if(route==='/api/appointments'&&req.method==='GET'){
    const appointments=db.appointments.slice().sort((a,b)=>(a.date+a.time).localeCompare(b.date+b.time)).map(a=>({...a,clientName:db.clients.find(c=>c.id===a.clientId)?.name||'',caseTitle:db.cases.find(c=>c.id===a.caseId)?.title||'',responsibleName:db.users.find(u=>u.id===a.responsibleId)?.name||''}));return send(res,200,{appointments});
  }
  if(route==='/api/appointments'&&req.method==='POST'){
    const body=await readBody(req);const title=clean(body.title,180);if(title.length<3)return fail(res,400,'Informe o compromisso.');if(!validDate(body.date)||!body.date||!/^\d{2}:\d{2}$/.test(body.time||''))return fail(res,400,'Informe uma data e um horário válidos.');if(body.clientId&&!db.clients.some(c=>c.id===body.clientId))return fail(res,400,'Selecione um cliente válido.');if(body.caseId&&!db.cases.some(c=>c.id===body.caseId))return fail(res,400,'Selecione um processo válido.');
    const record={id:id(),title,date:body.date,time:body.time,duration:Math.min(480,Math.max(15,Number(body.duration)||30)),type:['Audiência','Atendimento','Reunião','Prazo interno'].includes(body.type)?body.type:'Atendimento',clientId:body.clientId||'',caseId:body.caseId||'',responsibleId:db.users.find(u=>u.id===body.responsibleId)?.id||auth.user.id,notes:clean(body.notes,500),createdAt:new Date().toISOString()};db.appointments.push(record);await saveDb();return send(res,201,{appointment:record});
  }
  if(route==='/api/documents'&&req.method==='GET'){
    const documents=db.documents.slice().sort((a,b)=>b.date.localeCompare(a.date)).map(d=>({...d,clientName:db.clients.find(c=>c.id===d.clientId)?.name||'',caseTitle:db.cases.find(c=>c.id===d.caseId)?.title||''}));return send(res,200,{documents});
  }
  if(route==='/api/documents'&&req.method==='POST'){
    const body=await readBody(req);const title=clean(body.title,180);if(title.length<2)return fail(res,400,'Informe o nome do documento.');if(!validDate(body.date)||!body.date)return fail(res,400,'Informe a data do documento.');if(body.clientId&&!db.clients.some(c=>c.id===body.clientId))return fail(res,400,'Selecione um cliente válido.');if(body.caseId&&!db.cases.some(c=>c.id===body.caseId))return fail(res,400,'Selecione um processo válido.');
    const record={id:id(),title,kind:clean(body.kind,60)||'Outro',date:body.date,clientId:body.clientId||'',caseId:body.caseId||'',reference:clean(body.reference,500),createdAt:new Date().toISOString()};db.documents.push(record);await saveDb();return send(res,201,{document:record});
  }
  if(route==='/api/finance'&&req.method==='GET'){
    if(!requireManager(res,auth))return;
    const transactions=db.transactions.slice().sort((a,b)=>b.date.localeCompare(a.date));const income=transactions.filter(x=>x.type==='Receita').reduce((sum,x)=>sum+x.amountCents,0);const expenses=transactions.filter(x=>x.type==='Despesa').reduce((sum,x)=>sum+x.amountCents,0);return send(res,200,{transactions:transactions.map(x=>({...x,clientName:db.clients.find(c=>c.id===x.clientId)?.name||'',caseTitle:db.cases.find(c=>c.id===x.caseId)?.title||''})),income,expenses,balance:income-expenses});
  }
  if(route==='/api/finance'&&req.method==='POST'){
    if(!requireManager(res,auth))return;
    const body=await readBody(req);const description=clean(body.description,180);const amount=Number(body.amount);if(description.length<2)return fail(res,400,'Informe a descrição do lançamento.');if(!['Receita','Despesa'].includes(body.type))return fail(res,400,'Selecione receita ou despesa.');if(!Number.isFinite(amount)||amount<=0||amount>100000000)return fail(res,400,'Informe um valor maior que zero.');if(!validDate(body.date)||!body.date)return fail(res,400,'Informe uma data válida.');if(body.clientId&&!db.clients.some(c=>c.id===body.clientId))return fail(res,400,'Selecione um cliente válido.');if(body.caseId&&!db.cases.some(c=>c.id===body.caseId))return fail(res,400,'Selecione um processo válido.');
    const record={id:id(),description,type:body.type,category:clean(body.category,80)||'Geral',amountCents:Math.round(amount*100),date:body.date,clientId:body.clientId||'',caseId:body.caseId||'',createdBy:auth.user.id,createdAt:new Date().toISOString()};db.transactions.push(record);await saveDb();return send(res,201,{transaction:record});
  }
  if(route==='/api/reports'&&req.method==='GET'){
    if(!requireManager(res,auth))return;
    const casesByArea={};for(const c of db.cases){casesByArea[c.area]=(casesByArea[c.area]||0)+1;}const tasksByStatus={};for(const t of db.tasks){tasksByStatus[t.status]=(tasksByStatus[t.status]||0)+1;}const income=db.transactions.filter(x=>x.type==='Receita').reduce((s,x)=>s+x.amountCents,0);const expenses=db.transactions.filter(x=>x.type==='Despesa').reduce((s,x)=>s+x.amountCents,0);return send(res,200,{casesByArea,tasksByStatus,clients:db.clients.length,cases:db.cases.length,appointments:db.appointments.length,documentRecords:db.documents.length,income,expenses,balance:income-expenses});
  }
  if(route==='/api/users'&&req.method==='GET'){
    if(!requireManager(res,auth))return;
    return send(res,200,{users:db.users.map(publicUser)});
  }
  if(route==='/api/users'&&req.method==='POST'){
    if(!requireManager(res,auth))return;
    const body=await readBody(req);const name=clean(body.name,140);const mail=email(body.email);const password=String(body.tempPassword||'');
    if(name.length<2)return fail(res,400,'Informe o nome da pessoa da equipe.');if(!validEmail(mail))return fail(res,400,'Informe um e-mail válido.');if(db.users.some(u=>u.email===mail))return fail(res,409,'Já existe uma conta com esse e-mail.');if(password.length<12)return fail(res,400,'A senha temporária deve ter pelo menos 12 caracteres.');
    const creds=await passwordHash(password);const user={id:id(),name,email:mail,role:['gestor','advogado','assistente','controladoria'].includes(body.role)?body.role:'assistente',active:true,mustChangePassword:true,...creds,createdAt:new Date().toISOString()};db.users.push(user);await saveDb();return send(res,201,{user:publicUser(user)});
  }
  const bulkTransferMatch=route.match(/^\/api\/users\/([\w-]+)\/transfer-work$/);
  if(bulkTransferMatch&&req.method==='POST'){
    if(!requireManager(res,auth))return;
    const source=db.users.find(u=>u.id===bulkTransferMatch[1]);if(!source)return fail(res,404,'Conta de origem n�o encontrada.');
    const body=await readBody(req);const target=activeUser(body.targetUserId);if(!target)return fail(res,400,'Selecione uma conta de destino ativa.');if(target.id===source.id)return fail(res,400,'Escolha outra pessoa para receber o trabalho.');
    const transferCases=body.transferCases===true,transferTasks=body.transferTasks===true,deactivateSource=body.deactivateSource===true;const reason=clean(body.reason,500);
    if(!transferCases&&!transferTasks)return fail(res,400,'Marque os processos e/ou as tarefas que deseja transferir.');if(reason.length<3)return fail(res,400,'Informe o motivo da transfer�ncia.');
    if(transferCases&&!['gestor','advogado'].includes(target.role))return fail(res,400,'Processos devem ser encaminhados a gestor ou advogado.');
    if(deactivateSource&&source.id===auth.user.id)return fail(res,400,'Nao e possivel desativar a propria conta.');
    if(deactivateSource&&source.role==='gestor'&&db.users.filter(u=>u.active&&u.role==='gestor').length<=1)return fail(res,409,'Mantenha ao menos uma conta gestora ativa.');
    let movedCases=0,movedTasks=0;
    if(transferCases){for(const record of db.cases){if(record.responsibleId===source.id&&record.status!=='Arquivado'){record.responsibleId=target.id;record.transferHistory=record.transferHistory||[];record.transferHistory.push(recordTransfer({entityType:'case',entityId:record.id,fromUserId:source.id,toUserId:target.id,byUserId:auth.user.id,reason}));movedCases++;}}}
    if(transferTasks){for(const task of db.tasks){if(task.ownerId===source.id&&task.status!=='Conclu�das'){task.ownerId=target.id;task.assignmentHistory=task.assignmentHistory||[];task.assignmentHistory.push(recordTransfer({entityType:'task',entityId:task.id,fromUserId:source.id,toUserId:target.id,byUserId:auth.user.id,reason}));movedTasks++;}}}
    if(deactivateSource){const remainingCases=db.cases.some(c=>c.responsibleId===source.id&&c.status!=='Arquivado');const remainingTasks=db.tasks.some(t=>t.ownerId===source.id&&t.status!=='Conclu�das');if(remainingCases||remainingTasks)return fail(res,409,'Ainda h� trabalho aberto com essa pessoa. Selecione os tipos restantes para transferir antes de desativar.');if(source.id===auth.user.id)return fail(res,400,'Voc� n�o pode desativar a pr�pria conta.');if(source.role==='gestor'&&db.users.filter(u=>u.active&&u.role==='gestor').length<=1)return fail(res,409,'O escrit�rio precisa manter ao menos uma conta gestora ativa.');source.active=false;}
    await saveDb();return send(res,200,{ok:true,movedCases,movedTasks,deactivated:!source.active});
  }
  const userMatch=route.match(/^\/api\/users\/([\w-]+)$/);
  if(userMatch&&req.method==='PATCH'){
    if(!requireManager(res,auth))return;const body=await readBody(req);const user=db.users.find(u=>u.id===userMatch[1]);if(!user)return fail(res,404,'Conta não encontrada.');if(user.id===auth.user.id&&body.active===false)return fail(res,400,'Você não pode desativar sua própria conta.');if(typeof body.active==='boolean'&&!body.active){if(db.cases.some(c=>c.responsibleId===user.id&&c.status!=='Arquivado')||db.tasks.some(t=>t.ownerId===user.id&&t.status!=='Concluídas'))return fail(res,409,'Transfira os processos e as tarefas pendentes antes de desativar esta conta.');if(user.role==='gestor'&&db.users.filter(u=>u.active&&u.role==='gestor').length<=1)return fail(res,409,'O escritório precisa manter ao menos uma conta gestora ativa.');}if(typeof body.active==='boolean')user.active=body.active;await saveDb();return send(res,200,{user:publicUser(user)});
  }
  return fail(res,404,'Recurso não encontrado.');
}

async function serve(req,res) {
  const url=new URL(req.url,`http://${HOST}:${PORT}`);
  res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','no-referrer');res.setHeader('X-Frame-Options','DENY');res.setHeader('Permissions-Policy','camera=(), microphone=(), geolocation=()');
  res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'");
  if(url.pathname.startsWith('/api/')) { try { await handleApi(req,res,url); } catch(error) { if(!res.headersSent) fail(res,error.status||500,error.status?error.message:'Ocorreu um erro interno.'); else res.end(); } return; }
  if(req.method!=='GET'&&req.method!=='HEAD'){res.writeHead(405,{'Allow':'GET, HEAD'});return res.end();}
  let file=url.pathname==='/'?'index.html':decodeURIComponent(url.pathname.slice(1));
  if(file.includes('..')||file.includes('\\')){res.writeHead(400);return res.end();}
  const full=path.join(PUBLIC,file);try{const stat=await fs.promises.stat(full);if(!stat.isFile())throw new Error();const body=await fs.promises.readFile(full);res.writeHead(200,{'Content-Type':mime[path.extname(full)]||'application/octet-stream','Cache-Control':'no-store'});return res.end(req.method==='HEAD'?undefined:body);}catch{res.writeHead(404,{'Content-Type':'text/plain; charset=utf-8'});res.end('Página não encontrada.');}
}

initialize().then(()=>{
  const server=http.createServer((req,res)=>{serve(req,res)});
  server.requestTimeout=15_000;server.headersTimeout=10_000;server.keepAliveTimeout=5_000;
  server.listen(PORT,HOST,()=>{console.log(`Vértice disponível em http://${HOST}:${PORT}`);console.log('Este servidor está limitado a este computador. Não use dados reais antes de uma revisão de produção.');});
}).catch(error=>{console.error(error.message);process.exitCode=1;});
