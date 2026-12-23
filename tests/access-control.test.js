const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const { createHash } = require('node:crypto');
const helpersPromise = fs.readFile(path.join(__dirname, '..', 'cloudflare', 'worker.js'), 'utf8')
  .then(source => import('data:text/javascript;base64,' + Buffer.from(source).toString('base64')));

const fixture = {
  clients: [{ id: 'client-a' }, { id: 'client-b' }, { id: 'client-c' }],
  cases: [
    { id: 'case-a', clientId: 'client-a', responsibleId: 'lawyer-a', deadline: '2026-12-30', deadlineTime: '09:30', deadlineStatus: 'Pendente' },
    { id: 'case-b', clientId: 'client-c', responsibleId: 'lawyer-b', deadline: '2026-12-31', deadlineTime: '10:00', deadlineStatus: 'Pendente' }
  ],
  tasks: [
    { id: 'task-a', ownerId: 'intern-a', caseId: 'case-a', clientId: 'client-a' },
    { id: 'task-b', ownerId: 'lawyer-b', caseId: 'case-a', clientId: 'client-a' },
    { id: 'task-c', ownerId: 'lawyer-a', caseId: '', clientId: 'client-b' },
    { id: 'task-d', ownerId: 'intern-b', caseId: 'case-b', clientId: 'client-c' }
  ]
};

const manager = { id: 'manager', role: 'gestor' };
const lawyerA = { id: 'lawyer-a', role: 'advogado' };
const internA = { id: 'intern-a', role: 'estagiario' };

test('gestora pode ver todos os clientes, processos e tarefas', async () => {
  const { visibleClientIds, visibleCases, visibleTasks, managerOnly } = await helpersPromise;
  assert.deepEqual([...visibleClientIds(fixture, manager)].sort(), ['client-a', 'client-b', 'client-c']);
  assert.equal(visibleCases(fixture, manager).length, 2);
  assert.equal(visibleTasks(fixture, manager).length, 4);
  assert.equal(managerOnly(manager), true);
});

test('advogado vê apenas clientes ligados aos seus processos ou tarefas', async () => {
  const { visibleClientIds, visibleCases, canAccessCase } = await helpersPromise;
  assert.deepEqual([...visibleClientIds(fixture, lawyerA)].sort(), ['client-a', 'client-b']);
  assert.deepEqual(visibleCases(fixture, lawyerA).map(item => item.id), ['case-a']);
  assert.equal(canAccessCase(fixture, lawyerA, 'case-b'), false);
});

test('estagiário vê tarefas próprias e processos sem dados de prazo', async () => {
  const { visibleTasks, visibleCases, visibleClientIds } = await helpersPromise;
  assert.deepEqual(visibleTasks(fixture, internA).map(item => item.id), ['task-a']);
  const cases = visibleCases(fixture, internA);
  assert.equal(cases.length, 1);
  assert.equal(cases[0].deadline, '');
  assert.equal(cases[0].deadlineTime, '');
  assert.equal(cases[0].deadlineStatus, 'Indisponivel');
  assert.deepEqual([...visibleClientIds(fixture, internA)], ['client-a']);
});

test('edição de tarefas respeita o papel e o vínculo', async () => {
  const { canEditTask } = await helpersPromise;
  assert.equal(canEditTask(fixture, manager, fixture.tasks[3]), true);
  assert.equal(canEditTask(fixture, lawyerA, fixture.tasks[1]), true);
  assert.equal(canEditTask(fixture, lawyerA, fixture.tasks[3]), false);
  assert.equal(canEditTask(fixture, internA, fixture.tasks[0]), true);
  assert.equal(canEditTask(fixture, internA, fixture.tasks[1]), false);
});

test('verificação da auditoria reconhece hashes válidos e sinaliza conteúdo alterado', async () => {
  const { auditEventHashMatches } = await helpersPromise;
  const row = { id: 'event-1', actor_user_id: 'manager', action: 'CREATE', resource: '/api/tasks', entity_id: 'task-a', description: 'Tarefa criada.', occurred_at: '2026-12-22T12:00:00.000Z', source_ip: '127.0.0.1', user_agent: 'test', outcome: 201 };
  row.event_hash = createHash('sha256').update(JSON.stringify(row)).digest('hex');
  assert.equal(await auditEventHashMatches(row), true);
  assert.equal(await auditEventHashMatches({ ...row, description: 'Texto alterado.' }), false);
});

test('verificação mantém compatibilidade com eventos anteriores à descrição', async () => {
  const { auditEventHashMatches } = await helpersPromise;
  const legacy = { id: 'event-old', actor_user_id: null, action: 'LOGIN', resource: '/api/login', entity_id: null, occurred_at: '2026-12-01T08:00:00.000Z', source_ip: '', user_agent: '', outcome: 200 };
  const event_hash = createHash('sha256').update(JSON.stringify(legacy)).digest('hex');
  assert.equal(await auditEventHashMatches({ ...legacy, description: '', event_hash }), true);
});

test('revisão de retenção lista apenas registros vencidos sem preservação', async () => {
  const { getRetentionReview } = await helpersPromise;
  const data = { clients: [
    { id: 'old-open', name: 'Registro antigo liberado', createdAt: '2024-01-15T12:00:00.000Z' },
    { id: 'old-held', name: 'Registro antigo preservado', createdAt: '2024-01-15T12:00:00.000Z' },
    { id: 'recent', name: 'Registro recente', createdAt: '2024-08-15T12:00:00.000Z' }
  ] };
  const policies = [{ category: 'clients', enabled: true, retentionMonths: 12, basis: 'created' }];
  const holds = [{ entity_type: 'client', entity_id: 'old-held' }];
  const result = getRetentionReview(data, policies, holds, new Date('2025-02-28T12:00:00.000Z'));
  assert.equal(result.total, 1);
  assert.equal(result.heldCount, 1);
  assert.equal(result.candidates[0].id, 'old-open');
});

test('revisão de retenção não recomenda exclusão automática nem trata revisão manual como vencida', async () => {
  const { getRetentionReview } = await helpersPromise;
  const data = { clients: [{ id: 'old', name: 'Registro antigo', createdAt: '2020-01-01T00:00:00.000Z' }] };
  const result = getRetentionReview(data, [{ category: 'clients', enabled: true, retentionMonths: 12, basis: 'manual' }], [], new Date('2026-12-22T12:00:00.000Z'));
  assert.equal(result.total, 0);
  assert.deepEqual(result.candidates, []);
});

test('pedido de acesso só pode ser marcado como atendido após conferência de identidade', async () => {
  const { privacyRequestCanBeCompleted } = await helpersPromise;
  assert.equal(privacyRequestCanBeCompleted('Atendida', false), false);
  assert.equal(privacyRequestCanBeCompleted('Parcialmente atendida', 0), false);
  assert.equal(privacyRequestCanBeCompleted('Atendida', true), true);
  assert.equal(privacyRequestCanBeCompleted('Em analise', false), true);
  assert.equal(privacyRequestCanBeCompleted('Indeferida', false), true);
});
