const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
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
