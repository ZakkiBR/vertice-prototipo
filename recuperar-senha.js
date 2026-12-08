'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const readline = require('node:readline');
const { promisify } = require('node:util');
const scrypt = promisify(crypto.scrypt);
const file = path.join(__dirname, 'data', 'vertice-data.json');

function askLine(question) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise(resolve => rl.question(question, answer => { rl.close(); resolve(answer.trim()); }));
}
function askHidden(question) {
  if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== 'function') return askLine(question);
  process.stdout.write(question);
  process.stdin.setEncoding('utf8'); process.stdin.setRawMode(true); process.stdin.resume();
  return new Promise((resolve, reject) => {
    let value = '';
    const finish = (error) => { process.stdin.removeListener('data', onData); process.stdin.setRawMode(false); process.stdin.pause(); process.stdout.write('\n'); error ? reject(error) : resolve(value); };
    const onData = key => {
      if (key === '\u0003') return finish(new Error('Operação cancelada.'));
      if (key === '\r' || key === '\n') return finish();
      if (key === '\u007f' || key === '\b') { if (value.length) { value = value.slice(0, -1); process.stdout.write('\b \b'); } return; }
      if (key >= ' ' && key !== '\u007f') { value += key; process.stdout.write('*'); }
    };
    process.stdin.on('data', onData);
  });
}

async function main() {
  if (!fs.existsSync(file)) {
    console.log('Ainda não há uma base criada. Inicie o sistema e crie sua conta na tela de configuração inicial.');
    return;
  }
  const data = JSON.parse(fs.readFileSync(file, 'utf8'));
  const managers = (data.users || []).filter(user => user.role === 'gestor');
  if (!managers.length) { console.log('Não encontrei uma conta gestora nesta base.'); return; }
  console.log('Recuperação local de acesso. Os dados cadastrados serão preservados.');
  const defaultEmail = managers[0].email;
  const entered = await askLine(`E-mail da conta gestora [${defaultEmail}]: `);
  const user = managers.find(item => item.email === (entered || defaultEmail).toLowerCase());
  if (!user) { console.log('Não encontrei uma conta gestora com esse e-mail.'); return; }
  const password = await askHidden('Nova senha (mínimo 12 caracteres): ');
  const confirm = await askHidden('Confirme a nova senha: ');
  if (password.length < 12) { console.log('A senha precisa ter pelo menos 12 caracteres.'); return; }
  if (password !== confirm) { console.log('As senhas não são iguais. Nenhuma alteração foi feita.'); return; }
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = (await scrypt(password, salt, 64)).toString('hex');
  const backup = `${file}.bak-${new Date().toISOString().replace(/[:.]/g, '-')}`;
  fs.copyFileSync(file, backup);
  Object.assign(user, { salt, hash, mustChangePassword: false });
  const temp = `${file}.tmp`;
  fs.writeFileSync(temp, JSON.stringify(data, null, 2), { mode: 0o600 });
  fs.renameSync(temp, file);
  console.log(`Senha atualizada. Cópia de segurança criada em: ${path.basename(backup)}`);
  console.log('Reinicie o sistema e entre com o e-mail da conta gestora e a nova senha.');
}

main().catch(error => { console.error(`Não foi possível atualizar a senha: ${error.message}`); process.exitCode = 1; });
