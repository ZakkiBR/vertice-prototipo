# Vértice — Gestão Jurídica

Versão inicial do sistema administrativo para escritório de advocacia, com equipe, papéis de acesso, processos, tarefas e histórico de transferências. O nome Vértice é provisório.

## Opções de execução

- **Local no Windows:** `iniciar-windows.bat` abre a versão Node local em `http://127.0.0.1:4321`. Ela grava dados em `data/vertice-data.json` neste computador e não compartilha a base entre computadores.
- **Cloudflare:** `wrangler.jsonc`, `cloudflare/worker.js` e a migration D1 preparam a aplicação para rodar como Worker com arquivos estáticos e banco D1. O workflow de deploy está manual nesta fase para não tentar publicar antes da criação do banco e da configuração dos secrets.

## Versão Cloudflare

O Worker mantém as rotas `/api` usadas pela interface, cria a conta inicial de gestora, autentica a equipe e guarda os dados compartilhados no D1. A configuração já inclui sessão em cookie HttpOnly/Secure, proteção CSRF, hash de senha PBKDF2, controle de tentativas de login, perfis, agenda, documentos de referência, financeiro, relatórios e transferências com histórico.

Para preparar o ambiente Cloudflare:

1. Crie um repositório GitHub para o projeto e envie o conteúdo desta pasta.
2. No terminal do projeto, instale as dependências com `npm install`.
3. Execute `npx wrangler login` e `npm run cf:d1:create`.
4. Copie o ID retornado pelo comando para `database_id` em `wrangler.jsonc`.
5. Aplique a migration com `npm run cf:d1:migrate:remote`.
6. Adicione `CLOUDFLARE_API_TOKEN` e `CLOUDFLARE_ACCOUNT_ID` nos secrets do repositório GitHub.
7. Execute manualmente o workflow **Deploy Vértice to Cloudflare** na aba **Actions** do GitHub. O endereço inicial será o subdomínio `workers.dev` da Cloudflare. Conectar domínio próprio pode ficar para depois.

Para testar localmente com D1 local, use `npm run cf:d1:migrate:local` e depois `npm run cf:dev`. O arquivo `wrangler.jsonc` contém um marcador para o ID do banco; substitua-o antes de publicar.

## Git e credenciais

O repositório local deste pacote ainda não tem commits nem remoto GitHub. A configuração de deploy já está incluída, mas para publicar o código é necessário criar o repositório e conectá-lo. Nunca envie tokens, senhas, `.dev.vars`, `.env` ou arquivos de dados ao Git. O workflow usa secrets do GitHub para os dados de acesso à Cloudflare.

## Limites e proteção de dados

A Cloudflare oferece um plano gratuito para Workers e D1. A documentação consultada em 8 de dezembro de 2026 lista até 100.000 chamadas de Worker por dia e, no D1 Free, 5 milhões de linhas lidas e 100.000 escritas por dia, com 5 GB de armazenamento total. Se o limite diário de D1 for atingido, as consultas podem falhar até a renovação diária ou mudança de plano. Os limites e regras podem mudar; confira a conta e a documentação antes de colocar em uso.

- [Limites e preços de Workers](https://developers.cloudflare.com/workers/platform/pricing/)
- [Preços de D1](https://developers.cloudflare.com/d1/platform/pricing/)

Esta migração é uma base técnica inicial, não uma certificação de segurança nem uma implantação pronta para dados jurídicos reais. O D1 guarda a aplicação em um registro JSON versionado com escrita condicional para evitar sobrescrita silenciosa em edições simultâneas. Antes de uso real, falta revisar controles de acesso por caso, política de retenção, exportação/backup e recuperação, monitoramento, segurança independente e requisitos de privacidade do escritório. A versão não inclui upload dos documentos jurídicos nem integração com tribunais.

## Perfis incluídos

- **Gestor(a):** cria e desativa contas, gerencia transferências em lote, financeiro e relatórios.
- **Advogado(a):** cria processos e tarefas; transfere processos sob sua responsabilidade e tarefas atribuídas a si.
- **Controladoria/consultoria:** apoia a organização de tarefas e agenda e pode transferir tarefas.
- **Assistente:** consulta a rotina compartilhada e cria tarefas para si.

A visão de registros é compartilhada nesta versão. A regra de confidencialidade por processo precisa ser decidida pelo escritório antes de uso real.

## Arquivos principais

- `public/` — interface web.
- `server.js` — execução local em Node.
- `cloudflare/worker.js` — backend Cloudflare Workers.
- `cloudflare/migrations/0001_initial.sql` — tabelas de estado, sessões e tentativas de login no D1.
- `.github/workflows/deploy-cloudflare.yml` — publicação automática depois de push na branch principal.
- `wrangler.jsonc` — configuração Cloudflare; atualizar o ID D1 antes do deploy.
