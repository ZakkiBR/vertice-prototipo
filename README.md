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

Esta migração é uma base técnica inicial, não uma certificação de segurança nem uma implantação pronta para dados jurídicos reais. O D1 guarda a aplicação em um registro JSON versionado. Antes do uso real, ainda precisam ser revisados os controles de acesso por processo, a retenção, os backups, a recuperação, a segurança e a privacidade do escritório. A integração DataJud é experimental; os portais autenticados ainda não estão conectados.

## Integração experimental DataJud

O Worker tem um conector opt-in para consultar movimentações na API pública DataJud do CNJ para TJSC, TJPR, TJSP e TJRJ. Ele compara processos cadastrados, importa apenas movimentações e marca cada item novo como **Pendente de conferência**. Não cria, altera ou confirma prazo processual. A gestora pode iniciar uma consulta na tela Processos; o Cron do Cloudflare tenta atualizar a fila a cada seis horas. Cada rodada limita a consulta a 50 processos.

Somente depois de confirmar que o uso é permitido, configure `DATAJUD_API_KEY` como secret do Worker e `DATAJUD_SYNC_ENABLED` com o valor `true` em **Workers & Pages → vertice-prototipo → Settings → Variables and Secrets**. Até lá, mantenha a variável ausente ou `false`. Não coloque a chave no GitHub, no código do navegador ou em mensagem. Em seguida, publique a versão que contém o Cron Trigger. O botão de consulta fica bloqueado enquanto a integração estiver desativada.

O conector é experimental: a resposta do DataJud pode estar incompleta ou atrasada e deve ser conferida no portal oficial. Antes de ativar, confirme que o uso específico do escritório atende aos termos vigentes do CNJ. O uso comercial ou a oferta desse recurso a outros escritórios exige nova verificação de permissão/termos; mantenha desligado até isso ser resolvido.

### Portais autenticados (eproc, PJe, Projudi e SAJ)

Esses portais não estão conectados ainda. Cada tribunal precisa autorizar e documentar o canal de integração (por exemplo MNI, quando disponível), indicar ambiente e operações permitidas e definir autenticação, certificado e homologação. A implementação deve usar esses canais oficiais; não automatizar login/senha ou contornar CAPTCHA/2FA. Não armazene credenciais pessoais em D1. Até haver autorização e especificação técnica de cada tribunal, a consulta autenticada permanece desativada e as movimentações podem ser registradas manualmente para conferência.

## Google Calendar individual

A tela **Agenda** conecta a agenda principal individual de cada pessoa por OAuth do Google e sincroniza nos dois sentidos. Eventos existentes no Google entram no Vértice; compromissos criados no Vértice são enviados ao Google Calendar. Ao abrir a Agenda ou usar **Sincronizar agora**, o sistema busca as alterações do Google; enquanto a tela Agenda estiver aberta, a consulta se repete a cada minuto. O Cron de seis em seis horas serve como sincronização de retaguarda. O Google `syncToken` busca alterações futuras e remoções sem baixar a agenda inteira a cada execução. Eventos do Google são privados: o titular vê os detalhes; a gestora vê apenas um bloco de indisponibilidade para os demais profissionais. Compromissos criados no Vértice recebem o identificador do evento Google para evitar duplicatas. Alterações e exclusões feitas no Google são refletidas no próximo ciclo de sincronização. Cada profissional autoriza a própria conta; a gestora continua vendo apenas blocos de indisponibilidade dos demais.

Antes do primeiro deploy desta versão, aplique a nova migration D1 com `npm run cf:d1:migrate:remote` na pasta do projeto. No Google Cloud Console, crie um OAuth Client do tipo Web application, configure a tela de consentimento e adicione como redirect URI exata: `https://vertice-prototipo.zaki-thur.workers.dev/api/integrations/google/callback`. O aplicativo solicita o escopo de leitura e edição `https://www.googleapis.com/auth/calendar.events`.

No Cloudflare, em **Workers & Pages → vertice-prototipo → Settings → Variables and Secrets**, configure `GOOGLE_CLIENT_ID` e `GOOGLE_REDIRECT_URI` como variáveis de texto; `GOOGLE_CLIENT_SECRET` e `GOOGLE_TOKEN_ENCRYPTION_KEY` como Secrets. A URI precisa ser igual à cadastrada no Google. Gere a chave de criptografia localmente com `node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"` e salve a saída somente como Secret no Cloudflare; nunca no Git, nem em mensagens. Os refresh tokens de cada pessoa ficam criptografados em D1. Não altere essa chave depois que houver contas conectadas, pois seria necessário reconectar as contas.

Com a tela de consentimento em modo Testing, autorize os e-mails da equipe como usuários de teste. A documentação do Google informa que autorizações em Testing expiram após sete dias. Para uso contínuo, revise o status de publicação e os requisitos de verificação do escopo Calendar. A pessoa conecta a conta em **Agenda → Conectar Google Calendar**; cada integrante faz login e autoriza por conta própria. Revogar o vínculo pela tela também remove do Vértice os eventos importados daquela conta.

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
- `.github/workflows/deploy-cloudflare.yml` - publicação manual pela aba Actions depois de preparar D1 e os secrets.
- `wrangler.jsonc` — configuração Cloudflare; atualizar o ID D1 antes do deploy.
