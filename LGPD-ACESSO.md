# Proteção de dados no Vértice

## Matriz de acesso aplicada nesta etapa

| Perfil | Clientes | Processos e prazos | Tarefas | Documentos | Agenda |
| --- | --- | --- | --- | --- | --- |
| Gestora | Todos | Todos | Todas | Todos | Agenda da equipe |
| Advogado(a) | Diretório do escritório | Processos sob sua responsabilidade | Próprias e tarefas dos seus processos | Somente documentos vinculados aos seus processos | Compromissos próprios |
| Estagiário(a) | Clientes ligados às próprias tarefas/processos; observações administrativas ocultas | Processos ligados às tarefas atribuídas; prazos processuais ocultos | Somente as próprias | Consulta somente documentos vinculados aos processos visíveis; não pode registrar | Compromissos próprios |

As permissões são verificadas no Worker, inclusive em requisições feitas diretamente à API. A interface pode ocultar ações, mas a decisão de acesso é sempre do servidor.

## Limites conhecidos

- A aplicação continua voltada a um único escritório. Isolamento entre escritórios diferentes não está implementado.
- A auditoria atual registra transferências de tarefas e processos. Ainda falta auditoria abrangente de consultas, alterações, exclusões, IP e eventos de autenticação.
- O escritório precisa definir finalidades, bases legais e prazos de retenção por categoria. Não há exclusão automática nem prazo geral de cinco anos configurado.
- Ainda faltam autenticação em dois fatores, exportação de dados para atendimento a titulares, anonimização, procedimento de incidentes e política testada de backup e restauração.
- Esta matriz descreve controles técnicos do produto. Ela não substitui a definição de procedimentos e responsabilidades pelo escritório.
