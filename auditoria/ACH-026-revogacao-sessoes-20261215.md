# Relatório de Auditoria — ACH-026
## Revogação server-side de sessões

**Projeto:** Projeto Horizonte — Mini-SOC  
**Ambiente:** Ubuntu Server / FastAPI / SQLite  
**Data de encerramento:** 15/12/2026  
**Classificação:** Corrigido e validado

---

## 1. Identificação do achado

**ACH-026 — Ausência de revogação server-side de sessões.**

Foi identificada uma falha no mecanismo anterior de autenticação:
o logout removia o cookie do navegador, mas não invalidava
a sessão no servidor.

Um cookie anteriormente copiado continuava permitindo
acesso às rotas protegidas até sua expiração.

## 2. Impacto

**Confidencialidade:** possibilidade de acesso não autorizado
a informações operacionais mediante reutilização de sessão.

**Integridade:** não foi identificada evidência de alteração
indevida dos registros em decorrência deste achado.

**Disponibilidade:** não foi identificado impacto.

## 3. Correção implementada

Foi implementado mecanismo de sessões com:

- Geração de identificadores aleatórios.
- Armazenamento de hash SHA-256 no SQLite.
- Controle de expiração.
- Campo revoked_at para revogação server-side.
- Cookie HttpOnly.
- Cookie Secure.
- SameSite=lax.
- Revogação efetiva durante o logout.

O mecanismo preserva a autenticação dos coletores
por meio do cabeçalho X-SOC-Token.

## 4. Evidências de validação

| Teste | Resultado |
|---|---|
| Login válido | HTTP 200 |
| Recebimento do cookie | Aprovado |
| HttpOnly | True |
| Secure | True |
| SameSite | lax |
| Consulta autenticada /stats | HTTP 200 |
| Consulta autenticada /records | HTTP 200 |
| Consulta autenticada /modules/health | HTTP 200 |
| Logout | HTTP 200 |
| Reutilização de cookie revogado | HTTP 401 |
| Acesso anônimo | HTTP 401 |
| Ingestão de eventos | HTTP 201 |
| Integridade SQLite | ok |
| Dashboard | Funcionamento confirmado pelo usuário |

## 5. Estado do banco de dados

Verificação realizada após a correção:

- Registros de ingestão: 501.
- Registros existentes no backup anterior: 495.
- Sessões registradas: 2.
- Sessões revogadas: 1.
- Sessões ativas: 1.
- Sessões expiradas: 0.
- PRAGMA integrity_check: ok.

Não foi identificada perda de registros.

## 6. Preservação das evidências

Backup do código anterior:

/opt/projeto-horizonte/auditoria/backup-ACH-026-20261214-235452/main.py.original

Backup do banco de dados:

/opt/projeto-horizonte/auditoria/backup-ACH-026-20261214-235452/soc_horizonte.db

SHA-256 do código original:

f5fd4acb8185721d68b9d862fb289242af85ba4f6d1818934b02063313e9f5a6

SHA-256 do backup SQLite:

ea8431e0f4dc9f6fc3d11e8b88653cf1d0673828c1ec4ad5d603186145587db2

SHA-256 do main.py após a correção:

233d3756ff356ce65f6f53c06e7b38adc09e60ccfc051c0575734be09ffdff7e

## 7. Risco residual

- Sessões expiradas ou revogadas permanecem armazenadas
  no banco até eventual rotina de limpeza.
- A proteção CSRF deve ser avaliada em revisão específica.
- A sessão ativa observada deve ser mantida sob controle
  normal de autenticação e expiração.

Não foram realizadas alterações nos coletores,
firewall ou permissões da infraestrutura.

## 8. Resultado

ACH-026: CORRIGIDO E VALIDADO.

A reutilização de cookies revogados foi bloqueada.
O acesso anônimo às rotas protegidas foi bloqueado.
A ingestão de eventos permaneceu operacional.
A integridade do banco de dados foi confirmada.

## 9. Histórico consolidado

| Achado | Descrição | Situação |
|---|---|---|
| ACH-024 | APIs de consulta anônimas | Corrigido e validado |
| ACH-025 | Erro 500 sem credenciais | Corrigido e validado |
| ACH-026 | Ausência de revogação server-side | Corrigido e validado |

---

**Conclusão:** os três achados relacionados à autenticação
e ao controle de acesso da API foram corrigidos e validados
por testes funcionais.
