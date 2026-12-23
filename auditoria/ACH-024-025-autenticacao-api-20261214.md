# Relatório de Auditoria — Autenticação da API
## Projeto Horizonte | Mini-SOC | SENAC

**Data:** 14/12/2026  
**Ativo avaliado:** Backend FastAPI do Mini-SOC  
**Servidor:** Ubuntu Server — srvlinux  
**Arquivo analisado:** `/opt/projeto-horizonte/backend/main.py`  
**Serviço:** `soc-api.service`

---

## 1. Objetivo

Registrar as vulnerabilidades identificadas no mecanismo de autenticação
da API, as correções aplicadas e as evidências dos testes funcionais
realizados após a intervenção.

## 2. ACH-024 — Exposição de informações operacionais

**Descrição:** endpoints de consulta permitiam acesso sem autenticação,
expondo informações operacionais do Mini-SOC.

**Evidência anterior à correção:**
- `GET /api/v1/stats`: HTTP 200 sem credenciais.
- `GET /api/v1/modules/health`: HTTP 200 sem credenciais.

**Risco:** exposição não autorizada de informações operacionais,
afetando principalmente a confidencialidade.

**Correção aplicada:** exigência de autenticação nas consultas protegidas,
com validação de token ou sessão.

**Validação posterior:**
- Consulta anônima de estatísticas: HTTP 401.
- Consulta anônima de saúde dos módulos: HTTP 401.
- Consulta autenticada de estatísticas: HTTP 200.
- Consulta autenticada de saúde dos módulos: HTTP 200.

**Classificação:** corrigido e validado funcionalmente.

## 3. ACH-025 — Falha na validação de credenciais ausentes

**Descrição:** a função `verify_token()` utilizava um valor padrão
incompatível com a validação esperada, provocando erro interno quando
a requisição chegava sem credenciais.

**Evidência anterior à correção:**
- Requisição sem credenciais ao endpoint de ingestão: HTTP 500.

**Risco:** falha no tratamento de autenticação, com possibilidade de
indisponibilidade funcional e comportamento incorreto da API.

**Correção aplicada:** ajuste dos parâmetros da função `verify_token()`
para aceitar valores opcionais e retornar HTTP 401 quando não houver
credenciais válidas.

**Validação posterior:**
- Ingestão sem credenciais: HTTP 401.
- Login com token válido: HTTP 200.
- Sessão criada: confirmada.
- Cookie `soc_session`: recebido.
- Atributos HttpOnly, Secure e SameSite=lax: confirmados.
- Consulta autenticada: HTTP 200.
- Logout: HTTP 200.
- Cookie após logout: removido.
- Consulta após logout: HTTP 401.

**Classificação:** corrigido e validado funcionalmente.

## 4. Evidências de integridade e implantação

Backup anterior à correção:

`/opt/projeto-horizonte/backend/main.py.pre-authfix-20261214-233810`

Foi registrada anteriormente a correspondência do SHA256 do arquivo
original com o backup:

`713cd0f5a097e49c4f46c411a699ce823f79ec3fb28c4de69bc906479ba19306`

Outras evidências:
- Substituição da função confirmada exatamente uma vez.
- Compilação Python concluída sem erros.
- Função corrigida inspecionada.
- Serviço `soc-api.service` reiniciado.
- Serviço posteriormente verificado como ativo.
- Coletores retomaram a ingestão de eventos HTTP 201.
- Testes anônimos e autenticados realizados.

## 5. Avaliação de risco residual

Os testes comprovam os cenários funcionais avaliados, mas não representam
uma auditoria completa de segurança da API.

Pontos ainda pendentes de avaliação:
- Controle de acesso por função.
- Proteção de todas as rotas administrativas.
- Limitação de tentativas de login.
- Validade, assinatura e proteção contra reutilização de sessões.
- Configuração de CORS.
- Cabeçalhos HTTP de segurança.
- Auditoria de eventos de autenticação.

## 6. Plano de ação — 5W2H

| Elemento | Definição |
|---|---|
| What | Corrigir exposição anônima e falha de validação |
| Why | Proteger informações e garantir autenticação adequada |
| Where | Backend FastAPI do Mini-SOC |
| When | 14/12/2026 |
| Who | Responsável técnico pelo Projeto Horizonte |
| How | Ajuste de `verify_token()`, implantação e testes HTTP |
| How much | Sem custo financeiro adicional identificado |

## 7. Conclusão

Os achados ACH-024 e ACH-025 foram corrigidos e validados
funcionalmente por meio de testes de acesso anônimo, autenticação,
consulta protegida e encerramento de sessão.

Não foram realizadas alterações nos coletores, nas regras de firewall
ou nas permissões de compartilhamento durante esta intervenção.

**Situação final:**
- ACH-024: corrigido e validado.
- ACH-025: corrigido e validado.
- Riscos residuais: permanecem sujeitos a avaliações complementares.

---

## 8. Verificação de integridade dos arquivos

```text
713cd0f5a097e49c4f46c411a699ce823f79ec3fb28c4de69bc906479ba19306  /opt/projeto-horizonte/backend/main.py.pre-authfix-20261214-233810
f5fd4acb8185721d68b9d862fb289242af85ba4f6d1818934b02063313e9f5a6  /opt/projeto-horizonte/backend/main.py
```

## 9. Estado do serviço no registro

```text
active
```
