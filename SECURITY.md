# Segurança

Achou alguma vulnerabilidade? Manda em privado pro maintainer do repo. **Não** abre issue pública com detalhe de exploração.

Esta API segue o [OWASP REST Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html) num serviço bem focado: pedidos em `/v1/me/orders`. A tabela abaixo é o mapa “controle → arquivo”. Se alguém remover um controle sem querer, os testes em `test/` tendem a quebrar.

Obs.: a lista original do cheat sheet repetia uns itens de acesso na seção de Input. Aqui, **Input** é o que o cheat sheet chama de input de verdade: método, `Accept`, `Content-Type`, validação e segredo fora da URL.

## Autenticação

| Controle | Onde |
| --- | --- |
| Sem Basic Auth; usa Bearer JWT | `src/http/guards.ts`, `src/jwt.ts` |
| Biblioteca padrão (`jose`), senha com `scrypt`, OAuth code + PKCE | `src/jwt.ts`, `src/crypto.ts`, `src/services/oauth.ts` |
| 5 falhas → conta trava 15 min; IP também tem limite | `src/services/session.ts` |
| E-mail e nome cifrados (AES-256-GCM). Senha **não** é cifrada — é hash `scrypt` (cifrar senha pra “guardar” seria o caminho errado) | `src/crypto.ts` |

O refresh token é **opaco** (não é JWT): a gente guarda só o hash SHA-256, e ele **roda** a cada uso. Se alguém reapresentar um refresh já usado, a gente revoga a família inteira. Dá pra invalidar de verdade.

## JWT

| Controle | Onde |
| --- | --- |
| Segredo com pelo menos 32 bytes; placeholder `replace-me` é recusado | `src/config.ts` |
| Algoritmo fixo `HS256` no verify. O header não escolhe o algoritmo | `src/jwt.ts` |
| Access ~5 min (teto 15 em prod). Refresh ~1h (teto 24h). Código OAuth 60s | `src/config.ts` |
| Payload pequeno: `sub`, `jti`, `iss`, `aud`, `iat`, `exp` (+ `scope`/`cid` no OAuth). Sem e-mail, nome ou senha | `src/jwt.ts` |
| Token maior que 1024 caracteres? Fora | `src/jwt.ts` |

## Acesso

| Controle | Onde |
| --- | --- |
| Rate limit global + um mais apertado em login/refresh/token | `src/rate-limit.ts`, `src/http/guards.ts` |
| HTTPS obrigatório em produção (health interno fica de fora pro healthcheck) | `src/http/guards.ts`, `deploy/Caddyfile` |
| HSTS no app e no Caddy; TLS 1.2+ | `src/http/guards.ts`, `deploy/Caddyfile` |
| Sem listagem de diretório — não tem servidor de arquivos | rotas e `deploy/Caddyfile` |
| `/v1/admin/*` só com role admin, sessão própria (não token OAuth) e IP na allowlist. Lista vazia = ninguém entra. `X-Forwarded-For` só conta com `TRUST_PROXY=true` | `src/http/guards.ts` |

## OAuth

| Controle | Onde |
| --- | --- |
| `redirect_uri` tem que ser igualzinha à cadastrada. Erro volta JSON (nunca redirect) — evita open redirect | `src/services/oauth.ts` |
| Só `response_type=code`; `token` (implicit) é bloqueado | `src/services/oauth.ts` |
| `state` obrigatório (16–128 chars) e devolvido igual | `src/services/oauth.ts` |
| Escopo padrão `orders:read`; cada scope pedido precisa estar liberado pro cliente | `src/services/oauth.ts` |
| PKCE S256 obrigatório. Código de uso único; segundo uso revoga tokens | `src/services/oauth.ts` |
| Segredo do cliente em SHA-256; só aparece uma vez na criação | `src/services/oauth.ts` |

## Input

| Controle | Onde |
| --- | --- |
| Método errado → 405 com header `Allow` | `src/http/guards.ts` |
| `Accept` sem JSON → 406 | `src/http/guards.ts` |
| Só parser JSON. XML/YAML → 415, sem expandir entidade (anti-XXE) | `src/http/guards.ts` |
| Body validado com Zod; SQL sempre com parâmetro ligado | `src/validate.ts`, `src/db.ts` |
| Senha/token/code/secret na query string → 400 | `src/http/path.ts` |

## Processamento

| Controle | Onde |
| --- | --- |
| Catálogo de rotas; teste chama cada uma sem token | `src/app.ts`, `test/access.test.ts` |
| Recurso do usuário em `/v1/me/...`, nunca `/users/242/orders` | `src/routes/orders.ts` |
| UUID v4 nos IDs | `src/routes/orders.ts` |
| XML/YAML não são parseados | `src/http/guards.ts` |
| Upload vai pro CDN; API só vê metadados; checagem roda numa fila depois do 202 | `src/routes/uploads.ts`, `src/queue.ts` |
| `DEBUG` em produção impede o boot; erro 500 não vaza stack | `src/config.ts`, `src/http/guards.ts` |
| Container sem privilégio e sem capability | `Dockerfile`, `docker-compose.yml` |

## Saída

| Controle | Onde |
| --- | --- |
| `X-Content-Type-Options: nosniff` | `src/http/guards.ts` |
| `X-Frame-Options: DENY` | `src/http/guards.ts` |
| `Content-Security-Policy: default-src 'none'` | `src/http/guards.ts` |
| Tira fingerprint (`X-Powered-By`, `Server`, etc.) | `src/http/guards.ts` |
| Força `Content-Type: application/json` (exceto 204 e redirect) | `src/http/guards.ts` |
| Resposta de sessão só traz tokens novos; perfil traz e-mail descriptografado do próprio user, não hash | `src/services/session.ts` |
| Códigos HTTP corretos (201, 202, 401, 423, 429…) | rotas e `src/http/guards.ts` |

## CI e monitoramento

No GitHub Actions rodam typecheck, lint com `eslint-plugin-security`, testes e `npm audit`. Dependabot abre PRs de dependência. Revisão de PR e rollback estão em `CONTRIBUTING.md` e `docs/DEPLOYMENT.md`. Logs/alertas/IDS em `docs/MONITORING.md`.
