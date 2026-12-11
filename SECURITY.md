# Segurança

Reporte uma vulnerabilidade em privado para o maintainer do repositório. Não abra issue pública com detalhe de exploração.

Esta API implementa o [OWASP REST Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html) num serviço de pedidos (`/v1/me/orders`). A tabela diz onde cada controle mora. Os testes em `test/` quebram se o controle sumir.

A lista original repetia os itens de acesso na secção Input. Input aqui é a secção de Input do cheat sheet: método, `Accept`, `Content-Type`, validação e segredo fora da URL.

## Autenticação

| Controle | Onde |
| --- | --- |
| Sem Basic; Bearer JWT | `src/http/guards.ts`, `src/jwt.ts` |
| Primitivas padrão: `jose` (RFC 7519), `scrypt` (OWASP Password Storage), OAuth 2.0 authorization code + PKCE (RFC 6749, RFC 7636) | `src/jwt.ts`, `src/crypto.ts`, `src/services/oauth.ts` |
| 5 falhas e a conta fica presa 15 minutos; o IP também tem teto | `src/services/session.ts` |
| E-mail e nome com AES-256-GCM. Senha não é cifrada: senha reversível é o problema errado, o armazenamento é hash `scrypt` | `src/crypto.ts` |

O refresh token é opaco, com hash SHA-256 na base e rotação. Reapresentar um refresh já usado revoga a família inteira. Não é um JWT, então dá para invalidar.

## JWT

| Controle | Onde |
| --- | --- |
| Segredo de pelo menos 32 bytes, recusado se for placeholder | `src/config.ts` |
| Algoritmo fixo `HS256` no `jwtVerify`. O header só passa se `alg` for exatamente esse valor; ele não escolhe o algoritmo | `src/jwt.ts` |
| Access token 5 minutos (teto de 15 em produção). Refresh 1 hora (teto de 24). Código OAuth 60 segundos | `src/config.ts` |
| Payload: `sub`, `jti`, `iss`, `aud`, `iat`, `exp`. OAuth acrescenta `scope` e `cid`. Sem e-mail, nome ou senha | `src/jwt.ts` |
| Token acima de 1024 caracteres é recusado | `src/jwt.ts` |

## Acesso

| Controle | Onde |
| --- | --- |
| Limite global e um limite mais baixo em login, refresh e token | `src/rate-limit.ts`, `src/http/guards.ts` |
| HTTPS obrigatório em produção. Health interno fica de fora para o healthcheck | `src/http/guards.ts`, `deploy/Caddyfile` |
| HSTS no app e no Caddy. TLS 1.2+ | `src/http/guards.ts`, `deploy/Caddyfile` |
| Sem listagem de diretório: não há servidor de ficheiros | rotas e `deploy/Caddyfile` |
| `/v1/admin/*` só para role admin, sessão própria (não token OAuth) e IP na allowlist. Lista vazia nega. `X-Forwarded-For` só conta com `TRUST_PROXY=true` | `src/http/guards.ts` |

## OAuth

| Controle | Onde |
| --- | --- |
| `redirect_uri` comparada com a lista exata do cliente. Erro volta JSON e nunca redireciona, para não virar open redirect | `src/services/oauth.ts` |
| `response_type` diferente de `code` é recusado, incluindo `token` | `src/services/oauth.ts` |
| `state` obrigatório, 16 a 128 caracteres, devolvido igual | `src/services/oauth.ts` |
| Escopo default `orders:read`. Cada escopo pedido tem de estar na lista do cliente e na lista conhecida | `src/services/oauth.ts` |
| PKCE S256 obrigatório. Código de uso único; o segundo uso revoga os tokens emitidos | `src/services/oauth.ts` |
| Segredo do cliente em SHA-256. A resposta de criação é a única vez que o segredo aparece | `src/services/oauth.ts` |

## Input

| Controle | Onde |
| --- | --- |
| Método errado responde 405 com `Allow` | `src/http/guards.ts` |
| `Accept` sem `application/json` nem `*/*` responde 406 | `src/http/guards.ts` |
| Só existe parser JSON. XML e YAML são descartados com 415, sem expandir entidades | `src/http/guards.ts` |
| Corpo validado com Zod. SQL só com parâmetro ligado | `src/validate.ts`, `src/db.ts` |
| `password`, `token`, `code`, `client_secret` e afins na query string respondem 400 | `src/http/path.ts` |

## Processamento

| Controle | Onde |
| --- | --- |
| Catálogo de rotas. O teste compara a lista inteira e chama cada rota sem token | `src/app.ts`, `test/access.test.ts` |
| Recurso do utilizador em `/v1/me/...`, nunca `/users/242/orders` | `src/routes/orders.ts` |
| UUID v4 | `src/routes/orders.ts` |
| XML/YAML não são parseados | `src/http/guards.ts` |
| Upload vai para a URL do CDN. A API só recebe metadados. A verificação corre numa fila depois do 202 | `src/routes/uploads.ts`, `src/queue.ts` |
| `DEBUG` em produção impede o boot. O corpo de erro 500 é fixo, sem stack | `src/config.ts`, `src/http/guards.ts` |
| Contentor sem privilégio e sem capability | `Dockerfile`, `docker-compose.yml` |

## Saída

| Controle | Onde |
| --- | --- |
| `X-Content-Type-Options: nosniff` | `src/http/guards.ts` |
| `X-Frame-Options: DENY` | `src/http/guards.ts` |
| `Content-Security-Policy: default-src 'none'` | `src/http/guards.ts` |
| Remove `X-Powered-By`, `Server`, `X-AspNet-Version` | `src/http/guards.ts` |
| `Content-Type: application/json` exceto 204 e redirect | `src/http/guards.ts` |
| Resposta de sessão traz só os tokens acabados de emitir. Perfil traz o e-mail do próprio utilizador, não o hash | `src/services/session.ts` |
| 201, 202, 204, 400, 401, 403, 404, 405, 406, 409, 415, 423, 429, 500, 503 | rotas e `src/http/guards.ts` |

## CI e monitoramento

Testes, lint (`eslint-plugin-security`) e `npm audit` correm em `.github/workflows/ci.yml`. Dependabot abre PRs semanais. Revisão e rollback estão em `CONTRIBUTING.md` e `docs/DEPLOYMENT.md`. Logs, alertas e IDS estão em `docs/MONITORING.md`.
