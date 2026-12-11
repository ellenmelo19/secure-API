# Secure API

API de pedidos com os controles do [OWASP REST Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html). O domínio é pequeno de propósito: conta, sessão, pedidos em `/v1/me/orders`, upload via CDN e um cliente OAuth. A matriz completa está em [SECURITY.md](SECURITY.md).

Stack: Node.js 22+, TypeScript, Fastify, SQLite (`node:sqlite`), `jose`, `scrypt`.

**Arquitetura, decisões e trade-offs** (diagramas Mermaid, escala, o que um sénior pergunta sob carga): [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Correr em local

```powershell
npm install
copy .env.example .env
npm run gen:secrets
```

Cole `JWT_SECRET`, `DATA_ENCRYPTION_KEY` e `LOOKUP_HMAC_KEY` no `.env`. O processo recusa o placeholder `replace-me`.

```powershell
npm run dev
```

A API sobe em `http://127.0.0.1:3000`. Em produção, `REQUIRE_HTTPS` fica ligado e o TLS termina no Caddy (`deploy/Caddyfile`).

```powershell
npm test
npm run check
```

## Conta e sessão

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:3000/v1/auth/register -ContentType 'application/json' -Body '{"email":"ada@example.com","name":"Ada","password":"correct-horse-12"}'

$login = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:3000/v1/auth/login -ContentType 'application/json' -Body '{"email":"ada@example.com","password":"correct-horse-12"}'

Invoke-RestMethod -Uri http://127.0.0.1:3000/v1/me -Headers @{ Authorization = "Bearer $($login.access_token)" }
```

O access token dura 5 minutos. O refresh é opaco, dura 1 hora e gira a cada uso. Cinco senhas erradas prendem a conta por 15 minutos.

Basic authentication responde 401. O corpo do JWT não leva e-mail nem senha, e o verificador só aceita `HS256` escolhido no servidor.

## Pedidos

Não existe `/users/242/orders`. O recurso é sempre o da sessão:

- `GET /v1/me/orders`
- `POST /v1/me/orders` com `{ "sku": "BOOK-1", "quantity": 1 }`
- `GET|PATCH|DELETE /v1/me/orders/:uuid`

`PUT /v1/me/orders` responde 405.

## OAuth

Cliente confidencial, authorization code e PKCE S256. `response_type=token` é recusado. `redirect_uri` tem de ser igual a uma URL registada. `state` é obrigatório. O escopo por omissão é `orders:read`.

Um admin (IP na `ADMIN_IP_ALLOWLIST`) cria o cliente em `POST /v1/admin/oauth-clients`. O `client_secret` aparece uma vez nessa resposta. O dono do recurso, com o access token da própria sessão, abre:

`GET /v1/oauth/authorize?response_type=code&client_id=...&redirect_uri=...&state=...&code_challenge=...&code_challenge_method=S256`

O sucesso é o único caso que redireciona. Erro volta JSON, então um `redirect_uri` inválido não vira open redirect. A troca é `POST /v1/oauth/token` com o segredo no corpo, não em `Authorization: Basic` e não na query string.

## Upload

`POST /v1/me/uploads` recebe só metadados e responde 202 com a URL HTTPS do CDN. O ficheiro não passa pelo processo da API. Nomes executáveis e HTML são recusados.

## Operação

- Arquitetura e trade-offs: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Deploy e rollback: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)
- Logs, alertas e IDS: [docs/MONITORING.md](docs/MONITORING.md)
- Revisão de PR: [CONTRIBUTING.md](CONTRIBUTING.md)

O primeiro admin é opcional. Defina `BOOTSTRAP_ADMIN_EMAIL` e `BOOTSTRAP_ADMIN_PASSWORD` juntos. Não há senha padrão.
