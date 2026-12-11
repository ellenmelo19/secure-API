# Secure API

Oi! Esse projeto é uma API de pedidos feita pra mostrar, na prática, os controles do [OWASP REST Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html).

A ideia do negócio é propositalmente simples: conta, login, pedidos em `/v1/me/orders`, upload via CDN e um fluxo OAuth. O que a gente quer destacar mesmo é **segurança**. A lista completa do que foi implementado (e onde está no código) fica em [SECURITY.md](SECURITY.md).

Stack: Node.js 22+, TypeScript, Fastify, SQLite (`node:sqlite`), `jose` e `scrypt`.

Se você quiser entender **por que** as coisas foram feitas assim (incluindo o que acontece com muito tráfego), dá uma olhada em [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Tem diagrama e tudo.

## Como rodar na sua máquina

```powershell
npm install
copy .env.example .env
npm run gen:secrets
```

Cole os três valores (`JWT_SECRET`, `DATA_ENCRYPTION_KEY` e `LOOKUP_HMAC_KEY`) no `.env`. Se deixar `replace-me`, a API nem sobe — e isso é de propósito.

**Importante:** o processo lê variáveis de ambiente. No PowerShell, carregue o `.env` na sessão antes do `npm run dev` (tem um jeitinho no final desta seção).

```powershell
npm run dev
```

A API sobe em `http://127.0.0.1:3000`. Em produção, HTTPS fica obrigatório e quem termina o TLS é o Caddy (`deploy/Caddyfile`).

Pra validar tudo de uma vez:

```powershell
npm test
npm run check
```

### Carregar o `.env` no PowerShell

```powershell
Get-Content .env | ForEach-Object {
  if ($_ -match '^\s*#' -or $_ -match '^\s*$') { return }
  $i = $_.IndexOf('=')
  if ($i -gt 0) {
    Set-Item -Path "Env:$($_.Substring(0,$i).Trim())" -Value $_.Substring($i+1)
  }
}
```

## Conta e sessão

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:3000/v1/auth/register -ContentType 'application/json' -Body '{"email":"ada@example.com","name":"Ada","password":"correct-horse-12"}'

$login = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:3000/v1/auth/login -ContentType 'application/json' -Body '{"email":"ada@example.com","password":"correct-horse-12"}'

Invoke-RestMethod -Uri http://127.0.0.1:3000/v1/me -Headers @{ Authorization = "Bearer $($login.access_token)" }
```

Resumo do que acontece:

- O **access token** (JWT) dura **5 minutos**
- O **refresh** é opaco, dura **1 hora** e **gira a cada uso**
- **5 senhas erradas** → conta trava por **15 minutos**
- Basic Auth? **401**. Não usamos isso
- O JWT **não** carrega e-mail nem senha
- O algoritmo é **HS256 fixo no backend** (a gente não confia no que veio no header)

## Pedidos

Não existe `/users/242/orders`. O recurso é sempre “o meu”, pela sessão:

- `GET /v1/me/orders`
- `POST /v1/me/orders` com `{ "sku": "BOOK-1", "quantity": 1 }`
- `GET|PATCH|DELETE /v1/me/orders/:uuid`

`PUT /v1/me/orders` responde **405** (método não permitido).

## OAuth

Aqui a gente usa o fluxo “certo”: cliente confidencial, **authorization code** + **PKCE S256**.

- `response_type=token` (implicit) é **recusado**
- `redirect_uri` tem que bater **exato** com uma URL cadastrada
- `state` é **obrigatório** (ajuda contra CSRF)
- Escopo padrão: `orders:read`

Um admin (com IP na `ADMIN_IP_ALLOWLIST`) cria o cliente em `POST /v1/admin/oauth-clients`. O `client_secret` aparece **só nessa resposta** — depois some.

Com o access token da sua sessão, você abre:

`GET /v1/oauth/authorize?response_type=code&client_id=...&redirect_uri=...&state=...&code_challenge=...&code_challenge_method=S256`

Só o **sucesso** redireciona. Se der erro, volta JSON. Assim um `redirect_uri` zoado não vira open redirect.

A troca do code pelo token é `POST /v1/oauth/token`, com o segredo no **body** — não em Basic Auth e não na query string.

## Upload

`POST /v1/me/uploads` recebe só **metadados** e responde **202** com a URL HTTPS do CDN. O arquivo em si **não passa** pela API. Nome de executável ou HTML? Recusado.

## Onde achar o resto

- Arquitetura e decisões: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Deploy e rollback: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)
- Logs, alertas e IDS: [docs/MONITORING.md](docs/MONITORING.md)
- Como contribuir / revisar PR: [CONTRIBUTING.md](CONTRIBUTING.md)

Quer um admin na primeira subida? Defina `BOOTSTRAP_ADMIN_EMAIL` e `BOOTSTRAP_ADMIN_PASSWORD` **juntos**. Não tem senha padrão escondida no código.
