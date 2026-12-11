# Arquitetura, decisões e trade-offs

Este doc é o “por quê” do projeto. A ideia é você entender **o que o sistema faz**, **por que foi desenhado assim** e **onde ele começa a sofrer** se o tráfego explodir.

O domínio (pedidos) é pequenininho de propósito. A complexidade está nos **controles de segurança**, não no negócio.

## Visão geral (as camadas)

```mermaid
flowchart TB
  subgraph clients [Clientes]
    Browser[SPA / browser]
    Mobile[App mobile]
    Partner[Cliente OAuth]
  end

  subgraph edge [Borda]
    Caddy[Caddy TLS 1.2+ HSTS]
    CDN[CDN de uploads]
  end

  subgraph runtime [Rede interna]
    API[Fastify secure-api]
    SQLite[(SQLite /data)]
    Queue[TaskQueue no processo]
  end

  subgraph ops [Operacao]
    Logs[stdout JSON]
    Collector[Fluent Bit / CloudWatch / Filebeat]
    SIEM[SIEM / Kibana]
    Alerts[Webhook Slack / SMS / Email]
    IDSNet[IDS/IPS de rede Suricata / Wazuh]
  end

  Browser --> Caddy
  Mobile --> Caddy
  Partner --> Caddy
  Caddy -->|"HTTP interno"| API
  Browser -.->|"PUT direto"| CDN
  Mobile -.->|"PUT direto"| CDN
  API --> SQLite
  API --> Queue
  API -->|"URL / metadados"| CDN
  API --> Logs
  Logs --> Collector
  Collector --> SIEM
  API -->|"ALERT_WEBHOOK_URL"| Alerts
  IDSNet -.->|"trafego que nem chega no Node"| Caddy
```

Três coisas pra gravar desse desenho:

- A porta `3000` **não é publicada**. Só o Caddy fala com a internet. Por isso `TRUST_PROXY=true` só faz sentido nesse arranjo.
- Upload **não atravessa** o Node: a API valida metadados, devolve `202` + URL do CDN e agenda uma checagem depois.
- Log é contrato. A API não embute Elasticsearch; ela emite JSON limpo e deixa o coletor/SIEM fazer o resto.

## O que acontece quando chega um request

```mermaid
flowchart LR
  A[Request] --> B[Headers de seguranca]
  B --> C{HTTPS?}
  C -->|nao em prod| X1[403]
  C -->|ok| D{Basic Auth?}
  D -->|sim| X2[401]
  D -->|nao| E{Query sensivel / sonda?}
  E -->|sim| X3[400 + alerta]
  E -->|nao| F[Rate limit por IP]
  F -->|estourou| X4[429]
  F -->|ok| G{Accept JSON?}
  G -->|nao| X5[406]
  G -->|ok| H{Rota no catalogo?}
  H -->|metodo errado| X6[405 Allow]
  H -->|precisa auth| I[JWT HS256 fixo no backend]
  I -->|invalido / revogado| X7[401]
  I -->|ok| J[Handler + Zod]
  H -->|publica| J
  J --> K[Resposta tipada + status HTTP certo]
```

O catálogo de rotas (`src/catalog.ts` + `createRegistrar`) é a fonte da verdade: cada endpoint diz se é `public`, `user` ou `admin`. Se alguém criar rota nova sem auth, o teste em `test/access.test.ts` costuma pegar.

## Sessão: JWT curtinho + refresh opaco

```mermaid
sequenceDiagram
  participant C as Cliente
  participant A as API
  participant DB as SQLite

  C->>A: POST /v1/auth/login
  A->>DB: HMAC email + scrypt password
  alt conta ou IP preso
    A-->>C: 423 Locked + Retry-After
  else ok
    A->>DB: grava refresh hash SHA-256 + familia
    A-->>C: access JWT 5m + refresh opaco 1h
  end

  C->>A: API call Bearer access
  A->>A: jwtVerify HS256 fixo no servidor
  A->>DB: jti revogado
  A-->>C: recurso em /v1/me/orders

  C->>A: POST /v1/auth/refresh
  A->>DB: rotaciona refresh - reuso revoga familia
  A-->>C: novo par de tokens
```

Por que não um JWT único e longão? Porque **revogar** e **detectar roubo** pedem estado no servidor. O access fica sem estado e curto; o refresh é opaco, hasheado, rotaciona e dá pra rastrear por família.

## OAuth (authorization code + PKCE)

```mermaid
sequenceDiagram
  participant U as Usuario autenticado
  participant A as API
  participant App as Cliente confidencial

  App->>U: redireciona para authorize
  U->>A: GET /v1/oauth/authorize + state + PKCE S256
  A->>A: valida redirect_uri, scope e response_type code
  A-->>U: 302 so se sucesso - erro volta JSON
  U->>App: devolve code e state
  App->>A: POST /v1/oauth/token + client_secret + code_verifier
  A-->>App: access token com scope + cid
```

`response_type=token` (implicit) é bloqueado de propósito: token no fragmento do browser é dor de cabeça.

---

## Decisões e trade-offs (o coração do doc)

### 1. Domínio pequeno, superfície de segurança grande

**Decisão:** pedidos em `/v1/me/orders`, auth, OAuth e upload — e pronto.

**Por quê:** se a gente fizesse um “marketplace completo”, a intenção didática sumia. Revisora ou recrutador consegue auditar cada controle em poucas horas.

**Trade-off:** não mostra CQRS, sagas, billing multi-tenant etc. Foi consciente.

### 2. Fastify + TypeScript + Zod

**Decisão:** Fastify com hooks/parsers explícitos; Zod na borda do handler.

**Por quê:** a gente quer **recusar XML/YAML antes de parsear** (anti-XXE), limitar body a 16 KiB e falhar bonitinho com 415/406/405. Framework “mágico” com um monte de parser ligado por padrão trabalha *contra* isso.

**Trade-off:** mais código de infra do que um CRUD gerado. Vale a pena, porque a infra **é** o produto deste repo.

### 3. SQLite embutido (`node:sqlite`)

**Decisão:** um arquivo em `/data`, schema com `IF NOT EXISTS`, SQL parametrizado.

**Por quê:** zero ops de banco pra lab/demo, transação de verdade (rotação de refresh, detecção de reuso) e deploy/rollback simples.

**O que acontece sob carga:**

| Cenário | O que rola |
| --- | --- |
| Muitos leitores | SQLite aguenta bem no mesmo processo |
| Muitos writers (login, refresh, orders) | Um writer por vez → latência sobe |
| Várias réplicas da API | **Não fecha** sem volume compartilhado ou outro banco: cada pod teria DB diferente |
| Pico de registro/login | `scrypt` forte satura CPU antes do disco |

**Caminho natural de evolução:** Postgres + rate limit no Redis + store compartilhado pro refresh. Os serviços já falam com a persistência via `AppDatabase`, então a troca não precisa reescrever o mundo.

### 4. Access JWT (HS256) + refresh opaco com rotação

**Decisão:** payload mínimo. Segredo ≥ 32 bytes. Algoritmo **fixado no `jwtVerify`** — a gente não deixa o header escolher.

**Por quê:**

- TTL curto (5 min, teto 15 em prod) reduz a janela se vazar
- Sem dado pessoal no JWT → menos drama se algum proxy logar o token
- Refresh opaco permite invalidar e pegar reuso (sinal clássico de token roubado)

**Trade-off:** cada refresh escreve no banco. Cliente que refresca em loop vira carga. Por isso tem rate limit específico nessas rotas.

**Alternativa que a gente rejeitou:** só JWT longo, sem refresh. Simples… e quase sem revogação útil.

### 5. Jail de login (conta + IP)

**Decisão:** 5 falhas → trava a conta 15 min; teto separado por IP; se o e-mail não existe, ainda assim a gente verifica contra um hash “dummy” (pra não entregar timing óbvio de “usuário existe / não existe”).

**Por quê:** brute force de senha é barato. Travando só a conta, o atacante ainda roda milhares de e-mails.

**Trade-off:** IP compartilhado (empresa atrás de NAT, celular com CGNAT) pode prender gente inocente. Em produto real: CAPTCHA progressivo, allowlist, fingerprint de device. Aqui o IP é honesto e auditável.

### 6. Cifrar PII no disco; hashear senha (nunca “cifrar senha pra guardar”)

**Decisão:** e-mail/nome com AES-256-GCM; lookup por HMAC do e-mail; senha só `scrypt`.

**Por quê:** senha reversível é anti-padrão. HMAC deixa fazer login sem índice em texto claro.

**Trade-off:** rotacionar `LOOKUP_HMAC_KEY` / `DATA_ENCRYPTION_KEY` pede re-cifra offline. É o preço de ter PII protegida no disco.

### 7. `/v1/me/...` e UUID — nunca `/users/242/orders`

**Decisão:** o dono do recurso vem do token, não da URL.

**Por quê:** ID sequencial na URL é convite pra IDOR. UUID reduz enumeração.

**Trade-off:** “admin vê pedido de outro user” precisa de rota admin explícita. Isso é bom: força decisão consciente de autorização.

### 8. Rate limit na memória do processo

**Decisão:** janela fixa num `Map` (`RateLimiter`).

**Por quê:** basta pra lab e pra uma instância atrás do Caddy; zero dependência extra.

**Trade-off:** com várias réplicas, cada pod tem o próprio contador → o limite efetivo multiplica. E sob pico absurdo de IPs, o `Map` cresce.

**Evolução:** Redis / Envoy / API gateway na borda. Lembra: este limiter é **proteção de aplicação**, não anti-DDoS de rede.

### 9. Upload via CDN + fila depois do 202

**Decisão:** a API não recebe o arquivo; `TaskQueue` checa depois da resposta.

**Por quê:** arquivo grande no event loop = latência compartilhada + superfície de malware no disco. Container `read_only` reforça isso.

**Trade-off:** a fila é in-process. Se o processo morrer logo após o `202`, a checagem pode não rodar. Em produção de verdade: fila durável (SQS, Redis streams) e object storage com lifecycle.

### 10. OAuth code + PKCE; erro sem redirect

**Decisão:** `redirect_uri` exata, `state` obrigatório, scopes na allowlist, segredo só no body, erro em JSON.

**Por quê:** open redirect + implicit flow são clássicos de “API quase OAuth”.

**Trade-off:** authorize sem tela HTML rica de consentimento — o user já está autenticado via Bearer. Em produto consumer, dá pra adicionar UI sem afrouxar as validações.

### 11. Admin = role + sessão própria + IP na allowlist

**Decisão:** lista vazia = ninguém; `X-Forwarded-For` só com `TRUST_PROXY`.

**Por quê:** token OAuth de terceiro não deveria administrar a plataforma. IP reduz admin logado de rede aleatória.

**Trade-off:** admin viajando precisa de VPN/bastion. Pra superfície privilegiada, isso é feature, não bug.

### 12. Container endurecido + TLS na borda

**Decisão:** non-root, `read_only`, `cap_drop: ALL`, `no-new-privileges`, Caddy com TLS moderno e HSTS.

**Por quê:** defesa em profundidade se o processo for comprometido.

**Trade-off:** debug em prod fica mais chato. Ok: `/tmp` em tmpfs e log no stdout.

### 13. Observabilidade sem logar segredo

**Decisão:** logs estruturados + `redactSensitive` + alerta só em evento de alto sinal (jail, reuso, sonda…).

**Por quê:** log com token = incidente. Alertar em *todo* 401 = fadiga de alerta.

**Trade-off:** `src/ids.ts` é sensor de app, não IDS de rede. Suricata/Wazuh na borda continuam fazendo falta (ver `MONITORING.md`).

### 14. CI faz parte do desenho

**Decisão:** typecheck + eslint-security + testes de acesso/OAuth/JWT + `npm audit` + build de imagem; Dependabot; CODEOWNERS contra self-approval.

**Por quê:** controle sem teste some no próximo refactor.

**Trade-off:** schema breaking precisa de plano próprio (`DEPLOYMENT.md`).

---

## Perguntas que alguém sênior faria sob “muito usuário”

1. **CPU de auth:** `scrypt` forte protege senha e limita logins por núcleo. Só escala horizontal depois de mover sessão/rate-limit pra store compartilhado — senão cada réplica dilui a defesa.
2. **Escrita no SQLite:** refresh e audit são write. Olha latência de `/v1/auth/*` e o tamanho do arquivo; planeja Postgres antes do marketing scale.
3. **DDoS L3/L4:** rate limit do app **não** basta. Precisa de CDN/WAF/Caddy na frente.
4. **NAT grande:** um IP “legítimo” compartilhado pode bater no teto. Métrica por rota + override operacional ajudam.
5. **Tempestade de alerta:** credential stuffing gera milhares de jail; o lado do webhook precisa deduplicar/agregar.
6. **Backup:** volume Docker do SQLite é ponto único de falha. Backup + restore ensaiado, ou banco gerenciado com PITR.
7. **Rotação de segredo:** trocar JWT secret invalida access na hora (ok, TTL curto). Trocar chave de cifra pede dual-read.

## O que este projeto *não* tenta ser

- Multi-região ativo-ativo
- IdP completo (Keycloak, Cognito, Auth0)
- Anti-DDoS de rede
- Data warehouse / analytics em tempo real

A proposta é ser uma **referência auditável** de API REST endurecida: cada controle OWASP mapeado em `SECURITY.md`, exercitado em `test/`, e justificado aqui.

## Mapa rápido: preocupação → código

| Preocupação | Onde olhar |
| --- | --- |
| Pipeline HTTP e headers | `src/http/guards.ts` |
| Catálogo / auth obrigatória | `src/http/registrar.ts`, `test/access.test.ts` |
| JWT | `src/jwt.ts` |
| Login, jail, reuso de refresh | `src/services/session.ts` |
| OAuth | `src/services/oauth.ts` |
| Limites | `src/rate-limit.ts`, `src/config.ts` |
| PII / senha | `src/crypto.ts` |
| Upload async | `src/routes/uploads.ts`, `src/queue.ts` |
| Deploy / TLS | `docker-compose.yml`, `deploy/Caddyfile`, `docs/DEPLOYMENT.md` |
| Logs / alertas | `src/monitor.ts`, `docs/MONITORING.md` |
