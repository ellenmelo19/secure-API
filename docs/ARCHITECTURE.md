# Arquitetura, decisões e trade-offs

Este documento explica **o que o sistema faz**, **por que foi desenhado assim** e **onde ele deixa de escalar sem mudança**. O domínio (pedidos) é deliberadamente pequeno: a complexidade está nos controles de segurança, não no negócio.

## Visão em camadas

```mermaid
flowchart TB
  subgraph clients [Clientes]
    Browser[SPA / browser]
    Mobile[App móvel]
    Partner[Cliente OAuth]
  end

  subgraph edge [Borda]
    Caddy[Caddy TLS 1.2+ HSTS]
    CDN[CDN de uploads]
  end

  subgraph runtime [Rede interna]
    API[Fastify secure-api]
    SQLite[(SQLite /data)]
    Queue[TaskQueue in-process]
  end

  subgraph ops [Operação]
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
  API -->|"URL pré-assinada / metadados"| CDN
  API --> Logs
  Logs --> Collector
  Collector --> SIEM
  API -->|"ALERT_WEBHOOK_URL"| Alerts
  IDSNet -.->|"tráfego que nem chega ao Node"| Caddy
```

Pontos importantes desse desenho:

- A porta `3000` **não é publicada**. Só o Caddy fala com a internet; `TRUST_PROXY=true` só é seguro nesse arranjo.
- Upload **não atravessa** o processo Node: a API valida metadados, devolve `202` + URL do CDN e agenda verificação assíncrona.
- Logs são o contrato operacional. A API não embute Elasticsearch; ela emite JSON redigido e deixa o colector/SIEM fazer o resto.

## Pipeline de um pedido HTTP

```mermaid
flowchart LR
  A[Pedido] --> B[Headers de segurança]
  B --> C{HTTPS?}
  C -->|não em prod| X1[403]
  C -->|ok| D{Basic Auth?}
  D -->|sim| X2[401]
  D -->|não| E{Query sensível / sonda IDS?}
  E -->|sim| X3[400 + alerta]
  E -->|não| F[Rate limit IP]
  F -->|estourou| X4[429]
  F -->|ok| G{Accept JSON?}
  G -->|não| X5[406]
  G -->|ok| H{Rota no catálogo?}
  H -->|método errado| X6[405 Allow]
  H -->|auth necessária| I[JWT HS256 fixo no backend]
  I -->|inválido / revogado| X7[401]
  I -->|ok| J[Handler + Zod]
  H -->|pública| J
  J --> K[Resposta tipada + códigos HTTP correctos]
```

O catálogo de rotas (`src/catalog.ts` + `createRegistrar`) é a fonte da verdade: cada endpoint declara se é `public`, `user` ou `admin`. Os testes em `test/access.test.ts` quebram se uma rota nova aparecer sem autenticação.

## Sessão: JWT curto + refresh opaco

```mermaid
sequenceDiagram
  participant C as Cliente
  participant A as API
  participant DB as SQLite

  C->>A: POST /v1/auth/login
  A->>DB: HMAC(email) + scrypt(password)
  alt falhas >= 5 ou IP preso
    A-->>C: 423 Locked + Retry-After
  else ok
    A->>DB: grava refresh hash SHA-256 + família
    A-->>C: access JWT 5m + refresh opaco 1h
  end

  C->>A: API call Bearer access
  A->>A: jwtVerify alg=HS256 (servidor fixa alg)
  A->>DB: jti revogado?
  A-->>C: recurso em /v1/me/...

  C->>A: POST /v1/auth/refresh
  A->>DB: rotaciona refresh; reuso revoga família
  A-->>C: novo par de tokens
```

Por que não um único JWT longo? Porque **revogação** e **detecção de roubo** pedem estado no servidor. O access token continua sem estado e curto; o refresh é opaco, hasheado, rotacionado e rastreável por família.

## OAuth (authorization code + PKCE)

```mermaid
sequenceDiagram
  participant U as Utilizador autenticado
  participant A as API
  participant App as Cliente confidencial

  App->>U: redireciona para authorize
  U->>A: GET /v1/oauth/authorize + state + PKCE S256
  A->>A: valida redirect_uri exacta, scope, response_type=code
  A-->>U: 302 só se sucesso (erro = JSON, sem open redirect)
  U->>App: ?code&state
  App->>A: POST /v1/oauth/token + client_secret + code_verifier
  A-->>App: access token com scope + cid
```

`response_type=token` (implicit) é recusado de propósito: o token não deve viver no fragmento do browser.

---

## Decisões e trade-offs

### 1. Domínio pequeno, superfície de segurança grande

**Decisão:** pedidos em `/v1/me/orders`, auth, OAuth e upload — e só.

**Porquê:** um “marketplace completo” esconderia a intenção didática e operacional. Revisores e recrutadores conseguem auditar *cada* controle em poucas horas.

**Trade-off:** não demonstra padrões de domínio ricos (CQRS, sagas, multi-tenant billing). Isso é consciente.

### 2. Fastify + TypeScript + Zod

**Decisão:** Fastify para hooks e parsers explícitos; Zod na borda do handler.

**Porquê:** queremos **recusar XML/YAML antes de parsear** (anti-XXE), limitar body a 16 KiB, e falhar com 415/406/405 de forma uniforme. Frameworks “mágicos” com muitos parsers ligados por omissão trabalham contra esse objectivo.

**Trade-off:** mais código de infraestrutura do que um CRUD gerado. Vale a pena porque a infraestrutura *é* o produto deste repositório.

### 3. SQLite embutido (`node:sqlite`)

**Decisão:** um ficheiro em `/data`, schema `IF NOT EXISTS`, SQL parametrizado.

**Porquê:** zero ops de base para demo/lab, transações reais (refresh rotation, reuse detection), e deploy/rollback simples.

**Trade-off sob carga:**

| Cenário | O que acontece |
| --- | --- |
| Muitos leitores | SQLite aguenta bem leituras concorrentes no mesmo processo |
| Muitos writers (login, refresh, orders) | Um writer de cada vez → latência sobe, filas no event loop |
| Várias réplicas da API | **Não funciona** sem partilhar o volume ou mudar de motor: cada pod teria DB diferente; rate limit e refresh deixam de ser globais |
| Pico de registos/login | `scrypt` (N alto em produção) satura CPU antes do disco |

**Caminho sénior de evolução:** Postgres (ou outro motor com pool) + rate limit em Redis + sticky ou store partilhado para refresh. O schema e os serviços (`session`, `oauth`) já isolam a persistência atrás de `AppDatabase`, o que reduz o custo da troca.

### 4. Access JWT (HS256) + refresh opaco com rotação

**Decisão:** payload mínimo (`sub`, `jti`, `iss`, `aud`, `iat`, `exp`; OAuth acrescenta `scope`/`cid`). Segredo ≥ 32 bytes. Algoritmo **fixado no `jwtVerify`**, nunca lido do header para escolher a via.

**Porquê:**

- TTL curto (5 min, teto 15 em prod) limita a janela se o token vazar.
- Sem PII no JWT → menos dano se o token for logado por engano num proxy.
- Refresh opaco permite invalidar e detectar reuso (token roubado apresentado em paralelo).

**Trade-off:** cada refresh é write na DB; clientes mal escritos que refrescam em loop geram carga. Mitigação: rate limit específico em `/v1/auth/refresh` e `/v1/oauth/token`.

**Alternativa rejeitada:** só JWT longo sem refresh — simples, mas quase sem revogação útil até expirar.

### 5. Jail de login (conta + IP) e timing de password

**Decisão:** 5 falhas → conta 15 min; teto separado por IP; verificação com hash dummy quando o e-mail não existe (anti user-enumeration por timing grosseiro).

**Porquê:** brute force de senha é barato sem teto; lock só por conta deixa o atacante rodar milhares de e-mails.

**Trade-off:** IP partilhado (NAT corporativo, CGNAT móvel) pode prender inocentes. Em produto real: CAPTCHA progressivo, allowlist, ou lock por fingerprint de dispositivo além do IP. Aqui o IP é honesto e auditável.

### 6. Cifrar PII em repouso; hashear senha (nunca cifrar para “guardar”)

**Decisão:** e-mail/nome com AES-256-GCM; lookup por HMAC do e-mail; senha só `scrypt`.

**Porquê:** cifra reversível em senha é anti-padrão. HMAC permite login sem índice em texto claro.

**Trade-off:** rotação de `LOOKUP_HMAC_KEY` / `DATA_ENCRYPTION_KEY` exige re-cifra offline. Documentado como custo de ter PII protegida no disco.

### 7. `/v1/me/...` e UUID, nunca `/users/242/orders`

**Decisão:** o identificador do dono vem do token, não da URL.

**Porquê:** IDs sequenciais + ID na URL convidam IDOR. UUID reduz enumeração de recursos.

**Trade-off:** URLs “admin vê pedido de outro user” precisam de rotas admin explícitas e autorizadas — e isso é bom: força decisão consciente de autorização.

### 8. Rate limit in-memory por processo

**Decisão:** janela fixa em `Map` no processo (`RateLimiter`).

**Porquê:** suficiente para lab e para uma única instância atrás do Caddy; zero dependência.

**Trade-off sob muitas réplicas:** cada pod tem o seu contador → o limite efectivo multiplica-se por N. Sob um único processo com pico enorme, o `Map` cresce com IPs distintos (risco de memória se não houver eviction periódica — hoje as chaves vivem até o processo reiniciar ou a janela ser substituída no próximo `consume`).

**Evolução:** Redis / Envoy / API gateway na borda. A borda continua a ser o sítio certo para absorver DDoS volumétrico; este limiter é **proteção de aplicação**, não anti-DDoS de rede.

### 9. Upload via CDN + fila pós-202

**Decisão:** a API não recebe o ficheiro; `TaskQueue` corre verificação depois da resposta.

**Porquê:** ficheiros grandes no event loop = latência partilhada e superfície de malware no disco da API. Contentor `read_only` reforça isso.

**Trade-off:** a fila é in-process: se o processo morrer após o `202`, a verificação pode não correr. Em produção real: fila durável (SQS, Redis streams) e object storage com lifecycle.

### 10. OAuth code + PKCE; erro sem redirect

**Decisão:** validar `redirect_uri` exacta; `state` obrigatório; scopes allowlisted; segredo só no body do token; erros em JSON.

**Porquê:** open redirect + implicit flow são falhas clássicas em APIs “quase OAuth”.

**Trade-off:** UX de authorize sem ecrã HTML de consentimento rico — o utilizador já está autenticado via Bearer. Para produto consumer, acrescentar UI de consentimento sem relaxar as validações.

### 11. Admin só com role + sessão própria + IP allowlist

**Decisão:** lista vazia = ninguém; `X-Forwarded-For` só com `TRUST_PROXY`.

**Porquê:** token OAuth de terceiro não deve administrar a plataforma; IP reduz roubo de sessão admin de redes arbitrárias.

**Trade-off:** admin em viagem precisa de VPN/bastion. Isso é feature, não bug, para superfície privilegiada.

### 12. Contentor endurecido e TLS na borda

**Decisão:** non-root, `read_only`, `cap_drop: ALL`, `no-new-privileges`, Caddy com TLS moderno e HSTS.

**Porquê:** defesa em profundidade se o processo for comprometido.

**Trade-off:** debugging em produção é mais chato (sem shell privilegiado, sem gravar no rootfs). Aceitável: usa-se `/tmp` tmpfs e logs no stdout.

### 13. Observabilidade sem logar segredos

**Decisão:** `http_request` / `security` / `http_error` estruturados; `redactSensitive`; alertas por webhook em eventos de alto sinal (jail, reuse de refresh/code, sondas).

**Porquê:** log com token = incidente. Alertar em *todo* 401 gera fadiga.

**Trade-off:** `src/ids.ts` é sensor de aplicação, não IDS de rede. Documentado em `MONITORING.md`: Suricata/Wazuh na borda continuam necessários.

### 14. CI como parte do desenho

**Decisão:** typecheck + eslint-security + testes de acesso/OAuth/JWT + `npm audit` + build de imagem; Dependabot; CODEOWNERS anti self-approval.

**Porquê:** controle que não tem teste some no próximo refactor.

**Trade-off:** PRs pequenos pedem disciplina. Rollback por retag de imagem assume migrações expansivas — schema breaking precisa de plano à parte (`DEPLOYMENT.md`).

---

## O que um sénior pergunta sob “muitos utilizadores”

1. **CPU de auth:** `scrypt` forte protege senhas e limita logins/s por núcleo. Escale horizontalmente *só depois* de mover a sessão/rate-limit para store partilhado; senão cada réplica dilui as defesas.
2. **Escrita SQLite:** refresh rotation e audit events são writes. Monitore latência de `/v1/auth/*` e tamanho do ficheiro; planeie Postgres antes do marketing scale.
3. **DDoS L3/L4:** rate limit da app não basta. CDN/WAF/Caddy na frente, SYN cookies, e burstable capacity na borda.
4. **Hot key de rate limit:** um IP legítimo atrás de NAT grande pode bater no teto — métricas por rota + override operacional.
5. **Fan-out de alertas:** jail em credential stuffing gera milhares de eventos; o sink deve deduplicar/agregar no lado do webhook (Slack rate limits).
6. **RTO/RPO:** volume Docker de SQLite é single point of failure. Backup do ficheiro + ensaio de restore; ou motor gerido com PITR.
7. **Segredo e rotação:** JWT secret trocado invalida access tokens imediatamente (ok, TTL curto); rotação de encryption keys precisa de dual-read.

## O que este projecto *não* pretende ser

- Multi-região activo-activo
- Substituição de IdP completo (Keycloak, Cognito, Auth0)
- Anti-DDoS de rede
- Data warehouse / analytics em tempo real

Ele pretende ser uma **referência auditável** de API REST endurecida: cada controlo OWASP mapeado em `SECURITY.md`, exercitado em `test/`, e justificado aqui.

## Mapa rápido código → preocupação

| Preocupação | Onde olhar |
| --- | --- |
| Pipeline HTTP e headers | `src/http/guards.ts` |
| Catálogo / auth obrigatória | `src/http/registrar.ts`, `test/access.test.ts` |
| JWT | `src/jwt.ts` |
| Login, jail, refresh reuse | `src/services/session.ts` |
| OAuth | `src/services/oauth.ts` |
| Limites | `src/rate-limit.ts`, `src/config.ts` |
| PII / password | `src/crypto.ts` |
| Upload async | `src/routes/uploads.ts`, `src/queue.ts` |
| Deploy / TLS | `docker-compose.yml`, `deploy/Caddyfile`, `docs/DEPLOYMENT.md` |
| Logs / alertas | `src/monitor.ts`, `docs/MONITORING.md` |
