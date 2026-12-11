# Deploy e rollback

Em produção a API escuta HTTP **só na rede interna**. Quem fala com a internet é o **Caddy**, com TLS 1.2+ e HSTS. O `docker-compose.yml` **não publica** a porta 3000 — e isso importa.

`TRUST_PROXY=true` só é seguro nesse desenho. Se a porta da API vazar pra rede, alguém consegue forjar `X-Forwarded-Proto` e `X-Forwarded-For`.

## O que o container faz

- processo roda como usuário `node`, **não** como root
- sistema de arquivos raiz é **somente leitura**
- `no-new-privileges` e todas as capabilities removidas
- volume `/data` pro SQLite
- healthcheck em `/health` (sem exigir TLS, porque só existe na rede interna)

Pilhas não executáveis (NX) vêm do kernel/runtime da imagem oficial do Node. A gente não coloca binário setuid e não serve upload no disco da API.

Também não tem “listar pasta”: a API não é servidor de arquivos e o Caddy não usa `file_server`.

## Segredos

Gera com `npm run gen:secrets` e passa por variável de ambiente (ou secret manager). **Não** grava segredo dentro da imagem Docker.

Em produção o processo recusa:

- `DEBUG` / `APP_DEBUG`
- access token com TTL absurdo (> 15 min)
- refresh longo demais (> 24h)
- chave curtinha / placeholder

## Publicar uma versão

```powershell
.\scripts\deploy.ps1
```

O script:

1. guarda o SHA atual em `.deploy/current-sha`
2. tagueia a imagem como `secure-api:<sha>` e `secure-api:current`
3. sobe o Compose
4. deixa a imagem anterior apontada em `.deploy/previous-sha` (pra rollback)

## Voltar atrás

```powershell
.\scripts\rollback.ps1 -PreviousSha <sha-anterior>
```

Isso só retagueia uma imagem que **já existe** e sobe de novo. Não tem migração destrutiva por enquanto: o schema SQLite só faz `CREATE TABLE IF NOT EXISTS`.

Se um dia o schema mudar de verdade, a migração precisa ser **expansiva** (ex.: coluna nova nullable), senão o rollback do processo não consegue ler o arquivo antigo.

Antes de comemorar o rollback: confere `/health` e faz um login de teste.
