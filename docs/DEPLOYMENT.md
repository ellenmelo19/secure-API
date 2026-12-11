# Deploy e rollback

A API escuta HTTP só na rede interna. Quem fala com a internet é o Caddy, com TLS 1.2+ e HSTS. O `docker-compose.yml` não publica a porta 3000.

`TRUST_PROXY=true` só é seguro nesse desenho. Se a porta da API vazar para a rede, um cliente forja `X-Forwarded-Proto` e `X-Forwarded-For`.

## O que o contentor faz

- processo roda como `node`, não como root
- sistema de arquivos raiz só de leitura
- `no-new-privileges` e todas as capabilities removidas na API
- volume `/data` para o SQLite
- healthcheck em `/health`, que não exige TLS porque só existe na rede interna

Pilha não executável (NX) é propriedade do kernel e do runtime do Node na imagem oficial. O contentor não adiciona binários setuid e não serve upload no disco da API.

Diretório listável não existe: a API não tem servidor de ficheiros e o Caddy não usa `file_server`.

## Segredos

Gere com `npm run gen:secrets` e passe por variável de ambiente ou por um secret manager. Não grave segredo na imagem.

Em produção o processo recusa `DEBUG`, `APP_DEBUG`, TTL de access token acima de 15 minutos, refresh acima de 24 horas e chave curta.

## Publicar uma versão

```powershell
.\scripts\deploy.ps1
```

O script guarda o SHA atual em `.deploy/current-sha`, etiqueta a imagem como `secure-api:<sha>` e também como `secure-api:current`, e sobe o Compose sem rebuild na segunda etapa. A imagem anterior fica no Docker, apontada por `.deploy/previous-sha`.

## Voltar atrás

```powershell
.\scripts\rollback.ps1 -PreviousSha <sha-anterior>
```

Isso só retiqueta uma imagem que já existe e sobe de novo. Não há migração destrutiva: o schema SQLite deste serviço só cria tabelas `IF NOT EXISTS`. Se uma versão futura mudar o schema, a migração precisa ser expansiva (coluna nova nullable) para o rollback do processo continuar a ler o ficheiro.

Confirme `/health` e um login de teste antes de considerar o rollback concluído.
