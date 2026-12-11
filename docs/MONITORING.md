# Monitoramento

Cada processo joga log JSON no **stdout**, com `service: "secure-api"`. Aí um coletor (Fluent Bit, CloudWatch, Filebeat…) junta tudo num lugar só. Este repo é **um** serviço; o formato do log é o “contrato” com o resto da pilha.

## O que a gente registra

- `http_request`: método, rota (o template, não a query string), status, duração, IP, `request_id`
- `security`: tipo do evento + uma frase fixa escrita pelo servidor
- `http_error`: só o código `INTERNAL` e o `request_id`

**O que não entra no log** (de propósito): senha, access token, refresh, `client_secret`, authorization code, `code_verifier`, e-mail, nome, body do request, stack trace.

Tem ainda o `redactSensitive` como segunda barreira, caso algum objeto estranho passe pelo logger.

O header `x-request-id` volta na resposta pra você correlacionar com o log.

## Alertas

Quando rola um evento de segurança relevante, `recordSecurity` grava em `audit_events` e chama o sink de alerta.

Se você configurar `ALERT_WEBHOOK_URL` (HTTPS), a API faz POST no formato de incoming webhook do Slack (`{ "text": "..." }`). SMS, e-mail, PagerDuty etc. ficam **do outro lado** do webhook — não dentro do código da API.

O que dispara alerta, entre outras coisas:

- conta travada
- IP travado
- reuso de refresh token
- reuso de authorization code
- sonda (path traversal, XXE, SQL…)
- registro de cliente OAuth

Admin com IP na allowlist pode ver os eventos em `GET /v1/admin/audit-events`. A resposta **não** traz senha nem token.

## IDS (o que tem e o que não tem)

`src/ids.ts` é um **sensor da aplicação**: recusa o pedido suspeito e alerta. Isso **não** substitui IDS/IPS de rede.

Na borda, Suricata ou Wazuh deveriam ver o tráfego que nem chega no Node. O SIEM consome o JSON de `security`. E o container já nasce sem capability extra, o que limita o estrago se o processo for comprometido.
