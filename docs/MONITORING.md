# Monitoramento

Cada processo escreve JSON no stdout com o campo `service: "secure-api"`. Um colector (Fluent Bit, agente do CloudWatch, Filebeat) junta isso num sítio só. Este repositório é um serviço; o formato é o contrato para os outros.

## O que é registado

- `http_request`: método, rota (o template, não a query string), status, duração, IP, `request_id`
- `security`: tipo e uma frase fixa escrita pelo servidor
- `http_error`: só o código `INTERNAL` e o `request_id`

Não entra no log: senha, access token, refresh token, `client_secret`, authorization code, `code_verifier`, e-mail, nome, corpo do pedido, stack trace. `redactSensitive` é a segunda barreira, caso algum objeto passe pelo logger.

O header `x-request-id` volta na resposta para correlacionar com o log.

## Alertas

`recordSecurity` grava o evento em `audit_events` e chama o sink. Com `ALERT_WEBHOOK_URL` (HTTPS), o sink faz POST `{ "text": "..." }` no formato de incoming webhook do Slack. SMS, e-mail e PagerDuty ficam desse lado do webhook, não dentro da API.

Eventos que disparam alerta: conta presa, IP preso, reuso de refresh token, reuso de authorization code, sonda (path traversal, XXE, SQL) e registo de cliente OAuth.

`GET /v1/admin/audit-events` mostra os mesmos eventos para um admin cujo IP está na allowlist. A resposta não inclui senha nem token.

## IDS

`src/ids.ts` é um sensor da aplicação: recusa o pedido e alerta. Não substitui um IDS/IPS de rede. Na borda, Suricata ou Wazuh devem ver o tráfego que nem chega ao Node, e o SIEM deve consumir o JSON de `security`. O contentor já nasce sem capability extra, o que limita o que um processo comprometido consegue fazer no host.
