# 09 · Decisões de arquitetura

As decisões relevantes estão registradas como **ADRs** (Architecture Decision Records), no
formato proposto por Michael Nygard: contexto, decisão, consequências. Um ADR aceito não é
editado; se a decisão mudar, um novo ADR o substitui e o antigo passa a "Substituído".

| ADR | Decisão | Status |
|---|---|---|
| [0001](../adr/0001-proxy-reverso-independente.md) | Proteger por proxy reverso, independente da linguagem da aplicação | Aceito |
| [0002](../adr/0002-cadeia-de-filtros.md) | Organizar as defesas como cadeia de filtros ordenada | Aceito |
| [0003](../adr/0003-canal-ecdh-hkdf-hmac.md) | Canal assinado com ECDH P-256, HKDF e HMAC em vez de chave de API fixa | Aceito |
| [0004](../adr/0004-waf-pontuacao-de-anomalia.md) | WAF por pontuação de anomalia depois de normalizar a entrada | Aceito |
| [0005](../adr/0005-auditoria-encadeada.md) | Auditoria encadeada por SHA-256 | Aceito |
| [0006](../adr/0006-harness-por-evidencia.md) | Harness decide por evidência e serve de portão de CI | Aceito |
| [0007](../adr/0007-harness-sem-dependencias.md) | Harness em Java puro, sem dependências | Aceito |
| [0008](../adr/0008-respostas-opacas.md) | Respostas de bloqueio opacas, com número de incidente | Aceito |
| [0009](../adr/0009-estado-em-memoria.md) | Estado em memória na primeira versão | Aceito (revisão prevista) |
| [0010](../adr/0010-ofuscacao-e-sri-no-build.md) | Ofuscação e SRI como plugins de build, nesta ordem | Aceito |

```mermaid
flowchart LR
    d1["0001 · Proxy reverso"] --> d2["0002 · Cadeia de filtros"]
    d2 --> d4["0004 · WAF por pontuação"]
    d2 --> d3["0003 · Canal ECDH/HMAC"]
    d2 --> d8["0008 · Respostas opacas"]
    d8 --> d5["0005 · Auditoria encadeada"]
    d3 --> d10["0010 · Ofuscação + SRI"]
    d1 --> d6["0006 · Harness por evidência"]
    d6 --> d7["0007 · Harness sem dependências"]
    d3 & d5 --> d9["0009 · Estado em memória"]
```

Use o [modelo](../adr/modelo.md) para registrar uma nova decisão.
