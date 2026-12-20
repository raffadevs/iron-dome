# Referência da API e do protocolo do canal

## Rotas internas do escudo

Todas começam com `/__escudo/` e **nunca** são encaminhadas à aplicação.

| Método | Rota | Autenticação | Descrição |
|---|---|---|---|
| `POST` | `/__escudo/canal/handshake` | Nenhuma (limite de 10/min por IP) | Cria uma sessão do canal seguro |
| `GET` | `/__escudo/admin/eventos?limite=N` | `X-Escudo-Admin` | Últimos N eventos (1 a 1000, padrão 100), do mais novo para o mais antigo |
| `GET` | `/__escudo/admin/auditoria/verificar` | `X-Escudo-Admin` | Recalcula a cadeia de hashes |
| `GET` | `/__escudo/admin/estatisticas` | `X-Escudo-Admin` | Contadores por tipo de evento, IPs banidos, sessões ativas |
| `POST` | `/__escudo/admin/reiniciar-contadores` | `X-Escudo-Admin` | Zera reputação e limites (usado pelo harness entre os ataques) |

Sem `escudo.admin.token` configurado, todas as rotas `admin` respondem **404**.

## Protocolo do canal seguro · versão 1

### Handshake

**Requisição**

```http
POST /__escudo/canal/handshake HTTP/1.1
Content-Type: application/json

{"chavePublica": "<Base64 da chave pública P-256 no formato raw não comprimido (65 bytes: 0x04 ‖ X ‖ Y)>"}
```

**Resposta 200**

```json
{
  "sessaoId": "sB1q7m0Wk3dYV2oLx9fN4A",
  "chavePublicaServidor": "BHk1...65 bytes em Base64...",
  "sal": "q3Lm...16 bytes em Base64...",
  "expiraEm": 1766254500000,
  "janelaTempoMs": 30000
}
```

| Campo | Tipo | Significado |
|---|---|---|
| `sessaoId` | string Base64url, 128 bits | Identificador da sessão |
| `chavePublicaServidor` | string Base64, 65 bytes | Chave pública efêmera do escudo (raw não comprimido) |
| `sal` | string Base64, 16 bytes | Sal do HKDF, aleatório por sessão |
| `expiraEm` | número, ms desde 1970 (UTC) | Fim da validade (15 min por padrão) |
| `janelaTempoMs` | número | Diferença máxima de relógio aceita |

Erros: **400** chave ausente, não Base64, com tamanho errado ou fora da curva;
**429** limite de handshakes; **503** teto de sessões atingido.

### Derivação da chave

```text
segredo   = ECDH(privada_cliente, chavePublicaServidor)          // 32 bytes, coordenada X
chaveHmac = HKDF-SHA256(
              IKM  = segredo,
              salt = sal,
              info = UTF-8("iron-dome/v1/hmac|" + sessaoId),
              L    = 32)
```

### Assinatura de cada requisição

```text
canonico = MÉTODO_EM_MAIÚSCULAS        + "\n" +
           CAMINHO_E_QUERY_COMO_ENVIADOS + "\n" +     // ex.: /api/protegido/pedidos?origem=web
           TIMESTAMP_MS                + "\n" +
           NONCE                       + "\n" +
           Base64(SHA-256(corpo))                     // corpo vazio = SHA-256 de zero bytes

assinatura = Base64(HMAC-SHA256(chaveHmac, UTF-8(canonico)))
```

| Cabeçalho | Valor |
|---|---|
| `X-Escudo-Sessao` | `sessaoId` |
| `X-Escudo-Timestamp` | milissegundos desde 1970, em texto |
| `X-Escudo-Nonce` | 16 a 64 caracteres, aleatório e nunca repetido na sessão (recomendado: 16 bytes em Base64url) |
| `X-Escudo-Assinatura` | `assinatura` |

O `User-Agent` precisa ser o mesmo do handshake (configurável em `escudo.canal.vincular-user-agent`).

### Respostas de recusa

| Situação | Status | Cabeçalho extra | Evento |
|---|---|---|---|
| Cabeçalhos ausentes, tempo fora da janela, assinatura errada | 401 | — | `ASSINATURA_INVALIDA` |
| Sessão desconhecida, expirada ou de outro User-Agent | 401 | `X-Escudo-Renovar-Sessao: 1` | `SESSAO_INVALIDA` |
| Nonce repetido | 401 | — | `REPLAY_DETECTADO` |

Ao receber `X-Escudo-Renovar-Sessao: 1`, o cliente deve refazer o handshake e reenviar a
requisição **com nova assinatura e novo nonce**.

### Vetor de teste

Use para conferir uma implementação nova do protocolo:

| Entrada | Valor |
|---|---|
| segredo (32 bytes) | `000102…1f` (bytes 0 a 31) |
| sal (16 bytes) | `a0a0…a0` |
| sessaoId | `sessao-teste` |
| método, caminho | `POST`, `/api/protegido/pedidos?x=1` |
| timestamp, nonce | `1766253600000`, `AAAAAAAAAAAAAAAAAAAAAA` |
| corpo | `{"produtoId":1}` |
| **hash do corpo** | `aW47I2DeVyNM67ZmgBedYMWDYtI6f1BWLVFWpF3Ud9M=` |
| **assinatura esperada** | `ufgqi4RZCpF9BtzH5QF+aICVaOzXILOXDxM0f+tK5uE=` |

## Formato das respostas de bloqueio

RFC 9457 (`application/problem+json`, sucessora da RFC 7807):

```json
{ "type": "about:blank", "title": "Requisição bloqueada", "status": 403, "incidente": 41 }
```

| Status | Título | Causa |
|---|---|---|
| 401 | Requisição não autenticada | Canal seguro |
| 401 | Não autorizado | Token admin |
| 403 | Requisição bloqueada | WAF |
| 403 | Acesso temporariamente bloqueado | IP banido (+ `Retry-After`) |
| 404 | Não encontrado | Source map ou rota interna |
| 413 | Corpo grande demais | Mais de `escudo.corpo-max-bytes` |
| 429 | Muitas requisições | Limite de taxa (+ `Retry-After`) |
| 5xx | Erro interno | Erro da aplicação mascarado |
| 502 | Aplicação indisponível | Upstream fora do ar |

## Cabeçalhos aplicados a toda resposta

```text
Content-Security-Policy: default-src 'self'; script-src 'self'; ... frame-ancestors 'none'; form-action 'self'
Strict-Transport-Security: max-age=31536000; includeSubDomains
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
X-XSS-Protection: 0
```

Os mesmos cabeçalhos vindos da aplicação são descartados: o escudo é a fonte da verdade.

## Formato do evento de auditoria

```json
{
  "sequencia": 41,
  "instante": "2026-12-20T18:03:12.481Z",
  "tipo": "WAF_BLOQUEIO",
  "ip": "203.0.113.7",
  "metodo": "GET",
  "caminho": "/produtos",
  "detalhe": "pontuacao=5 regras=SQLI-002@QUERY",
  "hashAnterior": "9f2c…",
  "hash": "4ab1…"
}
```

`hash = SHA-256(sequencia ␟ instante ␟ tipo ␟ ip ␟ metodo ␟ caminho ␟ detalhe ␟ hashAnterior)`,
em que ␟ é o caractere U+001F.
