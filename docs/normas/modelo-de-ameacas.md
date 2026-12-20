# Modelo de ameaças

Método: **diagrama de fluxo de dados (DFD) com fronteiras de confiança** e análise
**STRIDE** por elemento, seguindo as quatro perguntas do Threat Modeling Manifesto:
o que estamos construindo, o que pode dar errado, o que vamos fazer a respeito, e se fizemos
um bom trabalho.

## 1. O que estamos construindo

```mermaid
flowchart LR
    subgraph f0["Fronteira 0 · Internet (não confiável)"]
        u(["Usuário<br/>entidade externa"])
        x(["Atacante<br/>entidade externa"])
    end

    subgraph f1["Fronteira 1 · Navegador do usuário (parcialmente confiável)"]
        js["Código do frontend<br/>processo"]
        k[("Chave HMAC<br/>não extraível")]
    end

    subgraph f2["Fronteira 2 · escudo-proxy (confiável)"]
        p1["Filtros de entrada<br/>processo"]
        p2["Canal / sessões<br/>processo"]
        d1[("Sessões, nonces,<br/>baldes, reputação")]
        d2[("Auditoria<br/>encadeada")]
    end

    subgraph f3["Fronteira 3 · Rede interna"]
        app["Aplicação<br/>processo"]
    end

    adm(["Administrador"])
    siem(["SIEM"])

    u --> js
    js <--> k
    js -- "DF1 handshake" --> p2
    js -- "DF2 requisições assinadas" --> p1
    x -- "DF3 tráfego hostil" --> p1
    p1 --> p2
    p2 <--> d1
    p1 -- "DF4 eventos" --> d2
    p1 -- "DF5 tráfego aprovado" --> app
    app -- "DF6 respostas" --> p1
    adm -- "DF7 token admin" --> p1
    d2 -- "DF8 log" --> siem
```

## 2. O que pode dar errado · STRIDE

| ID | Elemento | STRIDE | Ameaça | CWE |
|---|---|---|---|---|
| T1 | DF3 → aplicação | Tampering / Elevation | SQL injection, comandos, JNDI | CWE-89, CWE-78, CWE-917 |
| T2 | DF6 → navegador | Tampering | XSS refletido pela aplicação | CWE-79 |
| T3 | DF3 | Information disclosure | Path traversal, SSRF para metadados de nuvem | CWE-22, CWE-918 |
| T4 | DF2 | Spoofing | Robô imita o frontend depois de estudar o bundle | CWE-345 |
| T5 | DF2 | Tampering | Alteração de valores numa requisição capturada | CWE-345, CWE-353 |
| T6 | DF2 | Repudiation / Tampering | Replay de uma requisição válida | CWE-294 |
| T7 | DF1 | Information disclosure | Invalid curve attack para extrair a chave privada do servidor | CWE-20 |
| T8 | DF1, d1 | Denial of service | Inundação de handshakes ou de nonces para esgotar memória | CWE-770 |
| T9 | DF3 | Spoofing | Força bruta e credential stuffing no login | CWE-307 |
| T10 | DF6 | Information disclosure | Stack trace, versão do servidor, source maps | CWE-209, CWE-200, CWE-540 |
| T11 | js | Information disclosure | Leitura do código do frontend (engenharia reversa) | CWE-540 |
| T12 | js | Tampering | Script injetado troca `fetch`/`crypto` para espionar | CWE-494 |
| T13 | Navegador | Tampering | Clickjacking com a página dentro de iframe | CWE-1021 |
| T14 | d2 | Repudiation / Tampering | Invasor apaga ou altera registros de auditoria | CWE-778 |
| T15 | DF7 | Spoofing / Elevation | Adivinhar o token admin | CWE-307, CWE-208 |
| T16 | DF3 | Denial of service | ReDoS com entrada gigante | CWE-1333 |
| T17 | DF3 | Spoofing | `X-Forwarded-For` falso para escapar de limites | CWE-348 |

## 3. O que vamos fazer a respeito

| Ameaça | Controle | Onde | Comprovação |
|---|---|---|---|
| T1 | WAF normalizado (SQLI-*, CMD-*, JNDI-*) | `waf/` | `MotorWafTest`, INJ-01 a 04, 09, 10 |
| T2 | WAF (XSS-*), CSP no painel | `waf/`, `CabecalhosSeguranca` | INJ-05 a 07 |
| T3 | WAF (PATH-*, SSRF-*) | `waf/` | INJ-08 |
| T4 | Canal ECDH + HMAC, sem segredo no código | `canal/` | API-01, API-04 |
| T5 | Hash do corpo e caminho na assinatura | `ServicoCanal.textoCanonico` | API-03 |
| T6 | Nonce de uso único + janela de 30 s | `ServicoCanal.validar` | API-02 |
| T7 | Validação do ponto na curva antes do ECDH | `Cripto.importarRaw` | `CriptoTest`, API-05 |
| T8 | Limite de handshake por IP, teto de sessões, nonce gravado só após assinatura válida, limpeza | `LimitadorTaxa`, `ServicoCanal` | `ServicoCanalTest` |
| T9 | Limite de 5/min em `/login` e banimento por reputação | `limite/`, `reputacao/` | BRU-01 |
| T10 | Mascaramento de 5xx, remoção de cabeçalhos, recusa de `.map` | `EncaminhadorProxy`, `FiltroEntrada` | EXP-01 a 03 |
| T11 | Ofuscação, sem source maps, nomes de arquivo neutros | `frontend/plugins/` | Job `frontend` do CI |
| T12 | Referências nativas capturadas cedo; detecção de funções adulteradas | `canalSeguro.ts`, `antiAdulteracao.ts` | `protecoes.test.ts` |
| T13 | `frame-ancestors 'none'`, `X-Frame-Options: DENY`, quebra de frame no cliente | `CabecalhosSeguranca`, `antiAdulteracao.ts` | EXP-04 |
| T14 | Cadeia de hashes + envio imediato para SIEM | `CadeiaAuditoria` | `CadeiaAuditoriaTest` |
| T15 | Comparação em tempo constante; 10 pontos de reputação por tentativa; painel desligável | `AdminController` | `EscudoIntegracaoTest.painelAdminExigeToken` |
| T16 | Corte em 16 KB; regras sem quantificadores aninhados | `MotorWaf` | `MotorWafTest.valorGiganteNaoTravaOMotor` |
| T17 | `X-Forwarded-For` ignorado por padrão; nginx sobrescreve | `ClienteIp`, `nginx.conf` | Revisão de configuração |

## 4. Fizemos um bom trabalho?

- O **harness no CI** reexecuta os ataques a cada mudança: se um controle regredir, o build quebra.
- Ameaças **aceitas** (risco residual) estão em [11 · Riscos](../arquitetura/11-riscos-e-debitos.md):
  XSS dentro do próprio frontend usando o canal (R3), perda de estado (R4).
- Revisar este modelo sempre que surgir um novo fluxo de dados (por exemplo, WebSocket) ou
  uma nova fronteira (por exemplo, Redis compartilhado).
