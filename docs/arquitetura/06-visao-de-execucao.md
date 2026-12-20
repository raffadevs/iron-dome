# 06 · Visão de execução

Cenários escolhidos por serem os mais importantes para as metas de qualidade, ou os que mais
geram dúvida.

## 6.1 Requisição legítima atravessando a cadeia

```mermaid
sequenceDiagram
    autonumber
    participant C as Cliente
    participant FE as FiltroEntrada
    participant FR as FiltroReputacao
    participant FL as FiltroLimiteTaxa
    participant FW as FiltroWaf
    participant FA as FiltroAssinatura
    participant P as EncaminhadorProxy
    participant A as Aplicação

    C->>FE: GET /produtos?busca=teclado
    FE->>FE: aplica cabeçalhos de segurança
    FE->>FE: lê o corpo (até 1 MiB) em RequisicaoEmCache
    FE->>FR: segue
    FR->>FR: IP banido? não
    FR->>FL: segue
    FL->>FL: consome token do balde global
    FL->>FW: segue
    FW->>FW: normaliza e pontua (0 < 5)
    FW->>FA: segue
    FA->>FA: rota protegida? não
    FA->>P: segue
    P->>A: GET /produtos?busca=teclado + X-Forwarded-For
    A-->>P: 200 + Server, X-Powered-By
    P->>P: remove pistas de tecnologia e cabeçalhos gerenciados
    P-->>C: 200 com cabeçalhos do escudo
```

## 6.2 Ataque bloqueado pelo WAF e banimento por reputação

```mermaid
sequenceDiagram
    autonumber
    participant X as Atacante
    participant FR as FiltroReputacao
    participant FW as FiltroWaf
    participant M as MotorWaf
    participant RB as RespostaBloqueio
    participant AU as CadeiaAuditoria
    participant R as ReputacaoIp

    X->>FW: GET /busca?q=%253Cscript%253E...
    FW->>M: analisar(partes)
    M->>M: normaliza: decodifica 3x, NFKC, remove comentários
    M-->>FW: pontuação 8, regras XSS-001 e XSS-005
    FW->>RB: bloquear(403, WAF_BLOQUEIO)
    RB->>AU: registrar(evento)
    AU->>AU: hash = SHA-256(campos + hash anterior)
    AU-)R: notifica ouvinte (+10 pontos)
    RB-->>X: 403 problem+json, incidente 41

    Note over X,R: mais dois ataques: 30 pontos, limiar atingido
    R->>AU: registrar(IP_BANIDO)

    X->>FR: GET /produtos (inofensiva)
    FR->>R: banimentoRestante(ip)
    R-->>FR: 14 min 58 s
    FR-->>X: 403 + Retry-After 898
```

## 6.3 Handshake do canal seguro

```mermaid
sequenceDiagram
    autonumber
    participant N as Navegador (CanalSeguro)
    participant WC as Web Crypto
    participant CC as CanalController
    participant SC as ServicoCanal
    participant CR as Cripto

    N->>WC: generateKey(ECDH P-256, extractable=false)
    WC-->>N: par (privada não extraível)
    N->>WC: exportKey(raw, pública)
    N->>CC: POST /__escudo/canal/handshake {chavePublica}
    CC->>SC: handshake(chave, userAgent)
    SC->>CR: importarRaw(chave)
    CR->>CR: ponto na curva P-256?
    SC->>CR: gerarParEfemero()
    SC->>CR: segredoCompartilhado(privServidor, pubCliente)
    SC->>CR: hkdf(segredo, sal aleatório, "iron-dome/v1/hmac|" + sessaoId)
    SC->>SC: guarda Sessao(chave, hash do UA, expira em 15 min)
    SC-->>CC: sessaoId, chavePublicaServidor, sal, expiraEm
    CC-->>N: 200 (Cache-Control: no-store)
    N->>WC: deriveBits(ECDH) e deriveKey(HKDF → HMAC, extractable=false)
    Note over N,SC: os dois lados têm a mesma chave HMAC,<br/>que nunca passou pela rede
```

## 6.4 Requisição assinada, replay e adulteração

```mermaid
sequenceDiagram
    autonumber
    participant N as Navegador
    participant X as Atacante com a requisição capturada
    participant FA as FiltroAssinatura
    participant SC as ServicoCanal
    participant A as Aplicação

    N->>N: canônico = POST, caminho, tempo, nonce, SHA-256 do corpo
    N->>FA: POST /api/protegido/pedidos + X-Escudo-*
    FA->>SC: validar(...)
    SC->>SC: sessão existe e não expirou
    SC->>SC: User-Agent confere
    SC->>SC: |agora - tempo| ≤ 30 s
    SC->>SC: HMAC confere (tempo constante)
    SC->>SC: nonce inédito: guarda
    SC-->>FA: OK
    FA->>A: encaminha
    A-->>N: 200 pedido nº 7

    X->>FA: mesma requisição, byte a byte
    FA->>SC: validar(...)
    SC-->>FA: REPLAY (nonce já usado)
    FA-->>X: 401, evento REPLAY_DETECTADO (+10 pontos)

    X->>FA: mesmos cabeçalhos, quantidade 1 → 999
    FA->>SC: validar(...)
    SC-->>FA: ASSINATURA_INVALIDA (hash do corpo mudou)
    FA-->>X: 401
```

## 6.5 Sessão expirada e renovação transparente

```mermaid
sequenceDiagram
    autonumber
    participant N as CanalSeguro
    participant E as Escudo
    N->>E: requisição assinada (sessão vencida)
    E-->>N: 401 + X-Escudo-Renovar-Sessao: 1
    N->>N: descarta a chave
    N->>E: novo handshake
    E-->>N: nova sessão
    N->>E: mesma requisição, assinada de novo
    E-->>N: 200
```

O usuário não percebe a renovação. Para um atacante, receber esse cabeçalho não ajuda:
ele continua sem chave.

## 6.6 Harness comparando dois alvos

```mermaid
sequenceDiagram
    autonumber
    participant H as HarnessApp
    participant S as Suítes
    participant E as Escudo (admin)
    participant T as Alvo
    participant R as Relatorio

    loop para cada alvo (Direto, Com escudo)
        loop para cada caso, força bruta por último
            H->>E: POST /__escudo/admin/reiniciar-contadores
            H->>S: caso.ataque().executar(cliente)
            S->>T: requisições do ataque
            T-->>S: respostas
            S->>S: decide por evidência
            S-->>H: VULNERAVEL, PROTEGIDO, ALERTA ou ERRO
        end
    end
    H->>R: console, relatorio.json, relatorio.html
    alt --falhar-se-vulneravel e último alvo vulnerável
        H-->>H: exit 2
    end
```

## 6.7 Decisão do WAF (atividade)

```mermaid
flowchart TD
    a([Requisição]) --> b{WAF habilitado e<br/>rota não ignorada?}
    b -- não --> z([Segue a cadeia])
    b -- sim --> c[Extrai partes: caminho, query,<br/>Referer, Origin, UA, cookies, corpo textual]
    c --> d[Para cada valor: corta em 16 KB]
    d --> e[Normaliza: URL decode até 3x,<br/>entidades HTML, \\uXXXX, NFKC,<br/>remove /* */, colapsa espaços, minúsculas]
    e --> f[Aplica cada regra do alvo correspondente,<br/>no máximo uma vez por requisição]
    f --> g{Soma ≥ limiar?}
    g -- não --> z
    g -- sim --> h{Modo}
    h -- MONITORAR --> i[Registra WAF_ALERTA] --> z
    h -- BLOQUEAR --> j[Registra WAF_BLOQUEIO<br/>+10 na reputação] --> k([403 problem+json])
```

## 6.8 Decisão da assinatura (atividade)

```mermaid
flowchart TD
    a([Rota protegida]) --> b{Cabeçalhos X-Escudo-*<br/>presentes?}
    b -- não --> r1([401 · ASSINATURA_INVALIDA])
    b -- sim --> c{Sessão existe?}
    c -- não --> r2([401 · SESSAO_INVALIDA<br/>+ Renovar-Sessao])
    c -- sim --> d{Expirou?}
    d -- sim --> r2
    d -- não --> e{User-Agent<br/>confere?}
    e -- não --> r2
    e -- sim --> f{Tempo dentro<br/>da janela?}
    f -- não --> r1
    f -- sim --> g{HMAC confere?<br/>comparação em tempo constante}
    g -- não --> r1
    g -- sim --> h{Nonce inédito?}
    h -- não --> r3([401 · REPLAY_DETECTADO])
    h -- sim --> ok([Segue para a aplicação])
```

A ordem é deliberada: o nonce só é gravado **depois** de a assinatura conferir. Se fosse
antes, qualquer pessoa poderia encher a memória do escudo mandando nonces aleatórios sem
assinatura válida.
