# 05 · Visão de blocos

A visão de blocos decompõe o sistema do geral para o detalhe, nos níveis do C4 model.

## Nível 2: containers

```mermaid
flowchart TB
    nav["👤 Navegador"]
    ci["⚙️ CI / terminal"]

    subgraph id["Iron Dome"]
        direction TB
        front["<b>frontend</b><br/>Vue 3 + TypeScript<br/><i>painel, CanalSeguro, laboratório de ataques</i><br/>servido por nginx"]
        proxy["<b>escudo-proxy</b><br/>Java 17 · Spring Boot 3<br/><i>cadeia de defesas + proxy reverso</i>"]
        harness["<b>escudo-harness</b><br/>Java 17 puro<br/><i>22 ataques, relatório HTML/JSON</i>"]
        mem[("Estado em memória<br/><i>sessões, nonces, baldes,<br/>reputação, auditoria</i>")]
    end

    alvo["<b>app-alvo</b><br/>Spring Boot + H2<br/><i>vulnerável de propósito</i>"]
    log["Log estruturado<br/><i>stdout → SIEM</i>"]

    nav -- "HTML/JS/CSS" --> front
    nav -- "chamadas assinadas" --> proxy
    front -. "proxy /api e /__escudo (nginx)" .-> proxy
    proxy --> mem
    proxy -- "HTTP aprovado" --> alvo
    proxy -- "logger escudo.auditoria" --> log
    ci --> harness
    harness -. "ataques" .-> proxy
    harness -. "ataques" .-> alvo

    classDef c fill:#1168bd,stroke:#0b4884,color:#fff
    classDef e fill:#666,stroke:#444,color:#fff
    class front,proxy,harness c
    class alvo,log e
```

| Container | Tecnologia | Responsabilidade | Código |
|---|---|---|---|
| escudo-proxy | Spring Boot 3.3, Servlet, `java.net.http` | Inspecionar, decidir, encaminhar e auditar | [`escudo-proxy/`](../../escudo-proxy) |
| escudo-harness | Java 17 sem dependências | Atacar, decidir por evidência, relatar | [`escudo-harness/`](../../escudo-harness) |
| frontend | Vue 3, Vite 5, Web Crypto | Cliente legítimo do canal; demonstração dos ataques | [`frontend/`](../../frontend) |
| app-alvo | Spring Boot 3.3, JDBC, H2 | Alvo de laboratório com falhas do OWASP Top 10 | [`app-alvo/`](../../app-alvo) |

## Nível 3: componentes do escudo-proxy

Cada caixa corresponde a um pacote Java. Os números indicam a ordem dos filtros (`@Order`).

```mermaid
flowchart TB
    req(["Requisição HTTP"])

    subgraph filtros["Cadeia de filtros Servlet"]
        direction TB
        f10["<b>FiltroEntrada</b> · 10<br/>cabecalhos/"]
        f20["<b>FiltroReputacao</b> · 20<br/>reputacao/"]
        f30["<b>FiltroLimiteTaxa</b> · 30<br/>limite/"]
        f40["<b>FiltroWaf</b> · 40<br/>waf/"]
        f50["<b>FiltroAssinatura</b> · 50<br/>canal/"]
        f10 --> f20 --> f30 --> f40 --> f50
    end

    subgraph controladores["Controladores Spring MVC"]
        canalc["<b>CanalController</b><br/>POST /__escudo/canal/handshake"]
        adminc["<b>AdminController</b><br/>/__escudo/admin/*"]
        proxy["<b>EncaminhadorProxy</b><br/>/** (todo o resto)"]
    end

    subgraph servicos["Serviços de domínio"]
        cab["CabecalhosSeguranca"]
        rep["ReputacaoIp"]
        lim["LimitadorTaxa<br/>+ BaldeTokens"]
        waf["MotorWaf<br/>+ Normalizador<br/>+ CatalogoRegras"]
        can["ServicoCanal<br/>+ Cripto"]
        aud["CadeiaAuditoria"]
    end

    subgraph comum["comum/ e config/"]
        cache["RequisicaoEmCache"]
        ip["ClienteIp"]
        bloq["RespostaBloqueio"]
        props["EscudoProperties"]
    end

    req --> f10
    f50 --> canalc & adminc & proxy
    f10 -.-> cab & cache
    f20 -.-> rep
    f30 -.-> lim
    f40 -.-> waf
    f50 -.-> can
    canalc -.-> can
    adminc -.-> aud & rep & lim
    bloq -.-> aud
    aud -. "ouvinte" .-> rep
    proxy -.-> ip
```

| Componente | Responsabilidade | Depende de |
|---|---|---|
| `FiltroEntrada` | Aplica cabeçalhos de segurança, bloqueia `.map`, limita e guarda o corpo | `CabecalhosSeguranca`, `RequisicaoEmCache` |
| `FiltroReputacao` | Recusa IP banido sem gastar CPU com análise | `ReputacaoIp` |
| `FiltroLimiteTaxa` | Token bucket global e por rota | `LimitadorTaxa` |
| `FiltroWaf` | Extrai caminho, query, cabeçalhos selecionados, cookies e corpo; aplica o motor | `MotorWaf` |
| `FiltroAssinatura` | Nas rotas protegidas, valida sessão, tempo, assinatura e nonce | `ServicoCanal` |
| `CanalController` | Handshake ECDH | `ServicoCanal` |
| `AdminController` | Eventos, verificação da cadeia, estatísticas, reinício de contadores | Vários |
| `EncaminhadorProxy` | Repassa ao upstream e limpa a resposta | `EscudoProperties`, `ClienteIp` |
| `CadeiaAuditoria` | Registra eventos encadeados e notifica ouvintes | — |
| `ReputacaoIp` | Ouve a auditoria, soma pontos, bane | `CadeiaAuditoria` |
| `RespostaBloqueio` | Registra o evento e responde em RFC 9457 | `CadeiaAuditoria`, `ClienteIp` |

A dependência entre `ReputacaoIp` e `CadeiaAuditoria` é por **observador**: a auditoria não
conhece a reputação; a reputação se inscreve como ouvinte. Assim, qualquer nova defesa que
registre um evento já alimenta o banimento, sem acoplamento adicional.

## Nível 3: componentes do escudo-harness

```mermaid
flowchart LR
    main["<b>HarnessApp</b><br/>lê opções, orquestra"]
    subgraph suites["suites/"]
        inj["SuiteInjecao<br/>11 casos"]
        exp["SuiteExposicao<br/>4 casos"]
        api["SuiteApi<br/>6 casos"]
        bru["SuiteForcaBruta<br/>1 caso"]
    end
    subgraph nucleo["nucleo/"]
        caso["Caso · Ataque"]
        res["Resultado · Status"]
        http["ClienteHttp · Resposta"]
        canal["ClienteCanal<br/>ECDH + HMAC"]
    end
    subgraph rel["relatorio/"]
        exe["Execucao"]
        relat["Relatorio<br/>console · JSON · HTML"]
    end
    main --> suites
    suites --> caso & res & http
    api --> canal
    main --> exe --> relat
```

## Nível 4: classes centrais

### Domínio do escudo

```mermaid
classDiagram
    direction LR
    class MotorWaf {
        -List~Regra~ regras
        +analisar(Map partesPorAlvo) ResultadoAnalise
        +quantidadeRegras() int
    }
    class Regra {
        <<record>>
        +String id
        +Categoria categoria
        +Pattern padrao
        +int pontos
        +Set~Alvo~ alvos
    }
    class Normalizador {
        <<utility>>
        +normalizar(String) String$
    }
    class ResultadoAnalise {
        <<record>>
        +int pontuacao
        +List~Ocorrencia~ ocorrencias
        +ultrapassou(int) boolean
    }
    class ServicoCanal {
        -Map~String,Sessao~ sessoes
        +handshake(String, String) RespostaHandshake
        +validar(...) Resultado
        +textoCanonico(...) String$
    }
    class Cripto {
        <<utility>>
        +gerarParEfemero() KeyPair$
        +importarRaw(byte[]) PublicKey$
        +segredoCompartilhado(PrivateKey, PublicKey) byte[]$
        +hkdf(byte[], byte[], byte[], int) byte[]$
        +hmac(byte[], byte[]) byte[]$
        +iguais(byte[], byte[]) boolean$
    }
    class Sessao {
        -byte[] chave
        -byte[] hashUserAgent
        -Instant expira
        -Map~String,Long~ nonces
    }
    class CadeiaAuditoria {
        -Deque~EventoSeguranca~ eventos
        -String ancora
        +registrar(TipoEvento, ...) EventoSeguranca
        +verificar() ResultadoVerificacao
        +adicionarOuvinte(Consumer)
    }
    class EventoSeguranca {
        <<record>>
        +long sequencia
        +TipoEvento tipo
        +String hashAnterior
        +String hash
    }
    class TipoEvento {
        <<enumeration>>
        WAF_BLOQUEIO
        LIMITE_EXCEDIDO
        ASSINATURA_INVALIDA
        REPLAY_DETECTADO
        ...
        +getPontosInfracao() int
    }
    class ReputacaoIp {
        -Map~String,Registro~ registros
        +banimentoRestante(String) Optional~Duration~
    }
    class LimitadorTaxa {
        -Map~String,BaldeTokens~ baldes
        +verificar(String, String) Decisao
    }
    class BaldeTokens {
        -double tokens
        +consumir(long) Consumo
    }

    MotorWaf "1" o-- "*" Regra
    MotorWaf ..> Normalizador
    MotorWaf ..> ResultadoAnalise
    ServicoCanal "1" *-- "*" Sessao
    ServicoCanal ..> Cripto
    CadeiaAuditoria "1" *-- "*" EventoSeguranca
    EventoSeguranca --> TipoEvento
    ReputacaoIp ..> CadeiaAuditoria : ouve eventos
    LimitadorTaxa "1" *-- "*" BaldeTokens
```

### Pacotes e dependências

As setas mostram quem depende de quem. Não há ciclos: `comum` e `config` estão na base, e
nenhum pacote de defesa depende de outro pacote de defesa, a não ser pela auditoria.

```mermaid
flowchart BT
    config["config"]
    comum["comum"]
    auditoria["auditoria"]
    reputacao["reputacao"]
    limite["limite"]
    waf["waf"]
    canal["canal"]
    cabecalhos["cabecalhos"]
    proxy["proxy"]
    admin["admin"]

    comum --> config
    comum --> auditoria
    reputacao --> auditoria
    reputacao --> comum
    limite --> comum
    waf --> comum
    canal --> comum
    cabecalhos --> comum
    proxy --> comum
    proxy --> cabecalhos
    admin --> auditoria
    admin --> reputacao
    admin --> limite
    admin --> canal
    admin --> waf
```

## Frontend

```mermaid
flowchart TB
    main["main.ts"] --> app["App.vue"]
    app --> loja["PainelLoja.vue"]
    app --> lab["LaboratorioAtaques.vue"]
    app --> aud["PainelAuditoria.vue"]
    app --> anti["seguranca/antiAdulteracao.ts"]
    loja --> svc["servicos/canal.ts<br/><i>instância única</i>"]
    lab --> svc
    svc --> cs["seguranca/canalSeguro.ts<br/><i>CanalSeguro, derivarChaveHmac, textoCanonico</i>"]
    cs --> wc[["Web Crypto API<br/>referência capturada no carregamento"]]
```
