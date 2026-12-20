# Potencial arquitetural e evolução

A versão 1.0 resolve o problema completo numa única instância. Este documento mostra até onde
a mesma arquitetura pode crescer **sem ser reescrita**, porque as decisões que importam
(defesas isoladas por pacote, estado encapsulado, eventos como integração, protocolo
versionado) já foram tomadas pensando nisso.

## Roteiro

```mermaid
timeline
    title Evolução do Iron Dome
    section 1.x · Produto
        1.0 : Proxy com 5 defesas
            : Canal ECDH/HMAC
            : Harness como portão de CI
        1.1 : Métricas Micrometer/Prometheus
            : Regras em YAML com recarga a quente
            : Horário do servidor no handshake
        1.2 : Painel admin com OIDC
            : Exceções por rota e por regra
    section 2.x · Escala
        2.0 : Estado em Redis
            : Várias instâncias
            : Eventos para Kafka e SIEM
        2.1 : Imagem nativa GraalVM
            : Helm chart e modo sidecar
    section 3.x · Plataforma
        3.0 : Plano de controle e plano de dados
            : Multi-inquilino
            : SPI de plugins de defesa
        3.1 : Detecção comportamental de robôs
            : Feeds de reputação de IP
```

## Arquitetura-alvo: plano de controle e plano de dados

O mesmo padrão usado por service meshes (Istio, Linkerd) e WAFs comerciais: os escudos que
recebem tráfego (plano de dados) ficam leves e sem estado próprio; a política, as regras e a
visão consolidada vivem num plano de controle.

```mermaid
flowchart TB
    subgraph controle["Plano de controle"]
        api["API de políticas<br/>regras, limites, rotas, inquilinos"]
        ui["Console web<br/>Vue 3 + OIDC"]
        reg[("Repositório de regras<br/>versionado em Git")]
        anl["Análise<br/>falsos positivos, tendências"]
        ui --> api
        reg --> api
    end

    subgraph dados["Plano de dados"]
        e1["escudo · região A"]
        e2["escudo · região B"]
        e3["escudo · sidecar do serviço X"]
    end

    subgraph estado["Estado compartilhado"]
        redis[("Redis Cluster<br/>sessões, nonces, baldes, reputação")]
        kafka[["Kafka<br/>eventos de segurança"]]
    end

    subgraph consumidores["Consumidores de eventos"]
        siem["SIEM · Wazuh, Elastic"]
        worm[("Armazenamento imutável<br/>auditoria de longo prazo")]
        soar["Automação de resposta"]
    end

    api -- "push de política (gRPC/SSE)" --> e1 & e2 & e3
    e1 & e2 & e3 <--> redis
    e1 & e2 & e3 --> kafka
    kafka --> siem & worm & anl & soar
    harness["escudo-harness<br/>no CI de cada time"] -. "valida cada política" .-> e1
```

O que já existe e serve de base para isso:

| Peça da arquitetura-alvo | Ponto de partida no código atual |
|---|---|
| Push de política | `EscudoProperties` centraliza tudo que é configurável |
| Estado compartilhado | `ServicoCanal`, `LimitadorTaxa`, `ReputacaoIp` encapsulam o estado ([ADR-0009](../adr/0009-estado-em-memoria.md)) |
| Eventos em fila | `CadeiaAuditoria.adicionarOuvinte` já é um barramento de eventos interno |
| Validação contínua | O harness já roda como portão de CI |

## Modos de implantação

A mesma imagem pode ser implantada de quatro formas, conforme o ambiente:

```mermaid
flowchart LR
    subgraph g["1 · Gateway de borda"]
        g1["Internet"] --> g2["Iron Dome"] --> g3["App A"] & g4["App B"]
    end
    subgraph s["2 · Sidecar (Kubernetes)"]
        s1["Ingress"] --> s2["Pod: Iron Dome + App"]
    end
    subgraph i["3 · Atrás do Ingress / API Gateway"]
        i1["Kong / NGINX Ingress"] --> i2["Iron Dome"] --> i3["Serviços"]
    end
    subgraph v["4 · Patch virtual temporário"]
        v1["Usuários"] --> v2["Iron Dome<br/>regra específica do CVE"] --> v3["Sistema legado<br/>aguardando correção"]
    end
```

| Modo | Quando usar |
|---|---|
| Gateway de borda | Várias aplicações pequenas, um ponto de política |
| Sidecar | Microsserviços em Kubernetes; política por serviço; falha isolada |
| Atrás do API Gateway | Já existe Kong/Apigee para roteamento e autenticação; o Iron Dome adiciona canal assinado e WAF |
| Patch virtual | Vulnerabilidade divulgada num sistema que não pode ser atualizado já |

Exemplo de sidecar (Kubernetes):

```yaml
apiVersion: apps/v1
kind: Deployment
metadata: { name: sistema-legado }
spec:
  template:
    spec:
      containers:
        - name: app
          image: minha-empresa/sistema-legado:2019
          ports: [{ containerPort: 8081 }]       # sem Service apontando para cá
        - name: iron-dome
          image: ghcr.io/raffadevs/iron-dome-escudo:1.0.0
          env:
            - { name: ESCUDO_UPSTREAM, value: "http://127.0.0.1:8081" }
            - name: ESCUDO_ADMIN_TOKEN
              valueFrom: { secretKeyRef: { name: iron-dome, key: token-admin } }
          ports: [{ containerPort: 8080 }]        # o Service aponta para esta porta
          securityContext:
            runAsNonRoot: true
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
          volumeMounts: [{ name: tmp, mountPath: /tmp }]
      volumes: [{ name: tmp, emptyDir: {} }]
```

## SPI de plugins de defesa (3.0)

Hoje uma nova defesa é um filtro Spring. Para que terceiros publiquem defesas sem mexer no
núcleo, a evolução natural é uma interface de provedor de serviço (SPI):

```mermaid
classDiagram
    direction LR
    class Defesa {
        <<interface>>
        +id() String
        +ordem() int
        +avaliar(Contexto) Veredito
    }
    class Contexto {
        +requisicao() RequisicaoEmCache
        +ip() String
        +sessao() Optional~Sessao~
        +inquilino() String
    }
    class Veredito {
        <<sealed>>
    }
    class Seguir
    class Bloquear {
        +status int
        +tipo TipoEvento
        +detalhe String
    }
    class Monitorar {
        +tipo TipoEvento
        +detalhe String
    }
    class OrquestradorDefesas {
        -List~Defesa~ defesas
        +executar(Contexto) Veredito
    }
    Veredito <|-- Seguir
    Veredito <|-- Bloquear
    Veredito <|-- Monitorar
    OrquestradorDefesas o-- Defesa
    Defesa ..> Contexto
    Defesa ..> Veredito
    Defesa <|.. DefesaWaf
    Defesa <|.. DefesaLimiteTaxa
    Defesa <|.. DefesaCanal
    Defesa <|.. DefesaBotComportamental
```

Os filtros atuais viram adaptadores finos para `Defesa`, carregadas por `ServiceLoader`, e o
mesmo plugin passa a funcionar em Servlet, em Spring Cloud Gateway (reativo) ou num módulo
Wasm para Envoy.

## Capacidades futuras e onde encaixam

| Capacidade | Valor | Onde encaixa |
|---|---|---|
| **Regras como código** (YAML versionado, recarga a quente, testes obrigatórios no PR) | Times de segurança mudam regras sem deploy | `CatalogoRegras` passa a ler de fonte externa |
| **Detecção comportamental de robôs** (ritmo, ordem de navegação, sinais do navegador assinados pelo canal) | Pega robôs que imitam bem o frontend | Nova `Defesa`; sinais enviados no handshake |
| **Prova de trabalho no handshake sob ataque** | Encarece inundação de sessões | `CanalController` |
| **Vínculo da sessão a cookie `HttpOnly` + `SameSite=Strict`** | Um XSS não consegue levar a sessão para outro lugar | `ServicoCanal` + `FiltroAssinatura` |
| **OpenTelemetry** (traces e métricas) | Latência por defesa, correlação com a aplicação | Filtros + Micrometer |
| **Feeds de reputação** (listas de IPs maliciosos, Tor, VPNs comerciais) | Banimento preventivo | `ReputacaoIp` com fonte externa |
| **Multi-inquilino** | Um cluster protege vários clientes com políticas próprias | `Contexto.inquilino()`, chave de Redis prefixada |
| **Imagem nativa (GraalVM)** | Partida em milissegundos, ideal para sidecar | Sem reflexão dinâmica no núcleo |
| **Gateway reativo** (Spring Cloud Gateway / WebFlux) | Mais conexões simultâneas por instância | Mesma SPI, outro adaptador |
| **Harness com alvos declarativos** (rotas e parâmetros em YAML) | Atacar qualquer aplicação, não só a app-alvo | `HarnessApp` lê um arquivo de alvos |
| **Integração com ZAP / Nuclei** | Somar a cobertura de scanners prontos ao critério por evidência | Nova suíte que importa resultados |

## Onde a arquitetura gera valor

| Cenário | Como o Iron Dome ajuda |
|---|---|
| Órgão público ou empresa com sistemas legados | Patch virtual imediato enquanto a correção passa pelo processo de mudança |
| E-commerce sofrendo com robôs de preço e estoque | Canal assinado impede que scripts usem a API do site |
| Fintech com APIs de pagamento | Anti-replay e integridade do corpo em cada requisição |
| Auditoria (LGPD, ISO 27001) | Trilha de eventos verificável e relatório de ataques como evidência |
| Times de desenvolvimento | Harness no CI: regressão de segurança quebra o build como qualquer teste |
| Ensino e treinamento | Laboratório completo para mostrar ataque e defesa lado a lado |
