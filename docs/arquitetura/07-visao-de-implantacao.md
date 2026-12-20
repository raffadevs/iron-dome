# 07 · Visão de implantação

## 7.1 Laboratório com Docker Compose

```mermaid
flowchart TB
    subgraph host["Máquina local · todas as portas em 127.0.0.1"]
        dev["Navegador"]
        subgraph rede["Rede do Compose"]
            fe["<b>frontend</b><br/>nginx:1.27-alpine<br/>:80 → 127.0.0.1:5173"]
            es["<b>escudo</b><br/>eclipse-temurin:17-jre<br/>uid 10001, read_only, tmpfs /tmp<br/>:8080 → 127.0.0.1:8080"]
            al["<b>app-alvo</b><br/>eclipse-temurin:17-jre<br/>:8081 → 127.0.0.1:8081"]
            ha["<b>harness</b><br/>profile ataque<br/>volume ./relatorio"]
        end
    end
    dev -- "http://localhost:5173" --> fe
    fe -- "/api, /__escudo, rotas do lab<br/>X-Forwarded-For sobrescrito" --> es
    es -- "ESCUDO_UPSTREAM=http://app-alvo:8081" --> al
    ha -. "Direto" .-> al
    ha -. "Com escudo" .-> es
```

| Nó | Imagem | Endurecimento |
|---|---|---|
| frontend | `nginx:1.27-alpine` | `server_tokens off`, CSP, recusa `.map`, `X-Forwarded-For` sobrescrito |
| escudo | `eclipse-temurin:17-jre` | Usuário sem privilégio (uid 10001), sistema de arquivos só leitura, token admin obrigatório |
| app-alvo | `eclipse-temurin:17-jre` | Porta só em `127.0.0.1` do host |
| harness | `eclipse-temurin:17-jre` | Executado sob demanda (`--profile ataque`) |

As imagens Java vêm de um único [`Dockerfile.java`](../../Dockerfile.java) com build
multi-estágio e `ARG MODULO`.

## 7.2 Pipeline de CI

```mermaid
flowchart LR
    push([push / PR]) --> b & f
    subgraph b["job backend"]
        b1[setup-java 17] --> b2[mvn verify<br/>unitários + integração] --> b3[(artefato: jars)]
    end
    subgraph f["job frontend"]
        f1[npm ci] --> f2[vitest] --> f3[vite build<br/>ofuscação + SRI] --> f4{sem .map?<br/>todo script com SRI?}
    end
    b3 --> a
    subgraph a["job ataque"]
        a1[sobe app-alvo e escudo] --> a2[harness: Direto × Com escudo] --> a3{vulnerabilidade<br/>no escudo?}
        a3 -- sim --> falha([build quebra · exit 2])
        a3 -- não --> ok([relatório como artefato])
    end
```

## 7.3 Produção: uma instância

Para uma aplicação de porte pequeno ou médio, o desenho atual já serve como está.

```mermaid
flowchart LR
    u["Usuários"] --> lb["Balanceador / nginx<br/>TLS 1.3, HSTS<br/>sobrescreve X-Forwarded-For"]
    lb --> es["escudo-proxy<br/>confiar-x-forwarded-for: true<br/>ESCUDO_ADMIN_TOKEN de um cofre"]
    es --> app["Aplicação existente"]
    es -- "stdout" --> col["Coletor de logs"] --> siem["SIEM"]
    adm["Segurança"] -- "VPN / rede administrativa" --> es
```

Recomendações:

- Expor `/__escudo/admin/*` só pela rede administrativa (regra no balanceador).
- Guardar `ESCUDO_ADMIN_TOKEN` num cofre de segredos (Vault, AWS Secrets Manager, Azure Key Vault).
- Começar com `escudo.waf.modo: MONITORAR` por alguns dias e ajustar o limiar com base nos `WAF_ALERTA`.

## 7.4 Produção: escala horizontal (arquitetura-alvo)

Com mais de uma instância, o estado em memória precisa sair do processo. Esse é o próximo
passo da [evolução](../evolucao/potencial-arquitetural.md) e está previsto em [ADR-0009](../adr/0009-estado-em-memoria.md).

```mermaid
flowchart TB
    u["Usuários"] --> lb["Balanceador L7"]
    subgraph k8s["Kubernetes / ECS"]
        e1["escudo-proxy #1"]
        e2["escudo-proxy #2"]
        e3["escudo-proxy #N"]
        hpa["Autoescalonamento por CPU / RPS"]
    end
    lb --> e1 & e2 & e3
    redis[("Redis<br/>sessões do canal, nonces com TTL,<br/>baldes, reputação")]
    e1 & e2 & e3 <--> redis
    e1 & e2 & e3 --> app["Aplicação"]
    e1 & e2 & e3 -- "eventos" --> fila[["Fila / Kafka"]] --> siem["SIEM + armazenamento WORM"]
    hpa -.-> e1 & e2 & e3
```

O que muda: as interfaces internas (`ServicoCanal`, `LimitadorTaxa`, `ReputacaoIp`,
`CadeiaAuditoria`) ganham implementações sobre Redis e fila, sem que filtros e
controladores precisem mudar.

## 7.5 Configuração por ambiente

| Variável | Laboratório | Produção |
|---|---|---|
| `ESCUDO_UPSTREAM` | `http://app-alvo:8081` | URL interna da aplicação |
| `ESCUDO_ADMIN_TOKEN` | gerado com `openssl rand -hex 24` | vindo do cofre de segredos |
| `ESCUDO_CONFIAR_XFF` | `true` (atrás do nginx do frontend) | `true` só atrás do balanceador |
| `PORTA` | `8080` | conforme a plataforma |
| `escudo.waf.modo` | `BLOQUEAR` | `MONITORAR` na primeira semana, depois `BLOQUEAR` |
