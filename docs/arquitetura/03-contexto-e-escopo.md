# 03 · Contexto e escopo

## Contexto de negócio (C4 nível 1)

O diagrama mostra o Iron Dome como uma caixa só e tudo com que ele conversa.

```mermaid
flowchart TB
    usuario["👤 Usuário legítimo<br/><i>usa a aplicação pelo navegador</i>"]
    atacante["🕵️ Atacante<br/><i>injeção, robôs, replay,<br/>força bruta, engenharia reversa</i>"]
    admin["👤 Administrador de segurança<br/><i>consulta eventos e verifica a auditoria</i>"]
    ci["⚙️ Pipeline de CI<br/><i>GitHub Actions</i>"]

    subgraph sistema["Iron Dome"]
        escudo["escudo-proxy<br/><i>proxy reverso com cadeia de defesas</i>"]
        harness["escudo-harness<br/><i>ataques controlados + relatório</i>"]
    end

    app["Aplicação protegida<br/><i>sistema existente, qualquer linguagem</i>"]
    siem["SIEM / agregador de logs<br/><i>opcional</i>"]

    usuario -- "HTTPS, chamadas assinadas" --> escudo
    atacante -. "HTTP malicioso" .-> escudo
    admin -- "HTTPS + token admin" --> escudo
    escudo -- "HTTP, só o que foi aprovado" --> app
    escudo -- "eventos de auditoria no log" --> siem
    ci -- "executa" --> harness
    harness -. "ataca direto" .-> app
    harness -. "ataca pelo escudo" .-> escudo

    classDef pessoa fill:#08427b,stroke:#052e56,color:#fff
    classDef interno fill:#1168bd,stroke:#0b4884,color:#fff
    classDef externo fill:#666,stroke:#444,color:#fff
    class usuario,atacante,admin pessoa
    class escudo,harness interno
    class app,siem,ci externo
```

## Interfaces externas

| Parceiro | Direção | Protocolo e formato | Observação |
|---|---|---|---|
| Navegador do usuário | entrada | HTTP(S); cabeçalhos `X-Escudo-*` nas rotas protegidas | Protocolo em [referencia-api.md](../guias/referencia-api.md) |
| Atacante | entrada | Qualquer HTTP | É a razão de existir do sistema |
| Administrador | entrada | HTTP(S) + cabeçalho `X-Escudo-Admin` | Painel desligado (404) se não houver token configurado |
| Aplicação protegida | saída | HTTP/1.1, cabeçalhos repassados exceto hop-by-hop e `X-Escudo-*`; acrescenta `X-Forwarded-For/Proto/Host` | A aplicação não precisa saber que o escudo existe |
| SIEM | saída | Linhas de log estruturadas no logger `escudo.auditoria` | Coleta por Filebeat, Fluent Bit, Vector etc. |
| Pipeline de CI | entrada | Linha de comando; código de saída 2 se houver vulnerabilidade | `relatorio.json` para outras ferramentas |

## Contexto técnico

```mermaid
flowchart LR
    subgraph internet["Internet / rede não confiável"]
        nav["Navegador"]
        bot["Cliente malicioso"]
    end
    subgraph dmz["Borda"]
        tls["Terminação TLS<br/>nginx, ALB ou Ingress"]
        esc["escudo-proxy :8080"]
    end
    subgraph interna["Rede interna"]
        app["Aplicação :8081"]
    end
    nav -- "HTTPS 443" --> tls
    bot -- "HTTPS 443" --> tls
    tls -- "HTTP + X-Forwarded-For" --> esc
    esc -- "HTTP" --> app
```

O escudo não termina TLS: em produção ele fica atrás de algo que já faz isso. Por isso
`escudo.confiar-x-forwarded-for` existe, e só deve ser ligado quando esse componente de
borda sobrescreve o cabeçalho com o IP real.

## Dentro e fora do escopo

| Dentro | Fora |
|---|---|
| Inspeção da requisição HTTP (caminho, query, cabeçalhos selecionados, corpo textual) | Inspeção de WebSocket e gRPC |
| Assinatura de requisições do frontend para a API | Autenticação de usuários finais (login, senha, MFA): continua sendo da aplicação |
| Limite de taxa e banimento por IP | Mitigação de DDoS volumétrico (camada 3/4) |
| Detecção de adulteração no navegador | Garantia de que o código do frontend não seja lido |
| Ataques de demonstração do harness | Varredura completa de vulnerabilidades (para isso existem ZAP, Burp, Nuclei) |
