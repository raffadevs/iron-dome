# 08 · Conceitos transversais

## 8.1 Modelo de segurança

Três princípios atravessam o código:

| Princípio | Onde aparece |
|---|---|
| **Falhar fechado** | Corpo grande demais, assinatura ausente, chave fora da curva, sessão desconhecida: tudo vira recusa, nunca "passa por via das dúvidas" |
| **Mínimo de informação ao atacante** | Respostas com número de incidente e sem nome de regra; stack traces mascarados; cabeçalhos de versão removidos; source maps recusados |
| **Kerckhoffs** | O protocolo do canal é público e documentado; a segurança depende só da chave efêmera de cada sessão |

### Criptografia usada

| Uso | Algoritmo | Referência | Arquivo |
|---|---|---|---|
| Acordo de chaves | ECDH sobre P-256 (secp256r1) | NIST SP 800-56A Rev. 3 | `canal/Cripto.java` |
| Validação da chave pública | Verificação de que o ponto está na curva | NIST SP 800-56A, seção de validação de chave pública | `Cripto.estaNaCurva` |
| Derivação de chave | HKDF-SHA256 | RFC 5869 | `Cripto.hkdf` |
| Assinatura de requisição | HMAC-SHA256 | RFC 2104, FIPS 198-1 | `Cripto.hmac` |
| Integridade do corpo e da auditoria | SHA-256 | FIPS 180-4 | `Cripto.sha256`, `CadeiaAuditoria` |
| Integridade dos scripts | SHA-384 (SRI) | W3C Subresource Integrity | `frontend/plugins/sri.ts` |
| Comparações sensíveis | Tempo constante (`MessageDigest.isEqual`) | — | `Cripto.iguais` |
| Aleatoriedade | `SecureRandom` / `crypto.getRandomValues` | — | sal, sessão, nonce |

## 8.2 Estados

### Sessão do canal

```mermaid
stateDiagram-v2
    [*] --> Ativa: handshake válido
    Ativa --> Ativa: requisição assinada OK<br/>(nonce guardado)
    Ativa --> Ativa: replay ou assinatura inválida<br/>(recusa, sessão continua)
    Ativa --> Expirada: 15 min
    Expirada --> [*]: removida na próxima validação<br/>ou na limpeza a cada 30 s
    Ativa --> [*]: reinício do processo
```

### Reputação de um IP

```mermaid
stateDiagram-v2
    [*] --> Limpo
    Limpo --> Suspeito: evento com pontos
    Suspeito --> Suspeito: mais eventos<br/>(soma < 30)
    Suspeito --> Limpo: janela de 10 min<br/>passa sem banimento
    Suspeito --> Banido: soma ≥ 30
    Banido --> Limpo: 15 min<br/>(registro recomeça)
    Banido --> Limpo: admin reinicia contadores
```

Pontos por tipo de evento (`auditoria/TipoEvento`):

| Evento | Pontos | Evento | Pontos |
|---|---|---|---|
| `WAF_BLOQUEIO` | 10 | `HANDSHAKE_INVALIDO` | 5 |
| `REPLAY_DETECTADO` | 10 | `SESSAO_INVALIDA` | 3 |
| `ADMIN_ACESSO_NEGADO` | 10 | `CORPO_GRANDE_DEMAIS` | 3 |
| `ASSINATURA_INVALIDA` | 5 | `LIMITE_EXCEDIDO` | 2 |
| `SOURCE_MAP_BLOQUEADO` | 1 | `WAF_ALERTA`, `IP_BANIDO`, `ERRO_MASCARADO`, `ADMIN_ACAO` | 0 |

## 8.3 Tratamento de erros

| Situação | Resposta | Evento |
|---|---|---|
| Bloqueio por qualquer defesa | `application/problem+json` com `title`, `status`, `incidente` | Sim, com o detalhe interno |
| IP banido | 403 + `Retry-After`, `incidente: 0` | Não (evita inundar a auditoria) |
| Aplicação devolve 5xx | Corpo trocado por erro genérico com número de incidente | `ERRO_MASCARADO` |
| Aplicação fora do ar | 502 `Aplicação indisponível` | Não |
| Erro do próprio escudo | Página de erro do Spring sem stack trace nem mensagem (`include-stacktrace: never`) | Não |

O número de incidente é a `sequencia` do evento na auditoria: o suporte encontra o motivo
exato sem que o atacante o veja. Esse cuidado responde à categoria
**A10:2025 Mishandling of Exceptional Conditions** do OWASP Top 10.

## 8.4 Registro e auditoria

- Logger dedicado `escudo.auditoria`, em nível `WARN`, uma linha por evento, no formato
  `chave=valor` (fácil de indexar).
- Nenhum dado pessoal além do IP; nenhum corpo de requisição; nenhum valor de cookie.
- Os 2 000 eventos mais recentes ficam em memória, junto com o hash âncora, para a
  verificação de integridade.

```mermaid
flowchart LR
    e0["âncora<br/>000…000"] --> e1["#1 WAF_BLOQUEIO<br/>hash = H(campos + âncora)"]
    e1 --> e2["#2 LIMITE_EXCEDIDO<br/>hash = H(campos + hash#1)"]
    e2 --> e3["#3 IP_BANIDO<br/>hash = H(campos + hash#2)"]
    e3 --> e4["…"]
    x["alterar #2"] -. "quebra #2, #3, #4…" .-> e2
```

## 8.5 Configuração

Toda configuração vive em `EscudoProperties` (prefixo `escudo.*`), com valores padrão
seguros: o painel admin vem **desligado**, o WAF vem **bloqueando**, o
`X-Forwarded-For` vem **ignorado**. Cada propriedade pode ser sobrescrita por variável de
ambiente (relaxed binding do Spring Boot), seguindo o fator III do *Twelve-Factor App*.

## 8.6 Concorrência

| Estrutura | Estratégia |
|---|---|
| Sessões, baldes, reputação | `ConcurrentHashMap`; `compute` para atualizações atômicas |
| `BaldeTokens` | Métodos `synchronized` (seção crítica curta) |
| `CadeiaAuditoria` | `synchronized` só no cálculo e na inclusão do hash; log e ouvintes fora do bloqueio |
| Nonces | `putIfAbsent`: dois pedidos simultâneos com o mesmo nonce, só um passa |

## 8.7 Testabilidade

- Relógios injetáveis (`Clock`, `LongSupplier` de nanos) em tudo que depende de tempo: os
  testes avançam 16 minutos sem dormir.
- Vetores oficiais (RFC 5869) e vetores cruzados (Java gera, TypeScript confere).
- Corpus de ataques reais e de textos legítimos no mesmo teste, para medir as duas falhas
  possíveis de um WAF: deixar passar e bloquear demais.
- Teste de integração com uma aplicação falsa (`HttpServer` do JDK) atrás do escudo inteiro.
- O próprio harness como teste de aceitação no CI.

```mermaid
flowchart TB
    subgraph piramide["Pirâmide de testes"]
        direction TB
        t1["Aceitação · harness no CI<br/>22 ataques contra o sistema rodando"]
        t2["Integração · MockMvc + aplicação falsa<br/>11 cenários de ponta a ponta"]
        t3["Unidade · JUnit e Vitest<br/>WAF, cripto, canal, limites, auditoria, relatório, frontend"]
        t1 --- t2 --- t3
    end
```

## 8.8 Desempenho

- O WAF corta cada valor em 16 KB antes das expressões regulares e as regras evitam
  quantificadores aninhados; o teste `valorGiganteNaoTravaOMotor` garante menos de 2 s
  para 2 MB.
- O corpo é lido uma vez só (`RequisicaoEmCache`) e reaproveitado pelo WAF, pela assinatura
  e pelo proxy.
- IP banido é recusado no segundo filtro, antes de qualquer análise cara.
- Baldes cheios e sessões vencidas são removidos por tarefas agendadas, mantendo a memória estável.
