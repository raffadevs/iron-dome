# 04 · Estratégia da solução

## Ideias centrais

| Meta | Abordagem | Detalhe |
|---|---|---|
| Proteger sem mexer na aplicação | **Proxy reverso** independente de linguagem | [ADR-0001](../adr/0001-proxy-reverso-independente.md) |
| Várias defesas, cada uma simples | **Defesa em profundidade** como cadeia de filtros (Chain of Responsibility) | [ADR-0002](../adr/0002-cadeia-de-filtros.md) |
| Bloquear ataques sem bloquear gente | **Pontuação de anomalia** depois de normalizar a entrada | [ADR-0004](../adr/0004-waf-pontuacao-de-anomalia.md) |
| API que só o frontend legítimo consegue usar | **Canal assinado** com chave efêmera nascida de ECDH | [ADR-0003](../adr/0003-canal-ecdh-hkdf-hmac.md) |
| Auditoria em que dá para confiar | **Cadeia de hashes** (tamper-evident) | [ADR-0005](../adr/0005-auditoria-encadeada.md) |
| Provar que a proteção funciona | **Harness por evidência** e como portão de CI | [ADR-0006](../adr/0006-harness-por-evidencia.md) |
| Atacante aprende o mínimo | Respostas genéricas com **número de incidente**; detalhes só na auditoria | [ADR-0008](../adr/0008-respostas-opacas.md) |

## Defesa em profundidade

Cada camada pega o que a anterior deixou passar, e a falha de uma não derruba as outras.

```mermaid
flowchart TB
    subgraph navegador["No navegador"]
        n1["CSP restritiva<br/>sem eval, sem inline"]
        n2["SRI nos scripts"]
        n3["Bundle ofuscado,<br/>sem source maps"]
        n4["Detecção de adulteração"]
        n5["Chave HMAC não extraível"]
    end
    subgraph borda["No escudo"]
        e1["Limite de corpo · 1 MiB"]
        e2["Reputação de IP"]
        e3["Limite de taxa"]
        e4["WAF normalizado"]
        e5["Assinatura + anti-replay"]
        e6["Resposta limpa"]
    end
    subgraph app["Na aplicação"]
        a1["Consultas parametrizadas"]
        a2["Escape de saída"]
        a3["Autorização por recurso"]
    end
    navegador --> borda --> app
```

A camada da aplicação aparece de propósito: o escudo reduz a superfície de ataque, mas não
substitui código seguro. A app-alvo mostra o que acontece quando essa camada falta.

## Decisões de tecnologia

| Escolha | Alternativas consideradas | Por que esta |
|---|---|---|
| Spring Boot MVC (Servlet) | Spring Cloud Gateway (reativo), Envoy + filtros Lua/Wasm | Modelo de programação mais conhecido, testes simples com MockMvc; o caminho reativo está em [evolução](../evolucao/potencial-arquitetural.md) |
| Regras do WAF em Java | ModSecurity + OWASP CRS | Didático, testável em unidade, sem dependência nativa; o CRS é a referência do modelo de pontuação |
| Estado em memória | Redis desde o início | Uma instância basta para o laboratório; ver [ADR-0009](../adr/0009-estado-em-memoria.md) |
| `javascript-obfuscator` no `generateBundle` | Terser com `mangle` agressivo, Jscrambler | Gratuito, configurável e aplicado depois da minificação; ver [ADR-0010](../adr/0010-ofuscacao-e-sri-no-build.md) |

## Organização do código

O código é organizado por **capacidade de segurança** (package by feature), e não por
camada técnica: tudo que trata de limite de taxa está em `limite/`, tudo do canal em
`canal/`. Isso deixa cada defesa compreensível isoladamente, permite desligá-la por
configuração e facilita mover uma capacidade para um serviço próprio no futuro.
