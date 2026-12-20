# Estendendo o sistema

Os pontos de extensão foram pensados para que uma mudança comum toque **um arquivo de código e
um de teste**.

```mermaid
flowchart LR
    subgraph ext["Pontos de extensão"]
        r["Nova regra do WAF<br/>CatalogoRegras"]
        c["Novo ataque do harness<br/>Suite*"]
        f["Nova defesa<br/>filtro com @Order"]
        e["Novo tipo de evento<br/>TipoEvento"]
        o["Novo destino de eventos<br/>adicionarOuvinte"]
        s["Novo armazenamento<br/>Redis, por exemplo"]
    end
    r --> t1["MotorWafTest"]
    c --> t2["job ataque do CI"]
    f --> t3["EscudoIntegracaoTest"]
    e --> t4["ReputacaoIpTest"]
```

## 1. Adicionar uma regra ao WAF

Exemplo: bloquear tentativas de injeção NoSQL do tipo `{"$where": ...}` e `{"$ne": null}`.

**Passo 1:** acrescente a regra em
[`CatalogoRegras.java`](../../escudo-proxy/src/main/java/br/com/raffadevs/escudo/waf/CatalogoRegras.java)
(acrescente `NOSQL_INJECTION` ao enum `Regra.Categoria`):

```java
Regra.de("NOSQL-001", Categoria.NOSQL_INJECTION, "Operadores do MongoDB em JSON",
        "\"\\$(where|ne|gt|lt|regex|expr|function)\"\\s*:", CRITICO),
```

Lembre: a regra recebe o texto **já normalizado** (minúsculo, decodificado, espaços colapsados).

**Passo 2:** acrescente payloads às listas de
[`MotorWafTest`](../../escudo-proxy/src/test/java/br/com/raffadevs/escudo/waf/MotorWafTest.java):

```java
// em ATAQUES
"{\"usuario\": {\"$ne\": null}, \"senha\": {\"$ne\": null}}",
// em LEGITIMOS: algo parecido que NÃO pode ser bloqueado
"O preço caiu de $ 120 para $ 99 na promoção",
```

**Passo 3:** `mvn -pl escudo-proxy test`. O teste falha se o ataque passar ou se o texto legítimo
for bloqueado.

Dicas para regras seguras:

- Evite quantificadores aninhados como `(a+)+` (ReDoS).
- Prefira pontuação `MEDIO` (3) para indícios que aparecem em texto comum, e `CRITICO` (5) só para
  padrões inequívocos.
- Use `Alvo.USER_AGENT` para regras que só fazem sentido nesse cabeçalho.

## 2. Adicionar um ataque ao harness

Exemplo: verificar se a aplicação aceita o método `TRACE` (Cross-Site Tracing).

Em [`SuiteExposicao.java`](../../escudo-harness/src/main/java/br/com/raffadevs/harness/suites/SuiteExposicao.java) (com `import java.util.Map;`):

```java
new Caso("EXP-05", CATEGORIA, "Método TRACE habilitado", Severidade.BAIXA, "A02:2025",
        c -> {
            Resposta r = c.enviar("TRACE", "/produtos", null, null, Map.of("X-Teste", "eco-123"));
            return Resultado.porEvidencia(r, r.sucesso() && r.contem("eco-123"),
                    "o servidor ecoou os cabeçalhos da requisição");
        }),
```

Regras de ouro:

1. **Evidência, não ausência de bloqueio.** Só retorne `vulneravel` quando a resposta provar o
   efeito. Na dúvida, `alerta`.
2. **IDs únicos** (há um teste que garante isso).
3. Ataques que bloqueiam o IP do harness entram em `SuiteForcaBruta`, que roda por último.

## 3. Adicionar uma nova defesa (filtro)

Exemplo: exigir `Content-Type: application/json` nos `POST` para `/api/**`.

```java
@Component
@Order(45) // depois do WAF (40), antes da assinatura (50)
public class FiltroTipoConteudo extends OncePerRequestFilter {

    private final RespostaBloqueio bloqueio;

    public FiltroTipoConteudo(RespostaBloqueio bloqueio) {
        this.bloqueio = bloqueio;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest req) {
        return !"POST".equals(req.getMethod()) || !req.getRequestURI().startsWith("/api/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse resp, FilterChain chain)
            throws ServletException, IOException {
        String tipo = req.getContentType();
        if (tipo == null || !tipo.toLowerCase().startsWith("application/json")) {
            bloqueio.bloquear(req, resp, 415, "Tipo de conteúdo não suportado",
                    TipoEvento.CONTEUDO_INVALIDO, "Content-Type=" + tipo);
            return;
        }
        chain.doFilter(req, resp);
    }
}
```

Acrescente `CONTEUDO_INVALIDO(2)` em `TipoEvento`: a reputação passa a contar esse evento
sozinha. Atualize o diagrama de componentes na
[seção 5](../arquitetura/05-visao-de-blocos.md) com o novo número de ordem.

## 4. Enviar eventos para outro destino

`CadeiaAuditoria.adicionarOuvinte` aceita qualquer `Consumer<EventoSeguranca>`. Exemplo de
alerta em tempo real para banimentos:

```java
@Component
public class AlertaBanimento {

    public AlertaBanimento(CadeiaAuditoria auditoria, NotificadorChat chat) {
        auditoria.adicionarOuvinte(evento -> {
            if (evento.tipo() == TipoEvento.IP_BANIDO) {
                chat.enviar("IP " + evento.ip() + " banido. Incidente " + evento.sequencia());
            }
        });
    }
}
```

Os ouvintes rodam na thread da requisição: para destinos lentos (HTTP, fila), entregue o
evento a um executor assíncrono.

## 5. Trocar o armazenamento em memória

O caminho para Redis, previsto no [ADR-0009](../adr/0009-estado-em-memoria.md):

1. Extrair interfaces dos repositórios internos (ex.: `RepositorioSessoes` com `salvar`,
   `buscar`, `registrarNonce(sessao, nonce, ttl)`).
2. A implementação atual vira `RepositorioSessoesMemoria`.
3. Criar `RepositorioSessoesRedis` com `SET NX EX` para nonces (atômico e com expiração),
   `HSET` + `EXPIRE` para sessões, e um script Lua para o token bucket.
4. Escolher a implementação por perfil Spring (`@Profile("redis")`).

Os testes atuais continuam valendo para a implementação em memória; a de Redis ganha testes
com Testcontainers.

## 6. Adicionar uma tela ao painel

1. Crie o componente em `frontend/src/componentes/`.
2. Chame a API com `canal.json(...)`, nunca com `fetch` direto, para que a requisição saia assinada.
3. Nunca use `v-html` com dados vindos da API ou da auditoria: a interpolação `{{ }}` já escapa.
4. Nada de `localStorage` para tokens: guarde só em memória, como o `PainelAuditoria` faz.
