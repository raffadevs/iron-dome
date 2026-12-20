# 10 · Requisitos de qualidade

## Árvore de qualidade

Baseada nas nove características do modelo de qualidade de produto da **ISO/IEC 25010:2023**.
As folhas são os cenários testáveis da tabela seguinte.

```mermaid
mindmap
  root((Qualidade do<br/>Iron Dome))
    Segurança
      Integridade
        Q1 adulteração recusada
        Q2 auditoria detecta alteração
      Resistência
        Q3 ataques do harness bloqueados
        Q4 replay recusado
      Autenticidade
        Q5 só cliente com handshake usa a API
      Responsabilização
        Q6 todo bloqueio rastreável
      Confidencialidade
        Q7 nenhum stack trace ou source map vaza
    Adequação funcional
      Correção
        Q8 zero falso positivo na base
    Eficiência de desempenho
      Comportamento no tempo
        Q9 sem ReDoS
      Utilização de recursos
        Q10 memória estável
    Manutenibilidade
      Modificabilidade
        Q11 nova regra em uma linha
      Testabilidade
        Q12 tempo simulado nos testes
    Flexibilidade
      Adaptabilidade
        Q13 qualquer upstream
    Capacidade de interação
      Operabilidade
        Q14 modo monitorar
```

## Cenários de qualidade

Formato: **estímulo → ambiente → resposta → medida**. A coluna "Verificação" diz onde o
cenário é comprovado automaticamente.

| ID | Cenário | Medida | Verificação |
|---|---|---|---|
| Q1 | Um cliente altera o corpo de uma requisição já assinada | A requisição é recusada com 401 e não chega à aplicação | `ServicoCanalTest.recusaCorpoAdulterado`, harness API-03 |
| Q2 | Alguém altera um evento já gravado na auditoria | `verificar()` aponta a sequência exata do primeiro evento alterado | `CadeiaAuditoriaTest.detectaEventoAdulterado` |
| Q3 | O harness ataca a aplicação pelo escudo | 0 casos `VULNERAVEL` | Job `ataque` do CI com `--falhar-se-vulneravel` |
| Q4 | Uma requisição válida é reenviada | Segunda tentativa recusada, mesmo dentro da janela de 30 s | `ServicoCanalTest.recusaReenvioDaMesmaRequisicao`, harness API-02 |
| Q5 | Um script chama a API sem handshake ou com chave inventada | 401 em 100% das tentativas | Harness API-01 e API-04 |
| Q6 | Qualquer bloqueio acontece | A resposta traz um `incidente` que é a sequência do evento gravado na auditoria | `RespostaBloqueio`, `EscudoIntegracaoTest.sqlInjectionNaQueryEhBloqueada` |
| Q7 | A aplicação lança uma exceção não tratada | A resposta não contém nome de classe, pacote ou linha | `EscudoIntegracaoTest.erroDaAplicacaoEhMascarado`, harness EXP-02 |
| Q8 | Usuários enviam nomes com apóstrofo, endereços, JSON, fórmulas | 0 bloqueios nos 17 textos de referência | `MotorWafTest.naoBloqueiaTextoLegitimo` |
| Q9 | Um atacante envia 2 MB de entrada para travar o regex | Análise em menos de 2 s | `MotorWafTest.valorGiganteNaoTravaOMotor` |
| Q10 | Milhares de IPs distintos fazem uma requisição cada | Baldes ociosos removidos a cada 60 s; sessões limitadas a 100 000 | `LimitadorTaxaTest.baldesOciososSaoRemovidos` |
| Q11 | É preciso detectar um novo padrão de ataque | Uma linha em `CatalogoRegras` e um payload no teste | [estendendo.md](../guias/estendendo.md) |
| Q12 | Um teste precisa de 16 minutos de tempo decorrido | Executa em milissegundos com relógio injetado | `RelogioAjustavel` |
| Q13 | Proteger uma API em Node, PHP ou .NET | Só `ESCUDO_UPSTREAM` muda | [exemplos-de-uso.md](../guias/exemplos-de-uso.md) |
| Q14 | Ligar o escudo num sistema em produção sem risco de bloquear clientes | `waf.modo: MONITORAR` registra sem bloquear | `FiltroWaf` |

## Trocas conscientes (trade-offs)

| Ganho | Custo aceito |
|---|---|
| Canal assinado impede robôs e replay | Exige o handshake: clientes que não são o frontend (integrações B2B) precisam usar a mesma biblioteca ou uma rota não protegida |
| Sessão amarrada ao User-Agent dificulta o roubo de sessão | Atualização do navegador no meio da sessão força um novo handshake (transparente para o usuário) |
| Pontuação de anomalia reduz falsos positivos | Um ataque que dispara só uma regra fraca passa; por isso a aplicação ainda precisa de código seguro |
| Respostas opacas não ensinam o atacante | O desenvolvedor precisa consultar a auditoria para entender um bloqueio |
| Estado em memória é simples de operar | Não escala horizontalmente sem a evolução para Redis |
