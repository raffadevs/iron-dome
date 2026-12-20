# ADR-0002: Organizar as defesas como cadeia de filtros ordenada

- **Status:** Aceito
- **Data:** 2026-12-20
- **Decisores:** Rafael Martins

## Contexto

Há várias defesas (limite de corpo, reputação, limite de taxa, WAF, assinatura) com custos muito
diferentes. Elas precisam ser ligadas, desligadas e testadas separadamente, e a mais barata deve
recusar primeiro.

## Opções consideradas

1. Um único filtro grande com todas as verificações.
2. Spring Security com `SecurityFilterChain`.
3. Uma cadeia de `OncePerRequestFilter` independentes, ordenados por `@Order` (padrão Chain of
   Responsibility).

## Decisão

Usar **filtros Servlet independentes**, um por capacidade, na ordem 10 (entrada), 20 (reputação),
30 (limite), 40 (WAF), 50 (assinatura). Os filtros conversam só pela auditoria
(`RespostaBloqueio` → `CadeiaAuditoria` → ouvintes).

## Consequências

- **Positivas:** cada defesa cabe num pacote e num teste; IP banido é recusado antes da análise
  cara; nova defesa = novo filtro com um número de ordem.
- **Negativas:** a ordem é uma convenção (números em anotações) que precisa estar documentada;
  o Spring Security não foi usado, então autenticação de usuários continua com a aplicação.
- **Neutras:** a leitura do corpo fica centralizada no primeiro filtro (`RequisicaoEmCache`), que os
  outros reutilizam.

## Verificação

O diagrama de componentes da [seção 5](../arquitetura/05-visao-de-blocos.md) lista a ordem; uma
mudança de `@Order` sem atualizar o diagrama é tratada como defeito de revisão.
