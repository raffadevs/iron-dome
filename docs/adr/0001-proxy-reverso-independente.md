# ADR-0001: Proteger por proxy reverso, independente da linguagem

- **Status:** Aceito
- **Data:** 2026-12-20
- **Decisores:** Rafael Martins

## Contexto

Sistemas legados com falhas conhecidas raramente podem ser corrigidos rápido: a equipe original saiu, o
código não tem testes, ou a correção exige uma janela de mudança longa. Ao mesmo tempo, a proteção
precisa valer para aplicações em Java, Node, PHP ou .NET.

## Opções consideradas

1. Biblioteca (filtro Servlet, middleware Express) embutida em cada aplicação.
2. Agente de instrumentação (RASP) na JVM.
3. Proxy reverso separado, na frente da aplicação.

## Decisão

Proteger por **proxy reverso** (`escudo-proxy`). A aplicação não sabe que ele existe; o único
acoplamento é a URL em `escudo.upstream`.

## Consequências

- **Positivas:** independente de linguagem; liga e desliga sem deploy da aplicação; um ponto único
  para auditoria e política.
- **Negativas:** um salto de rede a mais (latência de LAN); o escudo enxerga só HTTP, não o contexto
  interno (ex.: qual usuário está logado); passa a ser um ponto único de falha, que pede alta
  disponibilidade.
- **A acompanhar:** latência adicionada no p99.

## Verificação

`EscudoIntegracaoTest` sobe o escudo na frente de uma aplicação falsa que não tem nenhuma dependência
do projeto; o job `ataque` do CI faz o mesmo com a app-alvo.
