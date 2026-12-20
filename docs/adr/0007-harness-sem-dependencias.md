# ADR-0007: Harness em Java puro, sem dependências

- **Status:** Aceito
- **Data:** 2026-12-20
- **Decisores:** Rafael Martins

## Contexto

O harness precisa rodar em qualquer pipeline, inclusive em ambientes com acesso restrito a
repositórios de pacotes, e o relatório que ele gera contém respostas de um alvo hostil.

## Opções consideradas

1. Spring Boot + Jackson + biblioteca HTTP.
2. Java puro: `java.net.http`, `javax.crypto`, JSON e HTML gerados com escape próprio.

## Decisão

Opção 2. O jar só precisa de um JDK 17.

## Consequências

- **Positivas:** inicia em milissegundos; zero dependências para auditar ou atualizar; cabe em
  qualquer imagem com JRE.
- **Negativas:** JSON lido por expressão regular (suficiente para o handshake) e montado à mão;
  escape de HTML e JSON é responsabilidade do projeto (coberto por `RelatorioTest`).

## Verificação

`RelatorioTest.htmlEscapaEvidenciasVindasDoAlvo` garante que um payload XSS na evidência não
executa no relatório.
