# ADR-0008: Respostas de bloqueio opacas, com número de incidente

- **Status:** Aceito
- **Data:** 2026-12-20
- **Decisores:** Rafael Martins

## Contexto

Se a resposta de bloqueio disser qual regra disparou, o atacante ajusta o payload até passar.
Se não disser nada, o desenvolvedor não consegue investigar um falso positivo.

## Opções consideradas

1. Resposta detalhada (regra, trecho).
2. Resposta genérica sem identificador.
3. Resposta genérica com número de incidente; detalhe só na auditoria.

## Decisão

Opção 3, no formato RFC 9457, sucessora da RFC 7807 (`application/problem+json`): `title`, `status`, `incidente`. O
`incidente` é a sequência do evento em `CadeiaAuditoria`. O mesmo vale para erros 5xx da aplicação,
mascarados pelo `EncaminhadorProxy`.

## Consequências

- **Positivas:** o atacante não aprende com o bloqueio; o suporte encontra o motivo em segundos;
  formato padrão, fácil de tratar no cliente.
- **Negativas:** exige acesso ao painel ou ao log para depurar.

## Verificação

`EscudoIntegracaoTest.sqlInjectionNaQueryEhBloqueada` confere que a resposta não contém o
identificador da regra.
