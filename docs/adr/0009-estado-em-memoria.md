# ADR-0009: Estado em memória na primeira versão

- **Status:** Aceito
- **Data:** 2026-12-20
- **Decisores:** Rafael Martins

## Contexto

Sessões do canal, nonces, baldes de limite, reputação e auditoria precisam de armazenamento rápido
com expiração. Uma instância atende ao laboratório e a aplicações de porte médio.

## Opções consideradas

1. Memória do processo (`ConcurrentHashMap` + limpeza agendada).
2. Redis desde o início.
3. Banco relacional.

## Decisão

Opção 1 agora, com cada estado encapsulado num único componente (`ServicoCanal`, `LimitadorTaxa`,
`ReputacaoIp`, `CadeiaAuditoria`), para que a troca por Redis mude só esses componentes.

## Consequências

- **Positivas:** zero infraestrutura extra; latência mínima; testes simples.
- **Negativas:** reinício perde sessões (os clientes refazem o handshake) e banimentos; não escala
  horizontalmente: duas instâncias não compartilham nonces, o que abriria espaço para replay entre elas.
- **Gatilho de revisão:** necessidade de mais de uma instância.

## Verificação

Revisão obrigatória antes de qualquer implantação com réplicas; plano em
[potencial-arquitetural.md](../evolucao/potencial-arquitetural.md).
