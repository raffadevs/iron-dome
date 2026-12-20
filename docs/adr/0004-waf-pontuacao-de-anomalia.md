# ADR-0004: WAF por pontuação de anomalia depois de normalizar a entrada

- **Status:** Aceito
- **Data:** 2026-12-20
- **Decisores:** Rafael Martins

## Contexto

Um WAF que bloqueia na primeira regra que bate gera falsos positivos (o nome "D'Ávila", a palavra
"select"). Um WAF que olha a entrada crua é enganado por codificação dupla, entidades HTML ou
caracteres de largura total.

## Opções consideradas

1. Bloqueio por regra individual sobre a entrada crua.
2. ModSecurity com OWASP Core Rule Set.
3. Normalização em várias etapas + regras com pesos + limiar (modelo do CRS, implementado em Java).
4. Modelo de aprendizado de máquina.

## Decisão

Opção 3: `Normalizador` (URL decode até três vezes, entidades HTML, `\uXXXX`, NFKC, remoção de
comentários SQL, espaços, minúsculas) seguido de `MotorWaf`, em que cada regra pontua no máximo uma
vez por requisição e o bloqueio acontece com soma ≥ `escudo.waf.limiar` (padrão 5). Cada valor é cortado
em 16 KB antes dos regex.

## Consequências

- **Positivas:** poucos falsos positivos; evasões comuns neutralizadas; regras testáveis em unidade;
  modo `MONITORAR` para calibrar.
- **Negativas:** manter regras próprias exige curadoria; ataques que disparam só um indício fraco passam.
- **A acompanhar:** taxa de `WAF_ALERTA` por regra em produção.

## Verificação

`MotorWafTest` com 37 ataques que precisam ser bloqueados e 17 textos legítimos que não podem ser;
`NormalizadorTest`; harness INJ-01 a INJ-11.
