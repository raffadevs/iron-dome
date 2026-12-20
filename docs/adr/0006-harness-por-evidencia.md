# ADR-0006: Harness decide por evidência e serve de portão de CI

- **Status:** Aceito
- **Data:** 2026-12-20
- **Decisores:** Rafael Martins

## Contexto

Dizer "estamos protegidos" sem prova não convence auditoria nem cliente. Scanners genéricos geram
muitos achados duvidosos ("não foi bloqueado, talvez seja vulnerável").

## Opções consideradas

1. Usar só scanners prontos (ZAP, Nuclei).
2. Harness próprio que marca vulnerável quando o ataque não é bloqueado.
3. Harness próprio que marca vulnerável só com evidência na resposta, comparando alvos.

## Decisão

Opção 3. Cada `Caso` define a evidência de sucesso (hash vazado, script refletido, pedido
duplicado). Estados: `VULNERAVEL`, `PROTEGIDO`, `ALERTA` (não bloqueado, sem prova), `ERRO`. Com
`--falhar-se-vulneravel`, o processo sai com código 2 se o último alvo tiver vulnerabilidade.

## Consequências

- **Positivas:** relatório confiável, sem falso alarme; comparação antes/depois mostra o valor do
  escudo; regressão de segurança quebra o build.
- **Negativas:** cada caso precisa conhecer a evidência do alvo (por isso as suítes de injeção miram
  a app-alvo); não substitui um pentest.
- **Neutras:** scanners prontos continuam úteis como complemento.

## Verificação

Job `ataque` do CI; `RelatorioTest` (nota e escape).
