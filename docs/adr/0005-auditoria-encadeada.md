# ADR-0005: Auditoria encadeada por SHA-256

- **Status:** Aceito
- **Data:** 2026-12-20
- **Decisores:** Rafael Martins

## Contexto

Um invasor que entra no servidor tenta apagar os registros do próprio ataque. Logs comuns não
mostram que foram alterados.

## Opções consideradas

1. Log de texto simples.
2. Assinatura digital de cada evento.
3. Cadeia de hashes (cada evento inclui o hash do anterior), com envio contínuo para fora do servidor.

## Decisão

Opção 3: `CadeiaAuditoria` calcula `hash = SHA-256(campos ‖ hashAnterior)`, mantém os 2 000 mais
recentes e a âncora, e expõe `verificar()`. Cada evento também sai no logger `escudo.auditoria` para ser
coletado por um SIEM.

## Consequências

- **Positivas:** qualquer alteração ou remoção no meio da cadeia é detectada e localizada; custo de
  um SHA-256 por evento.
- **Negativas:** detecta, não impede; quem controla o processo pode recalcular a cadeia inteira em
  memória. A proteção real vem de enviar os eventos para fora (SIEM, armazenamento WORM) assim que
  são gerados.

## Verificação

`CadeiaAuditoriaTest` (adulteração detectada, cadeia íntegra após descarte dos antigos);
`GET /__escudo/admin/auditoria/verificar`.
