# 11 · Riscos e débitos técnicos

## Riscos

| ID | Risco | Probabilidade | Impacto | Mitigação atual | Próximo passo |
|---|---|---|---|---|---|
| R1 | Evasão do WAF por técnica não coberta pelo normalizador | Média | Alto | Normalização em várias etapas; corpus de testes; harness no CI | Rodar o corpus do OWASP CRS e o sqlmap em modo tamper contra o escudo |
| R2 | Falso positivo bloqueia cliente legítimo | Média | Alto | Pontuação de anomalia; modo `MONITORAR`; base de textos legítimos | Painel de regras com taxa de disparo; exceções por rota |
| R3 | XSS dentro do próprio frontend usa o canal | Baixa | Alto | CSP sem inline e sem eval; chave não extraível; WAF contra XSS | Trusted Types; vincular a sessão a um cookie `HttpOnly` |
| R4 | Perda do estado ao reiniciar (sessões, bans) | Alta | Baixo | Clientes refazem o handshake sozinhos | Redis (ADR-0009) |
| R5 | Inundação de handshakes para esgotar memória | Baixa | Médio | Limite de 10/min por IP; teto de 100 000 sessões; limpeza periódica | Prova de trabalho leve no handshake sob ataque |
| R6 | `X-Forwarded-For` falsificado se `confiar-x-forwarded-for` for ligado sem balanceador | Baixa | Alto | Desligado por padrão; documentado | Lista de proxies confiáveis por CIDR |
| R7 | Token admin vazado | Baixa | Alto | Comparação em tempo constante; 10 pontos de reputação por tentativa errada; painel desligável | OIDC para o painel; restringir por rede |
| R8 | Relógio do cliente muito adiantado ou atrasado | Média | Baixo | Janela de 30 s configurável | Devolver o horário do servidor no handshake e compensar o desvio no cliente |

```mermaid
quadrantChart
    title Matriz de riscos
    x-axis Baixa probabilidade --> Alta probabilidade
    y-axis Baixo impacto --> Alto impacto
    quadrant-1 Tratar primeiro
    quadrant-2 Monitorar de perto
    quadrant-3 Aceitar
    quadrant-4 Reduzir custo
    R1 evasao WAF: [0.55, 0.85]
    R2 falso positivo: [0.5, 0.75]
    R3 XSS no frontend: [0.2, 0.9]
    R4 perda de estado: [0.85, 0.2]
    R5 inundacao: [0.25, 0.5]
    R6 XFF falso: [0.15, 0.8]
    R7 token vazado: [0.2, 0.7]
    R8 relogio: [0.55, 0.15]
```

## Débitos técnicos

| ID | Débito | Por que existe | Como pagar |
|---|---|---|---|
| D1 | Estado em memória (sessões, nonces, baldes, reputação, auditoria) | Simplicidade da primeira versão | Interfaces de repositório + implementação Redis |
| D2 | Regras do WAF compiladas no código | Testabilidade e clareza | Carregar de YAML com recarga a quente, mantendo os testes |
| D3 | Proxy bufferiza a resposta inteira | `HttpResponse.BodyHandlers.ofByteArray` é simples | Streaming com limite, para downloads grandes |
| D4 | Sem métricas Prometheus / OpenTelemetry | Fora do escopo inicial | Micrometer + Actuator protegido |
| D5 | Harness só conhece as rotas da app-alvo nas suítes de injeção | Foco em demonstração | Arquivo de alvos (rotas e parâmetros) configurável |
| D6 | Painel admin autenticado por token estático | Simplicidade | OIDC (Keycloak) com papel de auditor |
