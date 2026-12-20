# Operação

## Lista de verificação antes de produção

- [ ] `ESCUDO_ADMIN_TOKEN` vindo de um cofre de segredos, com pelo menos 32 caracteres aleatórios
- [ ] `/__escudo/admin/*` acessível só pela rede administrativa
- [ ] TLS terminado antes do escudo, com HSTS
- [ ] `ESCUDO_CONFIAR_XFF=true` **somente** se o balanceador sobrescreve `X-Forwarded-For`
- [ ] Logger `escudo.auditoria` coletado e enviado ao SIEM
- [ ] Primeira semana com `escudo.waf.modo=MONITORAR`
- [ ] A aplicação não é acessível diretamente, só pelo escudo
- [ ] Harness rodando no CI contra o ambiente de homologação
- [ ] Uma única instância do escudo (até a evolução para Redis; ver [ADR-0009](../adr/0009-estado-em-memoria.md))

## O que monitorar

| Sinal | Onde | Alerta sugerido |
|---|---|---|
| Eventos `IP_BANIDO` | log `escudo.auditoria` | Mais de 10 em 5 min (ataque em andamento) |
| Eventos `WAF_BLOQUEIO` por rota | log | Pico repentino numa rota (varredura) |
| Eventos `REPLAY_DETECTADO` | log | Qualquer ocorrência merece investigação |
| Eventos `ADMIN_ACESSO_NEGADO` | log | Qualquer ocorrência |
| Eventos `ERRO_MASCARADO` | log | Taxa crescente (problema na aplicação, não ataque) |
| `GET /admin/auditoria/verificar` | painel | `integra=false` é incidente de segurança |
| `sessoesCanalAtivas` | `/admin/estatisticas` | Perto de 100 000 (possível inundação de handshakes) |

Exemplo de linha de log, pronta para indexar:

```text
WARN escudo.auditoria : evento=WAF_BLOQUEIO seq=41 ip=203.0.113.7 metodo=GET caminho=/produtos detalhe="pontuacao=5 regras=SQLI-002@QUERY" hash=4ab1…
```

Consulta equivalente no Elasticsearch/OpenSearch (com o campo `evento` extraído):

```text
evento:IP_BANIDO AND @timestamp:[now-5m TO now]
```

## Procedimentos

### Um cliente legítimo foi bloqueado

1. Peça o número do **incidente** que aparece na resposta.
2. Ache o evento: `GET /__escudo/admin/eventos?limite=1000` e filtre pela `sequencia`.
3. Veja as regras no `detalhe`. Se for falso positivo: aumente o `limiar`, ignore a rota
   (`waf.rotas-ignoradas`) ou ajuste a regra (com um teste novo em `LEGITIMOS`).
4. Se o IP foi banido por causa disso: `POST /__escudo/admin/reiniciar-contadores`.

### Ataque em andamento

1. Confirme pelos eventos `IP_BANIDO` e pelas rotas atacadas.
2. Se o ataque vem de muitos IPs (distribuído), reduza `reputacao.limiar-banimento` e
   `limite.capacidade-global` temporariamente e reinicie com a nova configuração.
3. Bloqueie as faixas no balanceador ou no WAF de borda do provedor de nuvem.
4. Verifique a integridade da auditoria e exporte os eventos para a análise pós-incidente.

### `auditoria/verificar` retornou `integra: false`

Trate como **incidente de segurança**: alguém alterou a memória do processo ou o código.

1. Não reinicie o escudo (a memória é a evidência).
2. Compare os eventos em memória com os já enviados ao SIEM a partir de `primeiraSequenciaAdulterada`.
3. Isole o host e siga o plano de resposta a incidentes da organização.

### Rotacionar o token admin

1. Gere um novo: `openssl rand -hex 32`.
2. Atualize o cofre e reinicie o escudo. As sessões do canal se perdem; os clientes refazem o
   handshake sozinhos, sem impacto para o usuário.

## Capacidade e desempenho

| Recurso | Comportamento |
|---|---|
| Memória por sessão do canal | ~200 bytes + nonces dos últimos 60 s |
| Teto de sessões | 100 000 (≈ 20 MB) |
| Auditoria em memória | 2 000 eventos |
| Baldes de limite | Removidos quando ociosos (a cada 60 s) |
| Corpo máximo | 1 MiB (configurável) |
| CPU dominante | ECDH no handshake (uma vez a cada 15 min por cliente) e regex do WAF |
