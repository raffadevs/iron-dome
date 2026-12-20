# Exemplos de uso

## 1. Proteger uma aplicação que já existe

O escudo não precisa saber em que linguagem a aplicação foi feita.

### Uma API Node.js em `localhost:3000`

```bash
java -jar escudo-proxy-1.0.0.jar \
  --escudo.upstream=http://localhost:3000 \
  --escudo.admin.token="$(openssl rand -hex 24)"
```

Os clientes passam a usar `http://localhost:8080` no lugar de `:3000`, e a porta 3000 deixa
de ser exposta.

### Um sistema PHP legado, com Docker Compose

```yaml
services:
  legado:
    image: minha-empresa/sistema-legado:2019
    expose: ["80"]            # sem "ports": só o escudo enxerga o sistema
  escudo:
    image: ghcr.io/raffadevs/iron-dome-escudo:1.0.0
    environment:
      ESCUDO_UPSTREAM: http://legado:80
      ESCUDO_ADMIN_TOKEN: ${ESCUDO_ADMIN_TOKEN}
      ESCUDO_CANAL_ROTASPROTEGIDAS: /nenhuma-rota   # o legado não tem frontend com o canal
    ports: ["8080:8080"]
    read_only: true
    tmpfs: [/tmp]
```

> A imagem `ghcr.io/raffadevs/iron-dome-escudo` é ilustrativa: publique a sua com
> `docker build -f Dockerfile.java --build-arg MODULO=escudo-proxy`.

## 2. Ligar em produção sem risco: modo de monitoramento

```yaml
# application-producao.yml
escudo:
  waf:
    modo: MONITORAR          # registra WAF_ALERTA, não bloqueia
```

```bash
java -jar escudo-proxy-1.0.0.jar --spring.profiles.active=producao
```

Depois de alguns dias, veja quais regras dispararam em tráfego legítimo:

```bash
curl -s -H "X-Escudo-Admin: $TOKEN" "http://escudo:8080/__escudo/admin/eventos?limite=1000" \
  | jq -r '.[] | select(.tipo=="WAF_ALERTA") | .detalhe' | sort | uniq -c | sort -rn
```

Ajuste o `limiar` ou as rotas ignoradas e troque para `BLOQUEAR`.

## 3. Ajustes de configuração comuns

```yaml
escudo:
  waf:
    limiar: 7                            # menos sensível
    rotas-ignoradas:
      - /upload/**                       # arquivos binários grandes
  limite:
    capacidade-global: 300
    recarga-por-segundo-global: 50
    rotas:
      - padrao: /login
        capacidade: 5
        recarga-por-minuto: 5
      - padrao: /api/recuperar-senha
        capacidade: 3
        recarga-por-minuto: 1
  reputacao:
    limiar-banimento: 20                 # mais rígido
    duracao-banimento: 1h
  canal:
    rotas-protegidas:
      - /api/**
      - /graphql
    janela-tempo: 60s                    # clientes com relógio impreciso
  respostas:
    mascarar-erros: true
```

Cada propriedade também funciona como variável de ambiente, por exemplo
`ESCUDO_WAF_LIMIAR=7` ou `ESCUDO_REPUTACAO_DURACAOBANIMENTO=1h`.

## 4. Usar o canal seguro no seu frontend

O arquivo [`canalSeguro.ts`](../../frontend/src/seguranca/canalSeguro.ts) não depende de Vue:
copie para um projeto React, Angular ou JavaScript puro.

```ts
import { CanalSeguro } from './seguranca/canalSeguro'

const canal = new CanalSeguro()        // usa a origem da página

// GET assinado, com JSON tipado
const produtos = await canal.json<Produto[]>('/api/protegido/produtos')

// POST assinado: o corpo precisa ser string, porque é assinado como foi enviado
const pedido = await canal.json<{ pedido: number }>('/api/protegido/pedidos', {
  method: 'POST',
  body: JSON.stringify({ produtoId: 1, quantidade: 2 }),
})
```

Com React, um hook simples:

```tsx
const canal = new CanalSeguro()

export function useApi<T>(caminho: string) {
  const [dados, setDados] = useState<T | null>(null)
  const [erro, setErro] = useState<Error | null>(null)
  useEffect(() => {
    canal.json<T>(caminho).then(setDados).catch(setErro)
  }, [caminho])
  return { dados, erro }
}
```

A renovação da sessão é automática: quando o escudo responde com
`X-Escudo-Renovar-Sessao: 1`, o `CanalSeguro` refaz o handshake e reenvia a requisição.

## 5. Integração servidor a servidor

Um parceiro que precisa chamar a mesma API usa o mesmo protocolo.

- **Python:** [`exemplos/cliente_canal.py`](exemplos/cliente_canal.py), testado contra o escudo.

  ```bash
  pip install cryptography requests
  python docs/guias/exemplos/cliente_canal.py https://api.minhaempresa.com.br
  ```

- **Java:** a classe [`ClienteCanal`](../../escudo-harness/src/main/java/br/com/raffadevs/harness/nucleo/ClienteCanal.java)
  do harness é um cliente completo, sem dependências.

Para outra linguagem, implemente o protocolo da [referência](referencia-api.md#protocolo-do-canal-seguro--versão-1)
e confira com o vetor de teste publicado lá.

## 6. Harness

### Comparar antes e depois

```bash
java -jar escudo-harness-1.0.0.jar \
  --alvo http://localhost:8081 --rotulo Direto \
  --alvo http://localhost:8080 --rotulo "Com escudo" \
  --token-admin "$ESCUDO_ADMIN_TOKEN" \
  --saida relatorio
```

### Rodar só uma categoria ou um caso

```bash
java -jar escudo-harness-1.0.0.jar --alvo http://localhost:8080 --apenas API      # abuso de API
java -jar escudo-harness-1.0.0.jar --alvo http://localhost:8080 --apenas INJ-04   # um caso
```

### Como portão de qualidade no GitHub Actions de outro projeto

```yaml
- name: Ataques controlados
  run: |
    java -jar escudo-harness.jar \
      --alvo http://localhost:8080 --rotulo "Homologação" \
      --token-admin "${{ secrets.ESCUDO_ADMIN_TOKEN }}" \
      --saida relatorio --falhar-se-vulneravel
- uses: actions/upload-artifact@v4
  if: always()
  with: { name: relatorio-de-ataques, path: relatorio/ }
```

### Ler o resultado

| Status | Significa | O que fazer |
|---|---|---|
| `VULNERÁVEL` | A resposta prova que o ataque funcionou | Corrigir; o build com `--falhar-se-vulneravel` quebra |
| `alerta` | Não foi bloqueado, mas não há prova de exploração | Revisar manualmente |
| `protegido` | Bloqueado ou sem efeito | Nada |
| `erro` | Sem conexão ou o teste não se aplica | Conferir se o alvo está no ar |

A **nota** é o percentual de casos sem vulnerabilidade comprovada, desconsiderando erros.

### Consumir o JSON em outra ferramenta

```bash
jq '.execucoes[-1].casos[] | select(.status=="VULNERAVEL") | {id, nome, evidencia}' \
  relatorio/relatorio.json
```

## 7. Painel administrativo pela linha de comando

```bash
T="X-Escudo-Admin: $ESCUDO_ADMIN_TOKEN"; E=http://localhost:8080/__escudo/admin

curl -s -H "$T" $E/estatisticas | jq
curl -s -H "$T" "$E/eventos?limite=20" | jq -r '.[] | "\(.sequencia) \(.tipo) \(.ip) \(.caminho)"'
curl -s -H "$T" $E/auditoria/verificar
curl -s -X POST -H "$T" $E/reiniciar-contadores     # desbanir todos (use com cuidado)
```

## 8. Encontrar o motivo de um bloqueio

Um usuário diz que recebeu "Requisição bloqueada, incidente 1532":

```bash
curl -s -H "X-Escudo-Admin: $TOKEN" "http://escudo:8080/__escudo/admin/eventos?limite=1000" \
  | jq '.[] | select(.sequencia==1532)'
```

```json
{ "sequencia": 1532, "tipo": "WAF_BLOQUEIO", "caminho": "/clientes",
  "detalhe": "pontuacao=6 regras=XSS-004@CORPO,SQLI-003@CORPO", ... }
```

Com isso dá para decidir se foi ataque ou falso positivo, e, nesse caso, ajustar a regra ou o limiar.
