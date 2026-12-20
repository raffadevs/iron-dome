# Início rápido

Em 5 minutos: subir o laboratório, ver um ataque passar direto e ser barrado pelo escudo.

## Pré-requisitos

- Docker com Compose v2, **ou** JDK 17+, Maven 3.9+ e Node 22+
- `curl` e `openssl` (para gerar o token)

## 1. Subir

```bash
git clone https://github.com/raffadevs/iron-dome.git
cd iron-dome
export ESCUDO_ADMIN_TOKEN=$(openssl rand -hex 24)
docker compose up --build -d
```

| Serviço | Endereço |
|---|---|
| Painel (frontend) | http://localhost:5173 |
| Escudo | http://localhost:8080 |
| App-alvo, sem proteção | http://localhost:8081 |

## 2. Atacar direto e pelo escudo

```bash
# SQL injection direto na aplicação: o hash da senha do admin vaza
curl -s "http://localhost:8081/produtos?busca=x%27%20UNION%20SELECT%20id%2C%20senha_hash%2C%200%20FROM%20usuario%20--"

# O mesmo ataque pelo escudo: 403 com número de incidente
curl -s "http://localhost:8080/produtos?busca=x%27%20UNION%20SELECT%20id%2C%20senha_hash%2C%200%20FROM%20usuario%20--"
# {"type":"about:blank","title":"Requisição bloqueada","status":403,"incidente":1}   (o número varia)
```

```bash
# A API protegida, chamada por um script sem o canal seguro
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8081/api/protegido/produtos   # 200
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8080/api/protegido/produtos   # 401
```

## 3. Ver o incidente

```bash
curl -s -H "X-Escudo-Admin: $ESCUDO_ADMIN_TOKEN" \
  "http://localhost:8080/__escudo/admin/eventos?limite=5"
curl -s -H "X-Escudo-Admin: $ESCUDO_ADMIN_TOKEN" \
  http://localhost:8080/__escudo/admin/auditoria/verificar
# {"integra":true,"eventosVerificados":3,"primeiraSequenciaAdulterada":null}   (a contagem varia)
```

## 4. Rodar o harness completo

```bash
docker compose --profile ataque run --rm harness
open relatorio/relatorio.html      # no Linux: xdg-open
```

## 5. Usar o painel

Abra http://localhost:5173:

- **Loja**: chamadas assinadas funcionando.
- **Laboratório de ataques**: replay, adulteração, chamada sem assinatura, SQLi, XSS e source
  map disparados do seu navegador, com a resposta do escudo ao lado.
- **Auditoria**: cole o `ESCUDO_ADMIN_TOKEN` para ver os eventos e a verificação da cadeia.

## Sem Docker

```bash
mvn verify
java -jar app-alvo/target/app-alvo-1.0.0.jar &
ESCUDO_ADMIN_TOKEN=troque-isto java -jar escudo-proxy/target/escudo-proxy-1.0.0.jar &
(cd frontend && npm ci && npm run dev) &
java -jar escudo-harness/target/escudo-harness-1.0.0.jar \
  --alvo http://localhost:8081 --rotulo Direto \
  --alvo http://localhost:8080 --rotulo "Com escudo" \
  --token-admin troque-isto --saida relatorio
```

## Desligar

```bash
docker compose down
```
