# Política de segurança

## Uso responsável

O **escudo-harness** dispara ataques reais (SQL injection, XSS, força bruta, replay). Use-o
somente contra sistemas seus ou com autorização por escrito do responsável. Atacar sistemas
de terceiros sem permissão é crime no Brasil (Lei 12.737/2012) e na maioria dos países.

A **app-alvo** é vulnerável de propósito. Ela escuta só em `127.0.0.1`, não lê arquivos do
disco nem executa comandos (path traversal e command injection são simulados), mas mesmo
assim não deve ser publicada em nenhum servidor.

## Relatar uma vulnerabilidade no escudo

Se você encontrar uma forma de passar pelo escudo, abra uma *issue* com o prefixo
`[segurança]` descrevendo o payload e a versão. Para algo grave, prefira o contato privado
pelo perfil do GitHub antes de publicar.

## O que o escudo não promete

- **Não substitui código seguro.** Um WAF reduz a superfície de ataque, mas a aplicação ainda
  precisa usar consultas parametrizadas, escapar saídas e validar entradas.
- **Ofuscação não é criptografia.** O código do frontend continua sendo entregue ao
  navegador; a ofuscação aumenta o custo de leitura, não o impede. A proteção real está no
  servidor, que só aceita requisições assinadas pelo canal seguro.
- **Um XSS dentro da própria página pode usar o canal.** A chave HMAC não pode ser
  exportada, mas um script injetado na página consegue chamar as funções que a usam. Por
  isso a CSP restritiva e o WAF contra XSS fazem parte do mesmo desenho.
- **Estado em memória.** Reputação de IP, limites, sessões do canal e auditoria ficam na
  memória de uma instância. Para várias instâncias, troque por Redis (limites, sessões) e
  envie a auditoria para um SIEM.
