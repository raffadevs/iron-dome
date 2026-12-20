# 02 · Restrições

## Técnicas

| Restrição | Motivo | Consequência no desenho |
|---|---|---|
| Java 17 (LTS) e Spring Boot 3.3 no escudo | Stack dominante em órgãos públicos e empresas brasileiras; suporte de longo prazo | Filtros Servlet (`OncePerRequestFilter`), configuração tipada com `@ConfigurationProperties` |
| Harness em Java puro, sem dependências de runtime | Precisa rodar em qualquer pipeline de CI com só um JDK | `java.net.http.HttpClient`, JSON montado à mão, ver [ADR-0007](../adr/0007-harness-sem-dependencias.md) |
| Criptografia só com primitivas disponíveis nos dois lados: JCA (Java) e Web Crypto API (navegador) | Nenhuma biblioteca de criptografia de terceiros no navegador | ECDH P-256, HKDF-SHA256, HMAC-SHA256, ver [ADR-0003](../adr/0003-canal-ecdh-hkdf-hmac.md) |
| Frontend em Vue 3 + TypeScript + Vite 5 | Stack do autor; build com plugins Rollup permite ofuscar e calcular SRI | Plugins em `frontend/plugins/` |
| CSP sem `unsafe-eval` e sem script inline | Defesa contra XSS no próprio painel | Ofuscador configurado sem `eval`; Vue usado no modo runtime |
| Nenhum dado pessoal armazenado | Reduz o escopo de LGPD | Só IP, método, caminho e detalhe técnico na auditoria; nada de corpo de requisição |

## Organizacionais

| Restrição | Consequência |
|---|---|
| Projeto de portfólio mantido por uma pessoa | Preferência por soluções simples de operar: estado em memória, um único jar por módulo |
| A aplicação-alvo é vulnerável de propósito | Escuta só em `127.0.0.1`; path traversal e command injection são simulados; ver [SECURITY.md](../../SECURITY.md) |
| Ataques só contra sistemas próprios ou autorizados | O harness avisa isso ao iniciar e o relatório repete o aviso |

## Convenções

| Convenção | Onde |
|---|---|
| Nomes de domínio em português (`ReputacaoIp`, `LimitadorTaxa`) e termos técnicos consagrados em inglês (`nonce`, `token bucket`) | Todo o código |
| Um pacote por capacidade de segurança, não por camada técnica | `escudo-proxy/src/main/java/.../escudo/` |
| Toda configuração no prefixo `escudo.*`, sobrescrevível por variável de ambiente | `application.yml` |
| Respostas de erro no formato RFC 9457 (sucessora da RFC 7807) (`application/problem+json`) | `comum/RespostaBloqueio` |
| Documentação de arquitetura no repositório, em Markdown + Mermaid | `docs/` |
| Decisões relevantes registradas como ADR (formato de Michael Nygard) | `docs/adr/` |
