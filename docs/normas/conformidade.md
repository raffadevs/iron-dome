# Conformidade com normas e padrões

Este documento mostra como a arquitetura do Iron Dome se relaciona com normas de
**arquitetura de software**, de **qualidade** e de **segurança**. Ele não é um certificado:
é um mapa rastreável de "o que a norma pede" para "onde o sistema atende", útil numa
auditoria ou numa revisão de arquitetura.

```mermaid
flowchart LR
    subgraph arq["Arquitetura de software"]
        n1["ISO/IEC/IEEE 42010:2022<br/>descrição arquitetural"]
        n2["arc42<br/>estrutura do documento"]
        n3["C4 model<br/>diagramas em níveis"]
        n4["ADR · Nygard<br/>registro de decisões"]
    end
    subgraph qual["Qualidade"]
        n5["ISO/IEC 25010:2023<br/>modelo de qualidade"]
    end
    subgraph seg["Segurança"]
        n6["ISO/IEC 27001:2022<br/>Anexo A"]
        n7["OWASP Top 10:2025"]
        n8["OWASP ASVS 5.0"]
        n9["NIST, FIPS, RFCs<br/>criptografia e HTTP"]
        n10["LGPD"]
    end
    arq --> doc["docs/"]
    qual --> doc
    seg --> cod["código + testes + harness"]
    doc <--> cod
```

## Arquitetura de software

### ISO/IEC/IEEE 42010 · descrição arquitetural

A norma define o que uma descrição de arquitetura deve conter: partes interessadas, suas
preocupações, pontos de vista que respondem a elas, visões que aplicam esses pontos de vista e
a justificativa das decisões.

| Elemento da 42010 | Onde está |
|---|---|
| Identificação do sistema e do propósito | [01 · Introdução](../arquitetura/01-introducao-e-objetivos.md) |
| Partes interessadas | [01 · Partes interessadas](../arquitetura/01-introducao-e-objetivos.md#partes-interessadas) |
| Preocupações | Tabela abaixo |
| Pontos de vista e visões | Tabela abaixo; seções 03 a 08 |
| Correspondências entre visões | Os nomes de componentes são os mesmos em todas as visões e no código |
| Justificativa (rationale) | [ADRs](../adr/README.md) e [09 · Decisões](../arquitetura/09-decisoes.md) |

**Preocupações × pontos de vista**

| Preocupação | Parte interessada | Ponto de vista | Visão |
|---|---|---|---|
| Que ataques são barrados e como provar? | Segurança, gestão | Segurança | [Modelo de ameaças](modelo-de-ameacas.md), [10 · Qualidade](../arquitetura/10-requisitos-de-qualidade.md) |
| Preciso mudar minha aplicação? | Dev da aplicação | Contexto | [03 · Contexto](../arquitetura/03-contexto-e-escopo.md) |
| Como o sistema é decomposto? | Devs | Funcional / lógico | [05 · Blocos](../arquitetura/05-visao-de-blocos.md) |
| O que acontece numa requisição? | Devs, segurança | Comportamental | [06 · Execução](../arquitetura/06-visao-de-execucao.md) |
| Como implanto e escalo? | Operação | Implantação | [07 · Implantação](../arquitetura/07-visao-de-implantacao.md) |
| Como integro meu cliente? | Dev do frontend | Interface | [Referência da API](../guias/referencia-api.md) |
| Como estendo? | Devs | Desenvolvimento | [Estendendo](../guias/estendendo.md) |
| Para onde isso evolui? | Gestão, arquitetura | Evolução | [Potencial arquitetural](../evolucao/potencial-arquitetural.md) |

### arc42

As 12 seções do modelo arc42 estão em [`docs/arquitetura/`](../arquitetura), numeradas como no modelo.

### C4 model

| Nível | Diagrama |
|---|---|
| 1 · Contexto | [03 · Contexto](../arquitetura/03-contexto-e-escopo.md) |
| 2 · Containers | [05 · Containers](../arquitetura/05-visao-de-blocos.md#nível-2-containers) |
| 3 · Componentes | [05 · Componentes do escudo-proxy e do harness](../arquitetura/05-visao-de-blocos.md#nível-3-componentes-do-escudo-proxy) |
| 4 · Código | [05 · Classes centrais](../arquitetura/05-visao-de-blocos.md#nível-4-classes-centrais) |
| Complementares | Implantação (seção 07), dinâmicos (seção 06) |

### Princípios de projeto aplicados

| Princípio | Aplicação |
|---|---|
| Responsabilidade única (SOLID) | Um filtro por defesa; `Normalizador` separado de `MotorWaf`; `Relatorio` separado de `HarnessApp` |
| Aberto/fechado | Nova regra = novo item em `CatalogoRegras`; novo ataque = novo `Caso`; nenhuma classe existente muda |
| Inversão de dependência | Relógios injetados (`Clock`, `LongSupplier`); `MotorWaf` aceita uma lista de regras no construtor |
| Observer | `CadeiaAuditoria` notifica `ReputacaoIp` sem conhecê-la |
| Chain of Responsibility | Cadeia de filtros (ADR-0002) |
| Strategy | Cada `Caso` do harness traz sua `Ataque` como função |
| Secure by default | Painel admin desligado, WAF bloqueando, `X-Forwarded-For` ignorado |
| Twelve-Factor App | Configuração por ambiente (III), logs como fluxo em stdout (XI), processos sem estado compartilhado em disco (VI) |

## Qualidade · ISO/IEC 25010:2023

O modelo de qualidade de produto da edição 2023 tem nove características. A tabela diz quais
o Iron Dome trata, com que mecanismo e qual cenário da [seção 10](../arquitetura/10-requisitos-de-qualidade.md)
a comprova.

| Característica | Subcaracterísticas tratadas | Mecanismo | Cenários |
|---|---|---|---|
| Adequação funcional | Correção | Corpus de textos legítimos | Q8 |
| Eficiência de desempenho | Comportamento no tempo, utilização de recursos | Corte de 16 KB, corpo lido uma vez, limpeza agendada | Q9, Q10 |
| Compatibilidade | Interoperabilidade | Proxy HTTP genérico; protocolo do canal com vetores cruzados Java/Web Crypto | Q13 |
| Capacidade de interação | Operabilidade, proteção contra erro do usuário | Modo `MONITORAR`, renovação transparente da sessão | Q14 |
| Confiabilidade | Tolerância a falhas | Falhar fechado; 502 controlado se a aplicação cair | — |
| **Segurança** | Confidencialidade, integridade, autenticidade, responsabilização, resistência | Todo o escudo | Q1 a Q7 |
| Manutenibilidade | Modularidade, modificabilidade, testabilidade | Pacotes por capacidade; injeção de relógio | Q11, Q12 |
| Flexibilidade | Adaptabilidade, escalabilidade (planejada) | Upstream configurável; estado encapsulado para troca por Redis | Q13 |
| Proteção (safety) | Falha segura | Recusa como comportamento padrão diante de dúvida | — |

## Segurança

### OWASP Top 10:2025

| Categoria | Como o Iron Dome trata | Ataques do harness |
|---|---|---|
| A01 Broken Access Control | Canal assinado nas rotas `/api/**`; painel admin com token; path traversal e SSRF no WAF | INJ-08, API-01 |
| A02 Security Misconfiguration | Cabeçalhos de segurança impostos; remoção de `Server`/`X-Powered-By`; source maps recusados; padrões seguros | INJ-11, EXP-01, EXP-03, EXP-04 |
| A03 Software Supply Chain Failures | SRI nos scripts; harness sem dependências; bloqueio de exploração de componentes vulneráveis (Log4Shell) | INJ-10 |
| A04 Cryptographic Failures | Primitivas padrão (P-256, HKDF, HMAC-SHA256); validação de ponto; tempo constante; chaves não extraíveis | API-05 |
| A05 Injection | WAF com normalização: SQL, XSS, comandos, JNDI | INJ-01 a INJ-07, INJ-09 |
| A06 Insecure Design | Modelo de ameaças; defesa em profundidade; anti-replay por desenho | API-02 |
| A07 Authentication Failures | Limite por rota no login; banimento por reputação; sessão do canal ligada ao cliente | BRU-01, API-04, API-06 |
| A08 Software or Data Integrity Failures | Hash do corpo na assinatura; auditoria encadeada; SRI | API-03 |
| A09 Security Logging and Alerting Failures | Todo bloqueio vira evento; logger dedicado para SIEM; verificação de integridade | — (testes de auditoria) |
| A10 Mishandling of Exceptional Conditions | Erros 5xx mascarados com incidente; falhar fechado em entradas inválidas | EXP-02 |

### OWASP ASVS 5.0

O ASVS 5.0 organiza os requisitos em 17 capítulos. O escudo cobre, na borda, parte dos
requisitos dos capítulos abaixo; os demais (autenticação de usuários, autorização por
recurso, tokens OAuth) continuam sendo da aplicação protegida.

| Capítulo do ASVS 5.0 | Contribuição do Iron Dome |
|---|---|
| V1 Encoding and Sanitization | Detecção de injeção na borda; não substitui o escape de saída na aplicação |
| V2 Validation and Business Logic | Limite de taxa; anti-replay (impede repetir operações de negócio) |
| V3 Web Frontend Security | CSP, `X-Content-Type-Options`, `frame-ancestors`, `Referrer-Policy`, COOP/CORP, SRI |
| V4 API and Web Service | Assinatura por requisição, limites de tamanho do corpo |
| V7 Session Management | Sessões do canal com expiração, vínculo ao cliente, renovação |
| V11 Cryptography | Algoritmos aprovados, aleatoriedade segura, chaves efêmeras, comparação em tempo constante |
| V13 Configuration | Remoção de cabeçalhos de versão; source maps recusados; padrões seguros |
| V16 Security Logging and Error Handling | Eventos sem dados sensíveis; erros genéricos; integridade dos logs |

### ISO/IEC 27001:2022 · controles do Anexo A apoiados

| Controle | Título | Como o Iron Dome apoia |
|---|---|---|
| 8.8 | Gestão de vulnerabilidades técnicas | Proteção virtual ("virtual patching") enquanto a correção não sai; harness como verificação |
| 8.9 | Gestão de configuração | Configuração declarativa em `application.yml` versionado; padrões seguros |
| 8.12 | Prevenção de vazamento de dados | Mascaramento de erros; remoção de source maps e cabeçalhos de versão |
| 8.15 | Registro (logging) | Trilha de eventos com integridade verificável |
| 8.16 | Atividades de monitoramento | Eventos estruturados para SIEM; reputação e banimento automáticos |
| 8.20 | Segurança de redes | Ponto único de inspeção na borda; portas presas ao `127.0.0.1` no laboratório |
| 8.24 | Uso de criptografia | Canal com primitivas padronizadas, documentadas no [ADR-0003](../adr/0003-canal-ecdh-hkdf-hmac.md) |
| 8.25 | Ciclo de vida de desenvolvimento seguro | ADRs, modelo de ameaças, CI com testes de segurança |
| 8.26 | Requisitos de segurança de aplicações | Requisitos RF-02 a RF-07 e cenários Q1 a Q7 |
| 8.27 | Arquitetura e princípios de engenharia de sistemas seguros | Defesa em profundidade, falhar fechado, secure by default |
| 8.28 | Codificação segura | Comparação em tempo constante, limites de entrada, escape no relatório |
| 8.29 | Testes de segurança no desenvolvimento e na aceitação | Harness como portão de CI |

### Criptografia e protocolos

| Referência | Uso |
|---|---|
| NIST SP 800-56A Rev. 3 | Acordo de chaves ECDH e validação da chave pública recebida |
| FIPS 186-5 / SEC 2 | Curva P-256 (secp256r1) |
| RFC 5869 | HKDF; vetor de teste 1 usado em `CriptoTest` |
| RFC 2104 e FIPS 198-1 | HMAC |
| FIPS 180-4 | SHA-256 e SHA-384 |
| W3C Web Cryptography API | Implementação no navegador |
| W3C Subresource Integrity | Atributo `integrity` |
| W3C Content Security Policy Level 3 | Política de conteúdo |
| RFC 6797 | HSTS |
| RFC 9457 (sucessora da RFC 7807) | Formato `application/problem+json` das respostas de bloqueio |
| RFC 9110 | Semântica HTTP: `Retry-After`, códigos 401, 403, 413, 429 |

### Legislação brasileira

| Norma | Relação |
|---|---|
| LGPD (Lei 13.709/2018), art. 46 | O escudo é uma medida técnica de segurança para proteger dados pessoais tratados pela aplicação; minimiza dados próprios (só IP nos eventos) |
| Lei 12.737/2012 | Fundamento do aviso de uso responsável do harness ([SECURITY.md](../../SECURITY.md)) |
