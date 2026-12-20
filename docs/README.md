# Documentação do Iron Dome

Esta pasta descreve a arquitetura do Iron Dome seguindo três referências:

- **arc42**, para a estrutura das seções. É um modelo aberto para documentar arquitetura de software.
- **C4 model**, para os diagramas em níveis: contexto, containers, componentes e código.
- **ISO/IEC/IEEE 42010**, para a descrição arquitetural: partes interessadas, preocupações,
  pontos de vista e visões. O mapeamento está em [normas/conformidade.md](normas/conformidade.md).

Todos os diagramas são Mermaid: o GitHub os desenha direto na página, e eles vivem no
mesmo repositório que o código, então mudam no mesmo pull request.

## Por onde começar

| Seu objetivo | Leia |
|---|---|
| Entender em 5 minutos o que o sistema faz | [01 · Introdução e objetivos](arquitetura/01-introducao-e-objetivos.md) e [03 · Contexto](arquitetura/03-contexto-e-escopo.md) |
| Subir o laboratório e ver os ataques | [Início rápido](guias/inicio-rapido.md) |
| Usar o escudo na frente da sua aplicação | [Exemplos de uso](guias/exemplos-de-uso.md) |
| Integrar o canal seguro no seu frontend ou cliente | [Referência da API e do protocolo](guias/referencia-api.md) |
| Avaliar a segurança do desenho | [Modelo de ameaças](normas/modelo-de-ameacas.md) e [Conformidade com normas](normas/conformidade.md) |
| Entender por que foi feito assim | [Registros de decisão (ADRs)](adr/README.md) |
| Criar uma regra do WAF ou um ataque do harness | [Estendendo o sistema](guias/estendendo.md) |
| Operar em produção | [Visão de implantação](arquitetura/07-visao-de-implantacao.md) e [Operação](guias/operacao.md) |
| Ver para onde a arquitetura pode crescer | [Potencial arquitetural e evolução](evolucao/potencial-arquitetural.md) |

## Mapa completo

### Arquitetura (arc42)

| Seção | Conteúdo | Diagramas |
|---|---|---|
| [01 · Introdução e objetivos](arquitetura/01-introducao-e-objetivos.md) | Requisitos, metas de qualidade, partes interessadas | — |
| [02 · Restrições](arquitetura/02-restricoes.md) | Técnicas, organizacionais e de convenção | — |
| [03 · Contexto e escopo](arquitetura/03-contexto-e-escopo.md) | Fronteira do sistema e interfaces externas | C4 nível 1 |
| [04 · Estratégia da solução](arquitetura/04-estrategia-da-solucao.md) | Ideias centrais e como atendem às metas | Defesa em profundidade |
| [05 · Visão de blocos](arquitetura/05-visao-de-blocos.md) | Containers, componentes e classes | C4 níveis 2 e 3, classes, pacotes |
| [06 · Visão de execução](arquitetura/06-visao-de-execucao.md) | Cenários em tempo de execução | 7 diagramas de sequência, 2 de atividade |
| [07 · Visão de implantação](arquitetura/07-visao-de-implantacao.md) | Laboratório, CI e produção | 4 diagramas de implantação |
| [08 · Conceitos transversais](arquitetura/08-conceitos-transversais.md) | Segurança, erros, logs, configuração, testes | 2 diagramas de estado |
| [09 · Decisões](arquitetura/09-decisoes.md) | Índice dos ADRs | — |
| [10 · Requisitos de qualidade](arquitetura/10-requisitos-de-qualidade.md) | Árvore de qualidade ISO/IEC 25010 e cenários | Árvore de qualidade |
| [11 · Riscos e débitos técnicos](arquitetura/11-riscos-e-debitos.md) | O que pode dar errado e o que ficou para depois | Matriz de riscos |
| [12 · Glossário](arquitetura/12-glossario.md) | Termos do domínio | — |

### Normas e segurança

- [Conformidade com normas](normas/conformidade.md): ISO/IEC/IEEE 42010, ISO/IEC 25010:2023, ISO/IEC 27001:2022, OWASP Top 10:2025, OWASP ASVS 5.0, RFCs e NIST
- [Modelo de ameaças](normas/modelo-de-ameacas.md): diagrama de fluxo de dados com fronteiras de confiança e análise STRIDE

### Guias

- [Início rápido](guias/inicio-rapido.md)
- [Exemplos de uso](guias/exemplos-de-uso.md)
- [Referência da API e do protocolo do canal](guias/referencia-api.md)
- [Estendendo o sistema](guias/estendendo.md)
- [Operação](guias/operacao.md)

### Evolução

- [Potencial arquitetural e evolução](evolucao/potencial-arquitetural.md)

## Convenções desta documentação

- Português do Brasil; nomes de classes e propriedades como estão no código.
- Cada afirmação técnica aponta para o arquivo de código que a implementa.
- Um diagrama que deixar de corresponder ao código é tratado como defeito.
