# 01 · Introdução e objetivos

## Propósito

O Iron Dome protege aplicações web que não podem (ou não conseguem a tempo) ser corrigidas
por dentro, e prova essa proteção com ataques automatizados. Ele é feito de duas peças que
se completam:

- **escudo-proxy:** um proxy reverso que fica na frente da aplicação e aplica uma cadeia de
  defesas (WAF, limite de taxa, reputação de IP, canal assinado, cabeçalhos de segurança e
  limpeza das respostas).
- **escudo-harness:** uma ferramenta que dispara ataques controlados contra um alvo, decide
  por evidência se cada ataque funcionou e gera um relatório comparando o alvo com e sem
  escudo.

## Requisitos funcionais

| ID | Requisito | Implementação |
|---|---|---|
| RF-01 | Encaminhar requisições aprovadas a uma aplicação configurável, de qualquer linguagem | `proxy/EncaminhadorProxy` |
| RF-02 | Detectar e bloquear injeção (SQL, comandos, JNDI), XSS, path traversal e SSRF, inclusive com técnicas de evasão | `waf/*` |
| RF-03 | Limitar a taxa de requisições por IP, com limites próprios para rotas sensíveis | `limite/*` |
| RF-04 | Banir temporariamente IPs que acumulam infrações | `reputacao/*` |
| RF-05 | Exigir que a API seja chamada só por clientes que fizeram o handshake do canal seguro, recusando replay e adulteração | `canal/*` |
| RF-06 | Aplicar cabeçalhos de defesa do navegador e remover das respostas pistas de tecnologia, stack traces e source maps | `cabecalhos/*`, `proxy/*` |
| RF-07 | Registrar eventos de segurança numa trilha cuja adulteração seja detectável | `auditoria/*` |
| RF-08 | Oferecer um painel administrativo autenticado para consultar eventos e estatísticas | `admin/AdminController` |
| RF-09 | Atacar um ou mais alvos e gerar relatório HTML e JSON comparativo | `escudo-harness` |
| RF-10 | Funcionar como etapa de CI que quebra o build se um ataque passar | `HarnessApp --falhar-se-vulneravel` |
| RF-11 | Fornecer um cliente de navegador que faz o handshake e assina as requisições sem expor segredos no código | `frontend/src/seguranca/canalSeguro.ts` |

## Metas de qualidade

As cinco metas mais importantes, em ordem de prioridade. Elas são detalhadas em cenários
mensuráveis na [seção 10](10-requisitos-de-qualidade.md), usando o modelo da ISO/IEC 25010:2023.

| Prioridade | Característica (ISO/IEC 25010:2023) | Meta concreta |
|---|---|---|
| 1 | **Segurança**: integridade e resistência | Nenhum ataque do harness passa pelo escudo; uma requisição adulterada ou repetida nunca chega à aplicação |
| 2 | **Adequação funcional**: correção | Nenhum dos textos legítimos da suíte de testes é bloqueado (falso positivo zero na base de referência) |
| 3 | **Manutenibilidade**: modificabilidade e testabilidade | Uma nova regra do WAF ou um novo ataque do harness entra com uma linha de código e um teste |
| 4 | **Eficiência de desempenho**: comportamento no tempo | A análise do WAF termina em menos de 2 s mesmo com 2 MB de entrada (sem ReDoS) |
| 5 | **Flexibilidade**: adaptabilidade | Proteger outra aplicação exige só mudar `escudo.upstream`, sem tocar no código dela |

## Partes interessadas

| Parte interessada | O que espera da arquitetura |
|---|---|
| Pessoa que desenvolve a aplicação protegida | Não precisar mudar código; entender por que uma requisição foi bloqueada (via número de incidente) |
| Pessoa que desenvolve o frontend | Uma biblioteca simples (`CanalSeguro`) que assina as chamadas sem gerenciar chaves |
| Segurança da informação | Defesas verificáveis, trilha de auditoria confiável, mapeamento para OWASP e ISO 27001 |
| Operação / SRE | Configuração por variáveis de ambiente, contêiner sem root, modo de monitoramento antes de bloquear |
| Gestão | Evidência objetiva de proteção (relatório do harness) para auditorias e clientes |
| Quem avalia o portfólio | Decisões explicadas, código testado, documentação rastreável |

O detalhamento das preocupações de cada parte interessada e das visões que as respondem,
no formato da ISO/IEC/IEEE 42010, está em [normas/conformidade.md](../normas/conformidade.md#isoiecieee-42010--descrição-arquitetural).
