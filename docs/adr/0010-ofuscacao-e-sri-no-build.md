# ADR-0010: Ofuscação e SRI como plugins de build, nesta ordem

- **Status:** Aceito
- **Data:** 2026-12-20
- **Decisores:** Rafael Martins

## Contexto

O bundle do frontend é a primeira coisa que alguém estuda para imitar o cliente. Além disso, um
script alterado no caminho (CDN, proxy) poderia roubar dados ou a sessão do canal.

## Opções consideradas

1. Só minificação do Vite.
2. Ofuscação comercial (Jscrambler).
3. `javascript-obfuscator` no hook `generateBundle`, seguido de SRI calculado sobre o código final.

## Decisão

Opção 3: `plugins/ofuscacao.ts` roda depois da minificação e ignora o chunk `vendor`;
`plugins/sri.ts` roda em seguida e grava `integrity="sha384-..."` no `index.html`. Source maps
desligados; `console` removido no build; nomes de arquivo só com hash.

## Consequências

- **Positivas:** leitura do código muito mais cara; scripts alterados não executam; tudo gratuito
  e reproduzível no CI.
- **Negativas:** bundle da aplicação maior e um pouco mais lento; depuração em produção fica difícil
  (intencional); a ordem dos plugins é crítica: SRI antes da ofuscação geraria hashes errados e a
  página não carregaria.

## Verificação

Job `frontend` do CI falha se houver `.map` em `dist` ou se alguma tag sem SRI aparecer;
`protecoes.test.ts` confere o formato do hash.
