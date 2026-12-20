# ADR-0003: Canal assinado com ECDH P-256, HKDF e HMAC em vez de chave de API fixa

- **Status:** Aceito
- **Data:** 2026-12-20
- **Decisores:** Rafael Martins

## Contexto

Toda chave guardada no JavaScript do frontend pode ser extraída por quem abre o bundle. Com ela,
um robô imita o frontend, reenvia pedidos ou altera valores. Ofuscar a chave só atrasa.

## Opções consideradas

1. Chave de API fixa no bundle (ofuscada).
2. Token de sessão em cookie, sem assinatura por requisição.
3. Assinatura por requisição com chave derivada de um acordo ECDH efêmero, por sessão.
4. mTLS com certificado de cliente.

## Decisão

Usar a opção 3. O navegador gera um par ECDH P-256 com chave privada não extraível; o escudo gera o
seu; ambos derivam com HKDF-SHA256 (sal aleatório, `info = "iron-dome/v1/hmac|" + sessaoId`) uma chave
HMAC-SHA256 não extraível. Cada requisição assina `MÉTODO\nCAMINHO?QUERY\nTEMPO\nNONCE\nSHA256(corpo)`.
O escudo valida a chave pública (ponto na curva), a janela de 30 s, a assinatura em tempo constante e
o nonce inédito, nessa ordem.

## Consequências

- **Positivas:** nenhum segredo fixo no código; a chave nunca trafega; replay e adulteração
  recusados; tudo com primitivas nativas (JCA e Web Crypto), sem bibliotecas de terceiros.
- **Negativas:** um handshake a cada 15 minutos; integrações que não sejam o frontend precisam
  implementar o mesmo protocolo (o harness mostra como em Java, em `ClienteCanal`); um XSS na própria
  página ainda consegue usar o canal (ver [SECURITY.md](../../SECURITY.md)).
- **A acompanhar:** custo de CPU do ECDH em picos de handshake.

## Verificação

`CriptoTest` (vetor oficial da RFC 5869, ponto fora da curva), `ServicoCanalTest` (replay,
adulteração, janela, sessão), vetor cruzado Java/TypeScript em `frontend/tests/canalSeguro.test.ts`,
harness API-02 a API-06.
