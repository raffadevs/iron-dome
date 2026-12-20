import { describe, expect, it } from 'vitest'
import {
  CanalSeguro,
  deBase64,
  derivarChaveHmac,
  paraBase64,
  paraBase64Url,
  textoCanonico,
} from '../src/seguranca/canalSeguro'

/**
 * Vetor gerado pelo backend Java (Cripto.hkdf + ServicoCanal.assinar). Se este teste passa,
 * o navegador e o escudo assinam exatamente os mesmos bytes.
 */
const VETOR_JAVA = {
  segredo: Uint8Array.from({ length: 32 }, (_, i) => i),
  sal: new Uint8Array(16).fill(0xa0),
  sessao: 'sessao-teste',
  metodo: 'POST',
  caminho: '/api/protegido/pedidos?x=1',
  tempo: '1766253600000',
  nonce: 'AAAAAAAAAAAAAAAAAAAAAA',
  corpo: '{"produtoId":1}',
  canonico:
    'POST\n/api/protegido/pedidos?x=1\n1766253600000\nAAAAAAAAAAAAAAAAAAAAAA\naW47I2DeVyNM67ZmgBedYMWDYtI6f1BWLVFWpF3Ud9M=',
  assinatura: 'ufgqi4RZCpF9BtzH5QF+aICVaOzXILOXDxM0f+tK5uE=',
}

describe('compatibilidade com o backend Java', () => {
  it('monta o mesmo texto canônico', async () => {
    const v = VETOR_JAVA
    expect(await textoCanonico(v.metodo, v.caminho, v.tempo, v.nonce, v.corpo)).toBe(v.canonico)
  })

  it('deriva a mesma chave e produz a mesma assinatura HMAC', async () => {
    const v = VETOR_JAVA
    const chave = await derivarChaveHmac(v.segredo, v.sal, v.sessao)
    const assinatura = await crypto.subtle.sign('HMAC', chave, new TextEncoder().encode(v.canonico))
    expect(paraBase64(new Uint8Array(assinatura))).toBe(v.assinatura)
  })

  it('a chave HMAC derivada não pode ser exportada', async () => {
    const v = VETOR_JAVA
    const chave = await derivarChaveHmac(v.segredo, v.sal, v.sessao)
    expect(chave.extractable).toBe(false)
    await expect(crypto.subtle.exportKey('raw', chave)).rejects.toThrow()
  })
})

describe('Base64', () => {
  it('ida e volta', () => {
    const bytes = Uint8Array.from([0, 1, 2, 250, 251, 252, 253, 254, 255])
    expect(Array.from(deBase64(paraBase64(bytes)))).toEqual(Array.from(bytes))
  })

  it('variante URL não tem + / =', () => {
    const s = paraBase64Url(new Uint8Array([251, 255, 254, 0]))
    expect(s).not.toMatch(/[+/=]/)
  })
})

/** Servidor falso que faz o papel do escudo, para testar o fluxo do cliente. */
function escudoFalso() {
  const chamadas: Array<{ url: string; headers: Headers; body?: string }> = []
  let servidor: CryptoKeyPair | null = null
  let rejeitarProxima = false

  const fetchFalso: typeof fetch = async (entrada, init = {}) => {
    const url = entrada.toString()
    const headers = new Headers(init.headers)
    chamadas.push({ url, headers, body: init.body as string | undefined })

    if (url.endsWith('/__escudo/canal/handshake')) {
      servidor = (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, [
        'deriveBits',
      ])) as CryptoKeyPair
      const publica = new Uint8Array(await crypto.subtle.exportKey('raw', servidor.publicKey))
      return Response.json({
        sessaoId: 'sessao-' + chamadas.length,
        chavePublicaServidor: paraBase64(publica),
        sal: paraBase64(new Uint8Array(16)),
        expiraEm: Date.now() + 15 * 60_000,
        janelaTempoMs: 30_000,
      })
    }
    if (rejeitarProxima) {
      rejeitarProxima = false
      return new Response(null, { status: 401, headers: { 'X-Escudo-Renovar-Sessao': '1' } })
    }
    return Response.json({ ok: true })
  }

  return {
    fetchFalso,
    chamadas,
    expirarSessao: () => {
      rejeitarProxima = true
    },
  }
}

describe('CanalSeguro', () => {
  it('faz handshake uma vez e assina as requisições', async () => {
    const falso = escudoFalso()
    const canal = new CanalSeguro({ base: 'http://escudo.local', fetch: falso.fetchFalso })

    await Promise.all([canal.requisitar('/api/a'), canal.requisitar('/api/b')])

    const handshakes = falso.chamadas.filter((c) => c.url.includes('handshake'))
    expect(handshakes).toHaveLength(1)
    const handshake = JSON.parse(handshakes[0].body!)
    expect(deBase64(handshake.chavePublica)).toHaveLength(65)

    const api = falso.chamadas.filter((c) => c.url.includes('/api/'))
    expect(api).toHaveLength(2)
    for (const c of api) {
      expect(c.headers.get('X-Escudo-Sessao')).toBeTruthy()
      expect(c.headers.get('X-Escudo-Assinatura')).toMatch(/^[A-Za-z0-9+/]{43}=$/)
      expect(c.headers.get('X-Escudo-Nonce')).toHaveLength(22)
    }
    expect(api[0].headers.get('X-Escudo-Nonce')).not.toBe(api[1].headers.get('X-Escudo-Nonce'))
  })

  it('refaz o handshake quando o escudo pede', async () => {
    const falso = escudoFalso()
    const canal = new CanalSeguro({ base: 'http://escudo.local', fetch: falso.fetchFalso })
    await canal.conectar()
    falso.expirarSessao()

    const resp = await canal.requisitar('/api/x')

    expect(resp.status).toBe(200)
    expect(falso.chamadas.filter((c) => c.url.includes('handshake'))).toHaveLength(2)
  })

  it('define Content-Type quando há corpo', async () => {
    const falso = escudoFalso()
    const canal = new CanalSeguro({ base: 'http://escudo.local', fetch: falso.fetchFalso })
    await canal.requisitar('/api/pedidos', { method: 'post', body: '{"a":1}' })
    const ultima = falso.chamadas.at(-1)!
    expect(ultima.headers.get('Content-Type')).toBe('application/json')
    expect(canal.ultimaRequisicao?.init.method).toBe('POST')
  })
})
