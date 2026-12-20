/**
 * Canal seguro entre o navegador e a API, do lado do cliente.
 *
 * 1. Gera um par de chaves ECDH P-256 efêmero. A chave privada é criada como
 *    "não extraível": nem o próprio código da página consegue ler os bytes dela.
 * 2. Troca chaves públicas com o escudo e deriva, via HKDF-SHA256, uma chave HMAC da sessão
 *    (também não extraível).
 * 3. Assina cada requisição com método, caminho, carimbo de tempo, nonce e hash do corpo.
 *
 * Não existe segredo fixo neste arquivo: quem fizer engenharia reversa do bundle encontra
 * só o algoritmo, que é público de propósito (princípio de Kerckhoffs).
 */

export const HANDSHAKE = '/__escudo/canal/handshake'
const INFO_HKDF = 'escudo-web/v1/hmac|'

/** Bytes num ArrayBuffer comum: é o que a Web Crypto aceita. */
export type Bytes = Uint8Array<ArrayBuffer>

// Referências capturadas no carregamento do módulo. Um script injetado depois que troque
// window.fetch ou crypto.subtle não intercepta o canal.
const fetchNativo: typeof fetch = globalThis.fetch.bind(globalThis)
const subtle: SubtleCrypto = globalThis.crypto.subtle
const aleatorio = (n: number): Bytes => globalThis.crypto.getRandomValues(new Uint8Array(n))

export interface RespostaHandshake {
  sessaoId: string
  chavePublicaServidor: string
  sal: string
  expiraEm: number
  janelaTempoMs: number
}

export interface RequisicaoAssinada {
  url: string
  init: RequestInit
}

export interface OpcoesCanal {
  /** Origem da API. No navegador, a própria origem da página. */
  base?: string
  fetch?: typeof fetch
  agora?: () => number
}

export class ErroCanal extends Error {
  constructor(mensagem: string, readonly status?: number) {
    super(mensagem)
    this.name = 'ErroCanal'
  }
}

export class CanalSeguro {
  private chave: CryptoKey | null = null
  private sessaoId: string | null = null
  private expiraEm = 0
  private conectando: Promise<void> | null = null
  private readonly base: string
  private readonly enviar: typeof fetch
  private readonly agora: () => number

  /** Guardada só para o laboratório de ataques poder reenviá-la e provar o bloqueio de replay. */
  ultimaRequisicao: RequisicaoAssinada | null = null

  constructor(opcoes: OpcoesCanal = {}) {
    this.base = opcoes.base ?? globalThis.location?.origin ?? 'http://localhost'
    this.enviar = opcoes.fetch ?? fetchNativo
    this.agora = opcoes.agora ?? Date.now
  }

  get conectado(): boolean {
    return this.chave !== null && this.agora() < this.expiraEm
  }

  get sessao(): string | null {
    return this.sessaoId
  }

  async conectar(): Promise<void> {
    // Várias chamadas simultâneas compartilham o mesmo handshake.
    this.conectando ??= this.fazerHandshake().finally(() => {
      this.conectando = null
    })
    return this.conectando
  }

  private async fazerHandshake(): Promise<void> {
    const par = (await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, [
      'deriveBits',
    ])) as CryptoKeyPair
    const publicaRaw = new Uint8Array(await subtle.exportKey('raw', par.publicKey))

    const resp = await this.enviar(new URL(HANDSHAKE, this.base), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chavePublica: paraBase64(publicaRaw) }),
      credentials: 'same-origin',
    })
    if (!resp.ok) {
      throw new ErroCanal('Handshake recusado', resp.status)
    }
    const dados = (await resp.json()) as RespostaHandshake

    const publicaServidor = await subtle.importKey(
      'raw',
      deBase64(dados.chavePublicaServidor),
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      [],
    )
    const segredo = await subtle.deriveBits({ name: 'ECDH', public: publicaServidor }, par.privateKey, 256)
    this.chave = await derivarChaveHmac(new Uint8Array(segredo), deBase64(dados.sal), dados.sessaoId)
    this.sessaoId = dados.sessaoId
    // Renova um pouco antes de expirar, para não perder requisições na virada.
    this.expiraEm = dados.expiraEm - 30_000
  }

  /** Assina e envia. Se o escudo pedir, refaz o handshake e tenta uma vez mais. */
  async requisitar(caminho: string, init: RequestInit = {}): Promise<Response> {
    const resp = await this.enviarAssinada(caminho, init)
    if (resp.status === 401 && resp.headers.get('X-Escudo-Renovar-Sessao') === '1') {
      this.chave = null
      return this.enviarAssinada(caminho, init)
    }
    return resp
  }

  async json<T>(caminho: string, init: RequestInit = {}): Promise<T> {
    const resp = await this.requisitar(caminho, init)
    if (!resp.ok) {
      throw new ErroCanal(`A API respondeu ${resp.status}`, resp.status)
    }
    return (await resp.json()) as T
  }

  async assinar(caminho: string, init: RequestInit = {}): Promise<RequisicaoAssinada> {
    if (!this.conectado) {
      await this.conectar()
    }
    const url = new URL(caminho, this.base)
    const metodo = (init.method ?? 'GET').toUpperCase()
    const corpo = typeof init.body === 'string' ? init.body : ''
    const tempo = String(this.agora())
    const nonce = paraBase64Url(aleatorio(16))
    const canonico = await textoCanonico(metodo, url.pathname + url.search, tempo, nonce, corpo)
    const assinatura = new Uint8Array(await subtle.sign('HMAC', this.chave!, new TextEncoder().encode(canonico)))

    const headers = new Headers(init.headers)
    headers.set('X-Escudo-Sessao', this.sessaoId!)
    headers.set('X-Escudo-Timestamp', tempo)
    headers.set('X-Escudo-Nonce', nonce)
    headers.set('X-Escudo-Assinatura', paraBase64(assinatura))
    if (corpo && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json')
    }
    return { url: url.toString(), init: { ...init, method: metodo, headers, credentials: 'same-origin' } }
  }

  private async enviarAssinada(caminho: string, init: RequestInit): Promise<Response> {
    const req = await this.assinar(caminho, init)
    this.ultimaRequisicao = req
    return this.enviar(req.url, req.init)
  }
}

/** HKDF-SHA256 -> chave HMAC-SHA256 não extraível. Igual ao Cripto.hkdf do backend. */
export async function derivarChaveHmac(segredo: Bytes, sal: Bytes, sessaoId: string): Promise<CryptoKey> {
  const base = await subtle.importKey('raw', segredo, 'HKDF', false, ['deriveKey'])
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: sal, info: new TextEncoder().encode(INFO_HKDF + sessaoId) },
    base,
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    false,
    ['sign'],
  )
}

/** O mesmo texto que ServicoCanal.textoCanonico monta no Java. */
export async function textoCanonico(
  metodo: string,
  caminhoComQuery: string,
  tempo: string,
  nonce: string,
  corpo: string,
): Promise<string> {
  const hash = new Uint8Array(await subtle.digest('SHA-256', new TextEncoder().encode(corpo)))
  return `${metodo.toUpperCase()}\n${caminhoComQuery}\n${tempo}\n${nonce}\n${paraBase64(hash)}`
}

export function paraBase64(bytes: Uint8Array): string {
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return btoa(s)
}

export function paraBase64Url(bytes: Uint8Array): string {
  return paraBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export function deBase64(texto: string): Bytes {
  const s = atob(texto)
  const bytes = new Uint8Array(s.length)
  for (let i = 0; i < s.length; i++) bytes[i] = s.charCodeAt(i)
  return bytes
}
