/**
 * Camada de dissuasão contra engenharia reversa e adulteração em tempo de execução.
 *
 * Importante: nada que roda no navegador é inviolável. O objetivo aqui é aumentar o custo
 * de quem tenta, e avisar o sistema quando alguém tenta. A garantia de verdade fica no
 * servidor: o escudo recusa qualquer requisição que não venha assinada pelo canal seguro.
 */

export type MotivoAlerta = 'devtools' | 'depurador' | 'funcao-adulterada' | 'iframe'

export interface OpcoesAntiAdulteracao {
  /** Chamado uma vez por motivo. */
  aoDetectar: (motivo: MotivoAlerta, detalhe: string) => void
  /** Armadilha de depurador: pausa e mede o tempo. Atrapalha quem desenvolve, por isso só em produção. */
  armadilhaDepurador?: boolean
  intervaloMs?: number
}

const LIMIAR_DEVTOOLS_PX = 160
const LIMIAR_DEPURADOR_MS = 100

/** Funções que o canal seguro usa. Se alguém as trocar, pode estar espionando as requisições. */
const NATIVAS: Array<[string, () => unknown]> = [
  ['fetch', () => globalThis.fetch],
  ['crypto.subtle.sign', () => globalThis.crypto?.subtle?.sign],
  ['crypto.subtle.deriveKey', () => globalThis.crypto?.subtle?.deriveKey],
  ['crypto.getRandomValues', () => globalThis.crypto?.getRandomValues],
  ['JSON.stringify', () => JSON.stringify],
]

const toStringNativo = Function.prototype.toString

export function ehNativa(fn: unknown): boolean {
  if (typeof fn !== 'function') return false
  try {
    return /\{\s*\[native code\]\s*\}\s*$/.test(toStringNativo.call(fn))
  } catch {
    return false
  }
}

/** Retorna os nomes das funções críticas que deixaram de ser nativas. */
export function funcoesAdulteradas(): string[] {
  return NATIVAS.filter(([, obter]) => !ehNativa(obter())).map(([nome]) => nome)
}

export function estaEmIframe(): boolean {
  try {
    return window.self !== window.top
  } catch {
    // Acesso negado a window.top significa iframe de outra origem.
    return true
  }
}

export function devtoolsProvavelmenteAberto(): boolean {
  const largura = window.outerWidth - window.innerWidth
  const altura = window.outerHeight - window.innerHeight
  return largura > LIMIAR_DEVTOOLS_PX || altura > LIMIAR_DEVTOOLS_PX
}

function depuradorAtivo(): boolean {
  const inicio = performance.now()
  // eslint-disable-next-line no-debugger
  debugger
  return performance.now() - inicio > LIMIAR_DEPURADOR_MS
}

/** Inicia as verificações periódicas. Retorna uma função que as interrompe. */
export function iniciarAntiAdulteracao(opcoes: OpcoesAntiAdulteracao): () => void {
  const avisados = new Set<MotivoAlerta>()
  const avisar = (motivo: MotivoAlerta, detalhe: string) => {
    if (!avisados.has(motivo)) {
      avisados.add(motivo)
      opcoes.aoDetectar(motivo, detalhe)
    }
  }

  if (estaEmIframe()) {
    // Clickjacking: a página foi embutida por outro site. A CSP frame-ancestors já bloqueia
    // nos navegadores atuais; isto cobre os antigos.
    avisar('iframe', document.referrer || 'origem desconhecida')
    try {
      window.top!.location.href = window.self.location.href
    } catch {
      document.body.innerHTML = ''
    }
  }

  const verificar = () => {
    const adulteradas = funcoesAdulteradas()
    if (adulteradas.length > 0) avisar('funcao-adulterada', adulteradas.join(', '))
    if (devtoolsProvavelmenteAberto()) avisar('devtools', `${window.outerWidth}x${window.outerHeight}`)
    if (opcoes.armadilhaDepurador && depuradorAtivo()) avisar('depurador', 'execução pausada')
  }

  verificar()
  const id = window.setInterval(verificar, opcoes.intervaloMs ?? 2000)
  return () => window.clearInterval(id)
}
