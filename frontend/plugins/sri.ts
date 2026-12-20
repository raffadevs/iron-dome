import { createHash } from 'node:crypto'
import type { Plugin } from 'vite'

/**
 * Subresource Integrity: grava no index.html o hash SHA-384 de cada script e CSS. Se alguém
 * trocar um arquivo no caminho (CDN comprometida, proxy malicioso, servidor invadido), o
 * navegador se recusa a executá-lo.
 *
 * Precisa rodar depois da ofuscação, porque o hash é do conteúdo final.
 */
export function sri(): Plugin {
  return {
    name: 'escudo:sri',
    apply: 'build',
    enforce: 'post',
    generateBundle(_opcoes, bundle) {
      const hashes = new Map<string, string>()
      for (const arquivo of Object.values(bundle)) {
        const conteudo = arquivo.type === 'chunk' ? arquivo.code : arquivo.source
        if (/\.(js|css)$/.test(arquivo.fileName)) {
          hashes.set(arquivo.fileName, 'sha384-' + createHash('sha384').update(conteudo).digest('base64'))
        }
      }
      const html = bundle['index.html']
      if (!html || html.type !== 'asset') return

      const atributo = /(<(?:script|link)\b[^>]*?\b(?:src|href)=")\/?([^"]+)("[^>]*?)(\/?>)/g
      html.source = String(html.source).replace(atributo, (tag, inicio, caminho, resto, fim) => {
        const hash = hashes.get(caminho)
        if (!hash || tag.includes('integrity=')) return tag
        const crossorigin = tag.includes('crossorigin') ? '' : ' crossorigin="anonymous"'
        return `${inicio}/${caminho}${resto} integrity="${hash}"${crossorigin}${fim}`
      })
    },
  }
}

/** Exportado para o teste: calcula o hash do mesmo jeito que o navegador confere. */
export function hashSri(conteudo: string | Uint8Array): string {
  return 'sha384-' + createHash('sha384').update(conteudo).digest('base64')
}
