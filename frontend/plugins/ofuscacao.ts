import JavaScriptObfuscator from 'javascript-obfuscator'
import type { Plugin } from 'vite'

/**
 * Ofusca o código da aplicação no build de produção, depois da minificação.
 * Bibliotecas de terceiros (chunk "vendor") ficam de fora: são públicas e ofuscá-las só
 * pesaria o bundle.
 *
 * Ofuscação não é criptografia. Ela transforma uma leitura de minutos em dias: nomes viram
 * hexadecimal, strings vão para uma tabela codificada em RC4, o fluxo de controle é achatado
 * e há código morto misturado. O "selfDefending" faz o código parar de funcionar se alguém
 * formatá-lo para ler.
 */
export function ofuscacao(): Plugin {
  return {
    name: 'escudo:ofuscacao',
    apply: 'build',
    enforce: 'post',
    generateBundle(_opcoes, bundle) {
      for (const arquivo of Object.values(bundle)) {
        if (arquivo.type !== 'chunk' || arquivo.name === 'vendor') continue
        const resultado = JavaScriptObfuscator.obfuscate(arquivo.code, {
          compact: true,
          target: 'browser',
          identifierNamesGenerator: 'hexadecimal',
          renameGlobals: false,
          // Vue depende dos nomes das propriedades para a reatividade: não transformar chaves.
          transformObjectKeys: false,
          controlFlowFlattening: true,
          controlFlowFlatteningThreshold: 0.5,
          deadCodeInjection: true,
          deadCodeInjectionThreshold: 0.2,
          numbersToExpressions: true,
          simplify: true,
          splitStrings: true,
          splitStringsChunkLength: 8,
          stringArray: true,
          stringArrayEncoding: ['rc4'],
          stringArrayThreshold: 0.75,
          stringArrayRotate: true,
          stringArrayShuffle: true,
          stringArrayWrappersCount: 2,
          stringArrayWrappersType: 'function',
          selfDefending: true,
          disableConsoleOutput: true,
          sourceMap: false,
        })
        arquivo.code = resultado.getObfuscatedCode()
      }
    },
  }
}
