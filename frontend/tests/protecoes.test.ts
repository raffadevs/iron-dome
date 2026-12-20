import { afterEach, describe, expect, it } from 'vitest'
import { ehNativa, funcoesAdulteradas } from '../src/seguranca/antiAdulteracao'
import { hashSri } from '../plugins/sri'

describe('detecção de funções adulteradas', () => {
  const stringifyOriginal = JSON.stringify

  afterEach(() => {
    JSON.stringify = stringifyOriginal
  })

  it('reconhece funções nativas', () => {
    expect(ehNativa(JSON.parse)).toBe(true)
    expect(ehNativa(Math.max)).toBe(true)
    expect(ehNativa(() => 1)).toBe(false)
    expect(ehNativa('não é função')).toBe(false)
  })

  it('aponta quando um script troca uma função crítica', () => {
    expect(funcoesAdulteradas()).not.toContain('JSON.stringify')
    // Simula um script espião que intercepta tudo que a página serializa.
    JSON.stringify = ((valor: unknown) => stringifyOriginal(valor)) as typeof JSON.stringify
    expect(funcoesAdulteradas()).toContain('JSON.stringify')
  })
})

describe('Subresource Integrity', () => {
  it('usa SHA-384 em Base64, como o navegador confere', () => {
    // Valor conferido com: printf 'alert(1)' | openssl dgst -sha384 -binary | base64
    expect(hashSri('alert(1)')).toBe('sha384-HT2E9NfWiuQ/w1PRai+hTyqW16NIoCGA/m8VQDUopfAtcz6YQjtsMmQd5uRbVDpW')
  })
})
