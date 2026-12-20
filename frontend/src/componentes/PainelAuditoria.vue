<script setup lang="ts">
import { ref } from 'vue'

interface Evento {
  sequencia: number
  instante: string
  tipo: string
  ip: string
  metodo: string
  caminho: string
  detalhe: string
  hash: string
}

interface Verificacao {
  integra: boolean
  eventosVerificados: number
  primeiraSequenciaAdulterada: number | null
}

// O token fica só em memória: nada de localStorage, que qualquer XSS leria.
const token = ref('')
const eventos = ref<Evento[]>([])
const verificacao = ref<Verificacao | null>(null)
const erro = ref<string | null>(null)
const carregando = ref(false)

async function admin<T>(caminho: string): Promise<T> {
  const resp = await fetch('/__escudo/admin' + caminho, { headers: { 'X-Escudo-Admin': token.value } })
  if (!resp.ok) throw new Error(resp.status === 404 ? 'Painel desligado no escudo' : `Acesso negado (${resp.status})`)
  return (await resp.json()) as T
}

async function carregar() {
  carregando.value = true
  erro.value = null
  try {
    const [e, v] = await Promise.all([admin<Evento[]>('/eventos?limite=50'), admin<Verificacao>('/auditoria/verificar')])
    eventos.value = e
    verificacao.value = v
  } catch (e) {
    erro.value = (e as Error).message
  } finally {
    carregando.value = false
  }
}

const hora = (iso: string) => new Date(iso).toLocaleTimeString('pt-BR')
</script>

<template>
  <section class="painel">
    <h2>Trilha de auditoria</h2>
    <p class="sutil">
      Cada evento guarda o hash SHA-256 do anterior. Alterar ou apagar um evento quebra a cadeia, e a
      verificação aponta o primeiro registro adulterado.
    </p>

    <form class="acesso" @submit.prevent="carregar">
      <input v-model="token" type="password" placeholder="Token de administrador" autocomplete="off" />
      <button class="primario" :disabled="!token || carregando">Carregar eventos</button>
    </form>

    <p v-if="erro" class="etiqueta falha">{{ erro }}</p>

    <p v-if="verificacao">
      <span :class="['etiqueta', verificacao.integra ? 'ok' : 'falha']">
        {{ verificacao.integra ? 'cadeia íntegra' : 'cadeia adulterada no evento ' + verificacao.primeiraSequenciaAdulterada }}
      </span>
      <span class="sutil"> {{ verificacao.eventosVerificados }} eventos verificados</span>
    </p>

    <div v-if="eventos.length" class="tabela">
      <table>
        <thead>
          <tr><th>#</th><th>Hora</th><th>Tipo</th><th>IP</th><th>Requisição</th><th>Detalhe</th><th>Hash</th></tr>
        </thead>
        <tbody>
          <tr v-for="e in eventos" :key="e.sequencia">
            <td class="mono">{{ e.sequencia }}</td>
            <td>{{ hora(e.instante) }}</td>
            <td><span class="etiqueta neutra">{{ e.tipo }}</span></td>
            <td class="mono">{{ e.ip }}</td>
            <td class="mono">{{ e.metodo }} {{ e.caminho }}</td>
            <!-- Interpolação do Vue escapa HTML: payloads registrados não executam aqui. -->
            <td class="mono sutil">{{ e.detalhe }}</td>
            <td class="mono sutil" :title="e.hash">{{ e.hash.slice(0, 10) }}…</td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>

<style scoped>
h2 { margin: 0 0 6px; font-size: 18px; }
.acesso { display: flex; gap: 10px; margin: 16px 0; }
.acesso input { flex: 1; max-width: 340px; }
.tabela { overflow-x: auto; margin-top: 12px; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--borda); white-space: nowrap; }
th { color: var(--sutil); font-weight: 500; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
</style>
