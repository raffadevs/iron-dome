<script setup lang="ts">
import { reactive } from 'vue'
import { canal } from '../servicos/canal'

/**
 * Ataques que um invasor faria a partir do próprio navegador, depois de estudar o bundle.
 * Cada um mostra o que o escudo respondeu.
 */
interface Ataque {
  id: string
  nome: string
  explicacao: string
  esperado: number[]
  executar: () => Promise<Response>
}

interface Estado {
  rodando: boolean
  status?: number
  bloqueado?: boolean
}

const fetchDireto = (url: string, init?: RequestInit) => fetch(url, init)
const corpo = JSON.stringify({ produtoId: 1, quantidade: 1 })

const ataques: Ataque[] = [
  {
    id: 'replay',
    nome: 'Reenviar uma requisição capturada (replay)',
    explicacao: 'Assina um pedido legítimo, envia, e depois manda exatamente os mesmos bytes de novo.',
    esperado: [401],
    async executar() {
      await canal.requisitar('/api/protegido/pedidos', { method: 'POST', body: corpo })
      const capturada = canal.ultimaRequisicao!
      return fetchDireto(capturada.url, capturada.init)
    },
  },
  {
    id: 'adulterar',
    nome: 'Alterar o corpo depois de assinado',
    explicacao: 'Assina "quantidade: 1" e troca para "quantidade: 999" antes de enviar.',
    esperado: [401],
    async executar() {
      const assinada = await canal.assinar('/api/protegido/pedidos', { method: 'POST', body: corpo })
      return fetchDireto(assinada.url, { ...assinada.init, body: corpo.replace(':1}', ':999}') })
    },
  },
  {
    id: 'sem-assinatura',
    nome: 'Chamar a API sem o canal (script copiado do bundle)',
    explicacao: 'Faz a mesma chamada que o frontend faz, mas sem os cabeçalhos de assinatura.',
    esperado: [401],
    executar: () => fetchDireto('/api/protegido/produtos'),
  },
  {
    id: 'sqli',
    nome: 'SQL injection na busca',
    explicacao: "Envia  ' OR 1=1 --  no parâmetro de busca.",
    esperado: [403],
    executar: () => fetchDireto('/produtos?busca=' + encodeURIComponent("' OR 1=1 --")),
  },
  {
    id: 'xss',
    nome: 'XSS refletido',
    explicacao: 'Tenta fazer a página devolver um <script> injetado.',
    esperado: [403],
    // A tag é montada em partes: o fechamento literal da tag encerraria o bloco de script deste componente.
    executar: () => fetchDireto('/saudacao?nome=' + encodeURIComponent('<' + 'script>alert(document.cookie)</' + 'script>')),
  },
  {
    id: 'sourcemap',
    nome: 'Baixar o source map para ler o código original',
    explicacao: 'O primeiro passo da engenharia reversa: procurar arquivos .map.',
    esperado: [403, 404],
    executar: () => fetchDireto('/assets/app.js.map'),
  },
]

const estados = reactive<Record<string, Estado>>(Object.fromEntries(ataques.map((a) => [a.id, { rodando: false }])))

async function rodar(a: Ataque) {
  const e = estados[a.id]
  e.rodando = true
  try {
    const resp = await a.executar()
    e.status = resp.status
    e.bloqueado = a.esperado.includes(resp.status)
  } catch {
    e.status = 0
    e.bloqueado = false
  } finally {
    e.rodando = false
  }
}

async function rodarTodos() {
  for (const a of ataques) await rodar(a)
}
</script>

<template>
  <section class="painel">
    <div class="cabeca">
      <div>
        <h2>Laboratório de ataques</h2>
        <p class="sutil">Execute os ataques a partir deste navegador e veja a resposta do escudo.</p>
      </div>
      <button class="primario" @click="rodarTodos">Rodar todos</button>
    </div>

    <ul class="ataques">
      <li v-for="a in ataques" :key="a.id">
        <div>
          <strong>{{ a.nome }}</strong>
          <p class="sutil">{{ a.explicacao }}</p>
        </div>
        <div class="resultado">
          <template v-if="estados[a.id].status !== undefined">
            <span class="mono sutil">HTTP {{ estados[a.id].status }}</span>
            <span :class="['etiqueta', estados[a.id].bloqueado ? 'ok' : 'falha']">
              {{ estados[a.id].bloqueado ? 'bloqueado' : 'passou' }}
            </span>
          </template>
          <button :disabled="estados[a.id].rodando" @click="rodar(a)">
            {{ estados[a.id].rodando ? '…' : 'Atacar' }}
          </button>
        </div>
      </li>
    </ul>
  </section>
</template>

<style scoped>
.cabeca { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; }
h2 { margin: 0 0 4px; font-size: 18px; }
.ataques { list-style: none; padding: 0; margin: 18px 0 0; display: grid; gap: 10px; }
.ataques li {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 16px;
  padding: 12px 16px;
  background: var(--painel-2);
  border: 1px solid var(--borda);
  border-radius: 8px;
}
.ataques p { margin: 2px 0 0; font-size: 13px; }
.resultado { display: flex; align-items: center; gap: 10px; white-space: nowrap; }
</style>
