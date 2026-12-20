<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api, type Produto } from '../servicos/canal'

const produtos = ref<Produto[]>([])
const carregando = ref(true)
const erro = ref<string | null>(null)
const ultimoPedido = ref<number | null>(null)

const moeda = new Intl.NumberFormat('pt-BR', { style: 'currency', currency: 'BRL' })

onMounted(async () => {
  try {
    produtos.value = await api.produtos()
  } catch (e) {
    erro.value = (e as Error).message
  } finally {
    carregando.value = false
  }
})

async function comprar(p: Produto) {
  erro.value = null
  try {
    ultimoPedido.value = (await api.criarPedido(p.id, 1)).pedido
  } catch (e) {
    erro.value = (e as Error).message
  }
}
</script>

<template>
  <section class="painel">
    <h2>Produtos</h2>
    <p class="sutil">
      Cada requisição abaixo sai assinada com HMAC pela chave da sessão, que nasceu de um acordo ECDH
      e nunca foi transmitida. Um script que copie a chamada não consegue repeti-la nem alterá-la.
    </p>

    <p v-if="carregando" class="sutil">Carregando…</p>
    <p v-else-if="erro" class="etiqueta falha">{{ erro }}</p>

    <ul v-else class="lista">
      <li v-for="p in produtos" :key="p.id">
        <span>{{ p.nome }}</span>
        <span class="mono">{{ moeda.format(p.preco) }}</span>
        <button @click="comprar(p)">Comprar</button>
      </li>
    </ul>

    <p v-if="ultimoPedido" class="etiqueta ok">Pedido nº {{ ultimoPedido }} criado</p>
  </section>
</template>

<style scoped>
h2 { margin: 0 0 6px; font-size: 18px; }
.lista { list-style: none; padding: 0; margin: 18px 0; display: grid; gap: 8px; }
.lista li {
  display: grid;
  grid-template-columns: 1fr auto auto;
  align-items: center;
  gap: 16px;
  padding: 10px 14px;
  background: var(--painel-2);
  border: 1px solid var(--borda);
  border-radius: 8px;
}
</style>
