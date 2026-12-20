<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue'
import PainelLoja from './componentes/PainelLoja.vue'
import LaboratorioAtaques from './componentes/LaboratorioAtaques.vue'
import PainelAuditoria from './componentes/PainelAuditoria.vue'
import { canal } from './servicos/canal'
import { iniciarAntiAdulteracao, type MotivoAlerta } from './seguranca/antiAdulteracao'

type Aba = 'loja' | 'laboratorio' | 'auditoria'
const aba = ref<Aba>('loja')
const sessao = ref<string | null>(null)
const alertas = ref<Array<{ motivo: MotivoAlerta; detalhe: string }>>([])

const abas: Array<{ id: Aba; nome: string }> = [
  { id: 'loja', nome: 'Loja (API assinada)' },
  { id: 'laboratorio', nome: 'Laboratório de ataques' },
  { id: 'auditoria', nome: 'Auditoria' },
]

let parar: () => void = () => {}

onMounted(async () => {
  parar = iniciarAntiAdulteracao({
    armadilhaDepurador: __PRODUCAO__,
    aoDetectar: (motivo, detalhe) => alertas.value.push({ motivo, detalhe }),
  })
  try {
    await canal.conectar()
    sessao.value = canal.sessao
  } catch {
    sessao.value = null
  }
})

onBeforeUnmount(() => parar())

const descricaoAlerta: Record<MotivoAlerta, string> = {
  devtools: 'Ferramentas de desenvolvedor parecem abertas.',
  depurador: 'A execução foi pausada por um depurador.',
  'funcao-adulterada': 'Funções nativas do navegador foram substituídas por outro script.',
  iframe: 'A página foi carregada dentro de outro site.',
}
</script>

<template>
  <header class="topo">
    <div class="marca">
      <svg viewBox="0 0 24 24" width="28" height="28" aria-hidden="true">
        <path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Z" fill="none" stroke="currentColor" stroke-width="1.8" />
        <path d="m8.5 12 2.5 2.5 4.5-5" fill="none" stroke="currentColor" stroke-width="1.8" />
      </svg>
      <div>
        <strong>escudo-web</strong>
        <span class="sutil">proteção de aplicações web + harness de ataques</span>
      </div>
    </div>
    <div class="estado">
      <span v-if="sessao" class="etiqueta ok">canal seguro ativo</span>
      <span v-else class="etiqueta falha">canal desconectado</span>
      <code v-if="sessao" class="sutil">sessão {{ sessao.slice(0, 8) }}…</code>
    </div>
  </header>

  <main>
    <div v-for="(a, i) in alertas" :key="i" class="alerta" role="alert">
      <strong>Alerta de adulteração:</strong> {{ descricaoAlerta[a.motivo] }}
      <span class="sutil mono">{{ a.detalhe }}</span>
    </div>

    <nav class="abas" role="tablist">
      <button
        v-for="a in abas"
        :key="a.id"
        role="tab"
        :aria-selected="aba === a.id"
        :class="{ ativa: aba === a.id }"
        @click="aba = a.id"
      >
        {{ a.nome }}
      </button>
    </nav>

    <PainelLoja v-if="aba === 'loja'" />
    <LaboratorioAtaques v-else-if="aba === 'laboratorio'" />
    <PainelAuditoria v-else />
  </main>
</template>

<style scoped>
.topo {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 16px;
  padding: 16px 28px;
  border-bottom: 1px solid var(--borda);
  background: var(--painel);
}
.marca { display: flex; align-items: center; gap: 12px; color: var(--azul); }
.marca div { display: flex; flex-direction: column; color: var(--texto); }
.marca span { font-size: 13px; }
.estado { display: flex; align-items: center; gap: 10px; }
main { max-width: 1040px; margin: 0 auto; padding: 28px 24px 60px; }
.abas { display: flex; gap: 8px; margin-bottom: 20px; flex-wrap: wrap; }
.abas button.ativa { border-color: var(--azul); background: #1f6feb22; }
.alerta {
  border: 1px solid var(--amarelo);
  background: #d2992214;
  border-radius: var(--raio);
  padding: 10px 14px;
  margin-bottom: 14px;
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
}
</style>
