/// <reference types="vite/client" />
declare module '*.vue' {
  import type { DefineComponent } from 'vue'
  const componente: DefineComponent<object, object, unknown>
  export default componente
}

/** true no build de produção (definido em vite.config.ts). */
declare const __PRODUCAO__: boolean
