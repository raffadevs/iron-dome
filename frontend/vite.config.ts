/// <reference types="vitest" />
import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import { ofuscacao } from './plugins/ofuscacao'
import { sri } from './plugins/sri'

const ESCUDO = process.env.ESCUDO_URL ?? 'http://localhost:8080'

export default defineConfig(({ command }) => ({
  // A ordem importa: ofuscar primeiro, depois calcular os hashes SRI do código final.
  plugins: [vue(), ofuscacao(), sri()],
  define: {
    __PRODUCAO__: JSON.stringify(command === 'build'),
  },
  esbuild:
    command === 'build'
      ? { drop: ['console'], legalComments: 'none' }
      : {},
  build: {
    // Sem source maps: eles entregariam o código-fonte original.
    sourcemap: false,
    target: 'es2022',
    cssCodeSplit: false,
    modulePreload: { polyfill: false },
    rollupOptions: {
      output: {
        // Bibliotecas num chunk separado, que não é ofuscado.
        manualChunks: (id) => (id.includes('node_modules') ? 'vendor' : undefined),
        // Nomes de arquivo sem pistas sobre a estrutura do projeto.
        entryFileNames: 'assets/[hash].js',
        chunkFileNames: 'assets/[hash].js',
        assetFileNames: 'assets/[hash][extname]',
      },
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/api': { target: ESCUDO, changeOrigin: true },
      '/__escudo': { target: ESCUDO, changeOrigin: true },
      '/produtos': { target: ESCUDO, changeOrigin: true },
      '/saudacao': { target: ESCUDO, changeOrigin: true },
      '/assets/app.js.map': { target: ESCUDO, changeOrigin: true },
    },
  },
  test: {
    environment: 'node',
  },
}))
