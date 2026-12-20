import { CanalSeguro } from '../seguranca/canalSeguro'

/** Instância única do canal seguro para toda a aplicação. */
export const canal = new CanalSeguro()

export interface Produto {
  id: number
  nome: string
  preco: number
}

export const api = {
  produtos: () => canal.json<Produto[]>('/api/protegido/produtos'),
  criarPedido: (produtoId: number, quantidade: number) =>
    canal.json<{ pedido: number }>('/api/protegido/pedidos', {
      method: 'POST',
      body: JSON.stringify({ produtoId, quantidade }),
    }),
}
