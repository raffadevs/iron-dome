package br.com.raffadevs.escudo.auditoria;

/** Tipos de evento de segurança e quantos pontos de infração cada um soma à reputação do IP. */
public enum TipoEvento {
    WAF_BLOQUEIO(10),
    WAF_ALERTA(0),
    LIMITE_EXCEDIDO(2),
    IP_BANIDO(0),
    ASSINATURA_INVALIDA(5),
    REPLAY_DETECTADO(10),
    SESSAO_INVALIDA(3),
    HANDSHAKE_INVALIDO(5),
    CORPO_GRANDE_DEMAIS(3),
    SOURCE_MAP_BLOQUEADO(1),
    ERRO_MASCARADO(0),
    ADMIN_ACESSO_NEGADO(10),
    ADMIN_ACAO(0);

    private final int pontosInfracao;

    TipoEvento(int pontosInfracao) {
        this.pontosInfracao = pontosInfracao;
    }

    public int getPontosInfracao() {
        return pontosInfracao;
    }
}
