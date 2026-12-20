package br.com.raffadevs.escudo.auditoria;

import java.time.Instant;

/**
 * Um evento da trilha de auditoria. O campo {@code hash} cobre todos os outros campos e o
 * hash do evento anterior, formando uma cadeia: alterar ou apagar um evento quebra todos os
 * seguintes.
 */
public record EventoSeguranca(
        long sequencia,
        Instant instante,
        TipoEvento tipo,
        String ip,
        String metodo,
        String caminho,
        String detalhe,
        String hashAnterior,
        String hash
) {

    /** Representação canônica que entra no cálculo do hash. */
    public static String canonico(long sequencia, Instant instante, TipoEvento tipo, String ip,
                                  String metodo, String caminho, String detalhe, String hashAnterior) {
        return String.join("\u001f",
                Long.toString(sequencia), instante.toString(), tipo.name(),
                nulo(ip), nulo(metodo), nulo(caminho), nulo(detalhe), hashAnterior);
    }

    private static String nulo(String valor) {
        return valor == null ? "" : valor;
    }
}
