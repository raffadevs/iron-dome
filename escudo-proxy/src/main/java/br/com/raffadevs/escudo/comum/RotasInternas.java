package br.com.raffadevs.escudo.comum;

/** Rotas atendidas pelo próprio escudo, que nunca são encaminhadas à aplicação. */
public final class RotasInternas {

    public static final String PREFIXO = "/__escudo";
    public static final String HANDSHAKE = PREFIXO + "/canal/handshake";
    public static final String ADMIN = PREFIXO + "/admin";

    private RotasInternas() {
    }

    public static boolean isInterna(String caminho) {
        return caminho.startsWith(PREFIXO + "/");
    }

    public static boolean isAdmin(String caminho) {
        return caminho.startsWith(ADMIN + "/");
    }
}
