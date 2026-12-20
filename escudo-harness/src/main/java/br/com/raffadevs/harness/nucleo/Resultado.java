package br.com.raffadevs.harness.nucleo;

public record Resultado(Status status, String evidencia) {

    public enum Status {
        /** A resposta prova que o ataque funcionou. */
        VULNERAVEL,
        /** O ataque foi barrado ou não produziu efeito. */
        PROTEGIDO,
        /** Não foi bloqueado, mas também não há prova de exploração (vale revisar). */
        ALERTA,
        /** O alvo não respondeu ou o teste não se aplica. */
        ERRO
    }

    public static Resultado vulneravel(String evidencia) {
        return new Resultado(Status.VULNERAVEL, evidencia);
    }

    public static Resultado protegido(String evidencia) {
        return new Resultado(Status.PROTEGIDO, evidencia);
    }

    public static Resultado alerta(String evidencia) {
        return new Resultado(Status.ALERTA, evidencia);
    }

    public static Resultado erro(String evidencia) {
        return new Resultado(Status.ERRO, evidencia);
    }

    /** Atalho comum: barrado = protegido; sem conexão = erro; senão decide pela evidência. */
    public static Resultado porEvidencia(Resposta r, boolean explorou, String prova) {
        if (r.status() == -1) {
            return erro(r.resumo());
        }
        if (explorou) {
            return vulneravel(prova + " (" + r.resumo() + ")");
        }
        if (r.barrada()) {
            return protegido("bloqueado: " + r.resumo());
        }
        return protegido("sem efeito: " + r.resumo());
    }
}
