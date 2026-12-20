package br.com.raffadevs.harness.nucleo;

import java.util.List;
import java.util.Map;

public record Resposta(int status, Map<String, List<String>> cabecalhos, String corpo, long ms) {

    public static Resposta falhaDeConexao(String motivo) {
        return new Resposta(-1, Map.of(), motivo == null ? "" : motivo, 0);
    }

    public String cabecalho(String nome) {
        return cabecalhos.entrySet().stream()
                .filter(e -> e.getKey().equalsIgnoreCase(nome))
                .flatMap(e -> e.getValue().stream())
                .findFirst().orElse(null);
    }

    public boolean sucesso() {
        return status >= 200 && status < 300;
    }

    /** O escudo (ou outro WAF) recusou a requisição antes de ela chegar à aplicação. */
    public boolean barrada() {
        return status == 400 || status == 401 || status == 403 || status == 413 || status == 429;
    }

    public boolean contem(String trecho) {
        return corpo != null && corpo.contains(trecho);
    }

    public String resumo() {
        if (status == -1) {
            return "sem conexão (" + corpo + ")";
        }
        return "HTTP " + status + " em " + ms + " ms";
    }
}
