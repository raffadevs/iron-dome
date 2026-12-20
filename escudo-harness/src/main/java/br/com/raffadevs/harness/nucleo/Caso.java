package br.com.raffadevs.harness.nucleo;

/**
 * Um ataque do harness. O critério é sempre por evidência: só conta como VULNERÁVEL quando
 * a resposta prova que o ataque funcionou (dado vazado, script refletido, pedido duplicado),
 * e não apenas porque a requisição não foi bloqueada.
 */
public record Caso(String id, String categoria, String nome, Severidade severidade, String owasp, Ataque ataque) {

    @FunctionalInterface
    public interface Ataque {
        Resultado executar(ClienteHttp cliente) throws Exception;
    }

    public enum Severidade { CRITICA, ALTA, MEDIA, BAIXA }
}
