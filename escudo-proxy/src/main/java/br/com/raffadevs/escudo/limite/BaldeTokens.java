package br.com.raffadevs.escudo.limite;

/**
 * Algoritmo token bucket: o balde enche a uma taxa constante até a capacidade, e cada
 * requisição consome um token. Permite rajadas curtas sem liberar abuso contínuo.
 */
final class BaldeTokens {

    private final double capacidade;
    private final double recargaPorNano;
    private double tokens;
    private long ultimaRecarga;

    BaldeTokens(double capacidade, double recargaPorSegundo, long agoraNanos) {
        this.capacidade = capacidade;
        this.recargaPorNano = recargaPorSegundo / 1_000_000_000d;
        this.tokens = capacidade;
        this.ultimaRecarga = agoraNanos;
    }

    synchronized Consumo consumir(long agoraNanos) {
        recarregar(agoraNanos);
        if (tokens >= 1) {
            tokens -= 1;
            return new Consumo(true, (long) Math.floor(tokens), 0);
        }
        long nanosAteProximo = (long) Math.ceil((1 - tokens) / recargaPorNano);
        return new Consumo(false, 0, Math.max(1, nanosAteProximo / 1_000_000_000L + 1));
    }

    synchronized boolean cheio(long agoraNanos) {
        recarregar(agoraNanos);
        return tokens >= capacidade;
    }

    private void recarregar(long agoraNanos) {
        long decorrido = agoraNanos - ultimaRecarga;
        if (decorrido > 0) {
            tokens = Math.min(capacidade, tokens + decorrido * recargaPorNano);
            ultimaRecarga = agoraNanos;
        }
    }

    record Consumo(boolean permitido, long restantes, long segundosParaTentarDeNovo) {
    }
}
