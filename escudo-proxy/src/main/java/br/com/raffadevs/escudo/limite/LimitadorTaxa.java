package br.com.raffadevs.escudo.limite;

import br.com.raffadevs.escudo.config.EscudoProperties;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/**
 * Limite de taxa por IP em duas camadas: um balde global e baldes mais rígidos para rotas
 * sensíveis (login, handshake). Força bruta e credential stuffing esbarram na segunda.
 */
@Component
public class LimitadorTaxa {

    private final EscudoProperties.Limite config;
    private final LongSupplier relogioNanos;
    private final AntPathMatcher matcher = new AntPathMatcher();
    private final Map<String, BaldeTokens> baldes = new ConcurrentHashMap<>();

    @Autowired
    public LimitadorTaxa(EscudoProperties props) {
        this(props, System::nanoTime);
    }

    public LimitadorTaxa(EscudoProperties props, LongSupplier relogioNanos) {
        this.config = props.getLimite();
        this.relogioNanos = relogioNanos;
    }

    public Decisao verificar(String ip, String caminho) {
        if (!config.isHabilitado()) {
            return Decisao.LIBERADA;
        }
        long agora = relogioNanos.getAsLong();

        for (EscudoProperties.RegraRota regra : config.getRotas()) {
            if (matcher.match(regra.getPadrao(), caminho)) {
                BaldeTokens balde = baldes.computeIfAbsent(ip + "|" + regra.getPadrao(),
                        k -> new BaldeTokens(regra.getCapacidade(), regra.getRecargaPorMinuto() / 60d, agora));
                BaldeTokens.Consumo c = balde.consumir(agora);
                if (!c.permitido()) {
                    return new Decisao(false, 0, c.segundosParaTentarDeNovo(), regra.getPadrao());
                }
            }
        }

        BaldeTokens global = baldes.computeIfAbsent(ip + "|*",
                k -> new BaldeTokens(config.getCapacidadeGlobal(), config.getRecargaPorSegundoGlobal(), agora));
        BaldeTokens.Consumo c = global.consumir(agora);
        return new Decisao(c.permitido(), c.restantes(), c.segundosParaTentarDeNovo(), "*");
    }

    public void limpar() {
        baldes.clear();
    }

    /** Baldes cheios equivalem a "nunca usado": remove para não crescer sem limite. */
    @Scheduled(fixedDelay = 60_000)
    void removerOciosos() {
        long agora = relogioNanos.getAsLong();
        baldes.entrySet().removeIf(e -> e.getValue().cheio(agora));
    }

    int quantidadeBaldes() {
        return baldes.size();
    }

    public record Decisao(boolean permitida, long restantes, long segundosParaTentarDeNovo, String regra) {
        static final Decisao LIBERADA = new Decisao(true, Long.MAX_VALUE, 0, "desligado");
    }
}
