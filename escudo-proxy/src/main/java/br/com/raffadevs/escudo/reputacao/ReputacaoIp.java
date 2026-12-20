package br.com.raffadevs.escudo.reputacao;

import br.com.raffadevs.escudo.auditoria.CadeiaAuditoria;
import br.com.raffadevs.escudo.auditoria.EventoSeguranca;
import br.com.raffadevs.escudo.auditoria.TipoEvento;
import br.com.raffadevs.escudo.config.EscudoProperties;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Soma pontos de infração por IP a partir dos eventos de auditoria. Ao passar do limiar
 * dentro da janela, o IP fica banido por um tempo. Isso pega o atacante que testa vários
 * payloads diferentes, mesmo que cada um isoladamente fosse só "suspeito".
 */
@Component
public class ReputacaoIp {

    private final EscudoProperties.Reputacao config;
    private final CadeiaAuditoria auditoria;
    private final Clock relogio;
    private final Map<String, Registro> registros = new ConcurrentHashMap<>();

    @Autowired
    public ReputacaoIp(EscudoProperties props, CadeiaAuditoria auditoria) {
        this(props, auditoria, Clock.systemUTC());
    }

    public ReputacaoIp(EscudoProperties props, CadeiaAuditoria auditoria, Clock relogio) {
        this.config = props.getReputacao();
        this.auditoria = auditoria;
        this.relogio = relogio;
        auditoria.adicionarOuvinte(this::aoEvento);
    }

    private void aoEvento(EventoSeguranca evento) {
        int pontos = evento.tipo().getPontosInfracao();
        if (!config.isHabilitado() || pontos == 0 || evento.ip() == null) {
            return;
        }
        Instant agora = relogio.instant();
        boolean[] acabouDeBanir = {false};
        registros.compute(evento.ip(), (ip, atual) -> {
            boolean janelaExpirada = atual != null && !atual.banidoEm(agora)
                    && agora.isAfter(atual.inicioJanela.plus(config.getJanela()));
            Registro r = atual == null || janelaExpirada ? new Registro(agora) : atual;
            r.pontos += pontos;
            if (r.pontos >= config.getLimiarBanimento() && !r.banidoEm(agora)) {
                r.banidoAte = agora.plus(config.getDuracaoBanimento());
                acabouDeBanir[0] = true;
            }
            return r;
        });
        if (acabouDeBanir[0]) {
            auditoria.registrar(TipoEvento.IP_BANIDO, evento.ip(), evento.metodo(), evento.caminho(),
                    "banido por " + config.getDuracaoBanimento().toMinutes() + " min");
        }
    }

    /** Se o IP estiver banido, devolve quanto tempo falta. */
    public Optional<Duration> banimentoRestante(String ip) {
        Registro r = registros.get(ip);
        Instant agora = relogio.instant();
        if (r == null || !r.banidoEm(agora)) {
            return Optional.empty();
        }
        return Optional.of(Duration.between(agora, r.banidoAte));
    }

    public int pontos(String ip) {
        Registro r = registros.get(ip);
        return r == null ? 0 : r.pontos;
    }

    public long totalBanidos() {
        Instant agora = relogio.instant();
        return registros.values().stream().filter(r -> r.banidoEm(agora)).count();
    }

    public void limpar() {
        registros.clear();
    }

    @Scheduled(fixedDelay = 60_000)
    void removerExpirados() {
        Instant agora = relogio.instant();
        registros.entrySet().removeIf(e -> !e.getValue().banidoEm(agora)
                && agora.isAfter(e.getValue().inicioJanela.plus(config.getJanela())));
    }

    private static final class Registro {
        final Instant inicioJanela;
        int pontos;
        Instant banidoAte;

        Registro(Instant inicioJanela) {
            this.inicioJanela = inicioJanela;
        }

        boolean banidoEm(Instant agora) {
            return banidoAte != null && agora.isBefore(banidoAte);
        }
    }
}
