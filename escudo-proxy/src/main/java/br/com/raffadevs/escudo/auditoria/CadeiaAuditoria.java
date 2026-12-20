package br.com.raffadevs.escudo.auditoria;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.EnumMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/**
 * Trilha de auditoria à prova de adulteração (tamper-evident), encadeada por SHA-256.
 *
 * <p>Mantém em memória os últimos {@value #CAPACIDADE} eventos e a "âncora" (hash anterior
 * ao evento mais antigo retido). Cada evento também sai no log, que pode ser enviado a um
 * SIEM. Quem alterar o log ou a memória não consegue recalcular a cadeia sem que
 * {@link #verificar()} perceba.
 */
@Component
public class CadeiaAuditoria {

    static final int CAPACIDADE = 2_000;
    private static final String GENESIS = "0".repeat(64);
    private static final Logger LOG = LoggerFactory.getLogger("escudo.auditoria");

    private final Deque<EventoSeguranca> eventos = new ArrayDeque<>();
    private final Map<TipoEvento, Long> contadores = new EnumMap<>(TipoEvento.class);
    private final List<Consumer<EventoSeguranca>> ouvintes = new ArrayList<>();
    private final Clock relogio;

    private String ancora = GENESIS;
    private String ultimoHash = GENESIS;
    private long proximaSequencia = 1;

    public CadeiaAuditoria() {
        this(Clock.systemUTC());
    }

    CadeiaAuditoria(Clock relogio) {
        this.relogio = relogio;
    }

    public void adicionarOuvinte(Consumer<EventoSeguranca> ouvinte) {
        ouvintes.add(ouvinte);
    }

    public EventoSeguranca registrar(TipoEvento tipo, String ip, String metodo, String caminho, String detalhe) {
        EventoSeguranca evento;
        synchronized (this) {
            long seq = proximaSequencia++;
            Instant agora = relogio.instant();
            String hash = sha256(EventoSeguranca.canonico(seq, agora, tipo, ip, metodo, caminho, detalhe, ultimoHash));
            evento = new EventoSeguranca(seq, agora, tipo, ip, metodo, caminho, detalhe, ultimoHash, hash);
            eventos.addLast(evento);
            ultimoHash = hash;
            contadores.merge(tipo, 1L, Long::sum);
            if (eventos.size() > CAPACIDADE) {
                ancora = eventos.removeFirst().hash();
            }
        }
        LOG.warn("evento={} seq={} ip={} metodo={} caminho={} detalhe=\"{}\" hash={}",
                tipo, evento.sequencia(), ip, metodo, caminho, detalhe, evento.hash());
        ouvintes.forEach(o -> o.accept(evento));
        return evento;
    }

    public synchronized List<EventoSeguranca> recentes(int limite) {
        List<EventoSeguranca> lista = new ArrayList<>(eventos);
        int inicio = Math.max(0, lista.size() - limite);
        List<EventoSeguranca> fatia = new ArrayList<>(lista.subList(inicio, lista.size()));
        java.util.Collections.reverse(fatia);
        return fatia;
    }

    public synchronized Map<TipoEvento, Long> contadores() {
        return new EnumMap<>(contadores);
    }

    /** Recalcula a cadeia inteira. Retorna a sequência do primeiro evento adulterado, se houver. */
    public synchronized ResultadoVerificacao verificar() {
        String esperado = ancora;
        for (EventoSeguranca e : eventos) {
            String recalculado = sha256(EventoSeguranca.canonico(e.sequencia(), e.instante(), e.tipo(),
                    e.ip(), e.metodo(), e.caminho(), e.detalhe(), esperado));
            if (!e.hashAnterior().equals(esperado) || !e.hash().equals(recalculado)) {
                return new ResultadoVerificacao(false, eventos.size(), e.sequencia());
            }
            esperado = e.hash();
        }
        return new ResultadoVerificacao(true, eventos.size(), null);
    }

    /** Somente para testes: troca um evento em memória, simulando um invasor. */
    synchronized void adulterar(long sequencia, String novoDetalhe) {
        List<EventoSeguranca> lista = new ArrayList<>(eventos);
        eventos.clear();
        for (EventoSeguranca e : lista) {
            if (e.sequencia() == sequencia) {
                e = new EventoSeguranca(e.sequencia(), e.instante(), e.tipo(), e.ip(), e.metodo(),
                        e.caminho(), novoDetalhe, e.hashAnterior(), e.hash());
            }
            eventos.addLast(e);
        }
    }

    static String sha256(String texto) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(texto.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public record ResultadoVerificacao(boolean integra, int eventosVerificados, Long primeiraSequenciaAdulterada) {
    }
}
