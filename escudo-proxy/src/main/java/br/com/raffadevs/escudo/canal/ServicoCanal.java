package br.com.raffadevs.escudo.canal;

import br.com.raffadevs.escudo.config.EscudoProperties;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Canal seguro entre o frontend e a API.
 *
 * <ol>
 *   <li>O navegador gera um par de chaves efêmero (que nunca sai dele) e envia a chave pública.</li>
 *   <li>O escudo gera o próprio par efêmero; os dois lados calculam o mesmo segredo via ECDH
 *       e derivam, com HKDF, uma chave HMAC exclusiva daquela sessão.</li>
 *   <li>Toda requisição à API leva carimbo de tempo, nonce e assinatura HMAC sobre método,
 *       caminho, corpo, tempo e nonce.</li>
 * </ol>
 *
 * <p>Resultado: não existe segredo fixo no JavaScript para ser extraído por engenharia
 * reversa; um script que copia uma requisição não consegue alterá-la nem reenviá-la; e uma
 * chave roubada vale só por minutos.
 */
@Service
public class ServicoCanal {

    public static final String CAB_SESSAO = "X-Escudo-Sessao";
    public static final String CAB_TEMPO = "X-Escudo-Timestamp";
    public static final String CAB_NONCE = "X-Escudo-Nonce";
    public static final String CAB_ASSINATURA = "X-Escudo-Assinatura";
    static final String INFO_HKDF = "escudo-web/v1/hmac|";
    static final int MAX_SESSOES = 100_000;

    private final EscudoProperties.Canal config;
    private final Clock relogio;
    private final SecureRandom aleatorio = new SecureRandom();
    private final Map<String, Sessao> sessoes = new ConcurrentHashMap<>();

    @Autowired
    public ServicoCanal(EscudoProperties props) {
        this(props, Clock.systemUTC());
    }

    public ServicoCanal(EscudoProperties props, Clock relogio) {
        this.config = props.getCanal();
        this.relogio = relogio;
    }

    public RespostaHandshake handshake(String chavePublicaClienteB64, String userAgent) {
        if (sessoes.size() >= MAX_SESSOES) {
            removerExpiradas();
            if (sessoes.size() >= MAX_SESSOES) {
                throw new IllegalStateException("Limite de sessões atingido");
            }
        }
        PublicKey chaveCliente = Cripto.importarRaw(decodificar(chavePublicaClienteB64));
        KeyPair parServidor = Cripto.gerarParEfemero();
        byte[] segredo = Cripto.segredoCompartilhado(parServidor.getPrivate(), chaveCliente);

        String sessaoId = idAleatorio();
        byte[] sal = new byte[16];
        aleatorio.nextBytes(sal);
        byte[] chaveHmac = Cripto.hkdf(segredo, sal, (INFO_HKDF + sessaoId).getBytes(StandardCharsets.UTF_8), 32);
        java.util.Arrays.fill(segredo, (byte) 0);

        Instant expira = relogio.instant().plus(config.getValidadeSessao());
        sessoes.put(sessaoId, new Sessao(chaveHmac, Cripto.sha256(nulo(userAgent)), expira));

        Base64.Encoder b64 = Base64.getEncoder();
        return new RespostaHandshake(sessaoId, b64.encodeToString(Cripto.exportarRaw(parServidor.getPublic())),
                b64.encodeToString(sal), expira.toEpochMilli(), config.getJanelaTempo().toMillis());
    }

    public Resultado validar(String metodo, String caminhoComQuery, byte[] corpo,
                             String sessaoId, String tempo, String nonce, String assinatura, String userAgent) {
        if (sessaoId == null || tempo == null || nonce == null || assinatura == null) {
            return Resultado.AUSENTE;
        }
        Sessao sessao = sessoes.get(sessaoId);
        Instant agora = relogio.instant();
        if (sessao == null) {
            return Resultado.SESSAO_DESCONHECIDA;
        }
        if (agora.isAfter(sessao.expira)) {
            sessoes.remove(sessaoId);
            return Resultado.SESSAO_EXPIRADA;
        }
        if (config.isVincularUserAgent() && !Cripto.iguais(sessao.hashUserAgent, Cripto.sha256(nulo(userAgent)))) {
            return Resultado.SESSAO_DESCONHECIDA;
        }
        long instante;
        try {
            instante = Long.parseLong(tempo);
        } catch (NumberFormatException e) {
            return Resultado.FORA_DA_JANELA;
        }
        if (Math.abs(agora.toEpochMilli() - instante) > config.getJanelaTempo().toMillis()) {
            return Resultado.FORA_DA_JANELA;
        }
        if (nonce.length() < 16 || nonce.length() > 64) {
            return Resultado.ASSINATURA_INVALIDA;
        }

        byte[] recebida;
        try {
            recebida = Base64.getDecoder().decode(assinatura);
        } catch (IllegalArgumentException e) {
            return Resultado.ASSINATURA_INVALIDA;
        }
        byte[] esperada = Cripto.hmac(sessao.chave, textoCanonico(metodo, caminhoComQuery, tempo, nonce, corpo)
                .getBytes(StandardCharsets.UTF_8));
        if (!Cripto.iguais(esperada, recebida)) {
            return Resultado.ASSINATURA_INVALIDA;
        }
        // O nonce só é guardado depois da assinatura conferida, para que lixo não lote a memória.
        if (sessao.nonces.putIfAbsent(nonce, instante) != null) {
            return Resultado.REPLAY;
        }
        return Resultado.OK;
    }

    /** O texto que os dois lados assinam. O frontend monta exatamente o mesmo. */
    public static String textoCanonico(String metodo, String caminhoComQuery, String tempo, String nonce, byte[] corpo) {
        String hashCorpo = Base64.getEncoder().encodeToString(Cripto.sha256(corpo == null ? new byte[0] : corpo));
        return metodo.toUpperCase() + "\n" + caminhoComQuery + "\n" + tempo + "\n" + nonce + "\n" + hashCorpo;
    }

    /** Usado pelo harness e pelos testes, que fazem o papel do navegador. */
    public static String assinar(byte[] chaveHmac, String metodo, String caminhoComQuery, String tempo, String nonce, byte[] corpo) {
        return Base64.getEncoder().encodeToString(Cripto.hmac(chaveHmac,
                textoCanonico(metodo, caminhoComQuery, tempo, nonce, corpo).getBytes(StandardCharsets.UTF_8)));
    }

    public int sessoesAtivas() {
        return sessoes.size();
    }

    public void encerrarTodas() {
        sessoes.clear();
    }

    @Scheduled(fixedDelay = 30_000)
    void removerExpiradas() {
        Instant agora = relogio.instant();
        long limiteNonce = agora.toEpochMilli() - 2 * config.getJanelaTempo().toMillis();
        sessoes.entrySet().removeIf(e -> agora.isAfter(e.getValue().expira));
        // Um nonce mais velho que a janela já seria recusado pelo carimbo de tempo.
        sessoes.values().forEach(s -> s.nonces.values().removeIf(t -> t < limiteNonce));
    }

    private String idAleatorio() {
        byte[] bytes = new byte[16];
        aleatorio.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static byte[] decodificar(String b64) {
        if (b64 == null) {
            throw new IllegalArgumentException("Chave pública ausente");
        }
        try {
            return Base64.getDecoder().decode(b64);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Chave pública não é Base64 válido", e);
        }
    }

    private static String nulo(String s) {
        return s == null ? "" : s;
    }

    private static final class Sessao {
        final byte[] chave;
        final byte[] hashUserAgent;
        final Instant expira;
        final Map<String, Long> nonces = new ConcurrentHashMap<>();

        Sessao(byte[] chave, byte[] hashUserAgent, Instant expira) {
            this.chave = chave;
            this.hashUserAgent = hashUserAgent;
            this.expira = expira;
        }
    }

    public enum Resultado { OK, AUSENTE, SESSAO_DESCONHECIDA, SESSAO_EXPIRADA, FORA_DA_JANELA, ASSINATURA_INVALIDA, REPLAY }

    public record RespostaHandshake(String sessaoId, String chavePublicaServidor, String sal,
                                    long expiraEm, long janelaTempoMs) {
    }
}
