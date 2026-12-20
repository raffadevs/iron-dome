package br.com.raffadevs.harness.nucleo;

import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Implementa o lado cliente do canal seguro, como o navegador faria. O harness usa isso para
 * se passar pelo frontend legítimo e então testar replay e adulteração.
 */
public class ClienteCanal {

    public static final String HANDSHAKE = "/__escudo/canal/handshake";
    private static final SecureRandom ALEATORIO = new SecureRandom();

    private final KeyPair par;
    private String sessaoId;
    private byte[] chaveHmac;

    public ClienteCanal() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        this.par = g.generateKeyPair();
    }

    /** Faz o handshake. Retorna false se o alvo não tem canal seguro (aplicação sem escudo). */
    public boolean conectar(ClienteHttp http) throws Exception {
        String pub = Base64.getEncoder().encodeToString(raw((ECPublicKey) par.getPublic()));
        Resposta r = http.postJson(HANDSHAKE, "{\"chavePublica\":\"" + pub + "\"}");
        if (!r.sucesso()) {
            return false;
        }
        String sessao = campo(r.corpo(), "sessaoId");
        String chaveServidor = campo(r.corpo(), "chavePublicaServidor");
        String sal = campo(r.corpo(), "sal");
        if (sessao == null || chaveServidor == null || sal == null) {
            return false;
        }
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(par.getPrivate());
        ka.doPhase(importar(Base64.getDecoder().decode(chaveServidor)), true);
        this.sessaoId = sessao;
        this.chaveHmac = hkdf(ka.generateSecret(), Base64.getDecoder().decode(sal),
                ("escudo-web/v1/hmac|" + sessao).getBytes(StandardCharsets.UTF_8));
        return true;
    }

    public Map<String, String> assinar(String metodo, String caminho, String corpo) throws Exception {
        return assinarCom(chaveHmac, metodo, caminho, corpo);
    }

    /** Assina com uma chave qualquer: simula um cliente clonado que não tem a chave da sessão. */
    public Map<String, String> assinarCom(byte[] chave, String metodo, String caminho, String corpo) throws Exception {
        byte[] n = new byte[16];
        ALEATORIO.nextBytes(n);
        String nonce = Base64.getUrlEncoder().withoutPadding().encodeToString(n);
        String tempo = Long.toString(System.currentTimeMillis());
        String hashCorpo = Base64.getEncoder().encodeToString(
                MessageDigest.getInstance("SHA-256").digest((corpo == null ? "" : corpo).getBytes(StandardCharsets.UTF_8)));
        String canonico = metodo + "\n" + caminho + "\n" + tempo + "\n" + nonce + "\n" + hashCorpo;
        Map<String, String> cab = new LinkedHashMap<>();
        cab.put("X-Escudo-Sessao", sessaoId);
        cab.put("X-Escudo-Timestamp", tempo);
        cab.put("X-Escudo-Nonce", nonce);
        cab.put("X-Escudo-Assinatura", Base64.getEncoder().encodeToString(hmac(chave, canonico.getBytes(StandardCharsets.UTF_8))));
        return cab;
    }

    /** Ponto que não pertence à curva P-256: base do "invalid curve attack". */
    public static String chavePublicaForjada() {
        byte[] raw = new byte[65];
        raw[0] = 0x04;
        raw[32] = 1;
        raw[64] = 1;
        return Base64.getEncoder().encodeToString(raw);
    }

    private static byte[] raw(ECPublicKey k) {
        byte[] saida = new byte[65];
        saida[0] = 0x04;
        copiar(k.getW().getAffineX(), saida, 1);
        copiar(k.getW().getAffineY(), saida, 33);
        return saida;
    }

    private static void copiar(BigInteger v, byte[] destino, int pos) {
        byte[] b = v.toByteArray();
        int ini = b.length > 32 ? b.length - 32 : 0;
        System.arraycopy(b, ini, destino, pos + 32 - (b.length - ini), b.length - ini);
    }

    private PublicKey importar(byte[] raw) throws Exception {
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(raw, 1, 33));
        BigInteger y = new BigInteger(1, Arrays.copyOfRange(raw, 33, 65));
        return KeyFactory.getInstance("EC").generatePublic(
                new ECPublicKeySpec(new ECPoint(x, y), ((ECPublicKey) par.getPublic()).getParams()));
    }

    private static byte[] hkdf(byte[] ikm, byte[] sal, byte[] info) throws Exception {
        byte[] prk = hmac(sal, ikm);
        byte[] entrada = Arrays.copyOf(info, info.length + 1);
        entrada[info.length] = 1;
        return hmac(prk, entrada);
    }

    private static byte[] hmac(byte[] chave, byte[] dados) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(chave, "HmacSHA256"));
        return mac.doFinal(dados);
    }

    /** Leitura mínima de um campo string de JSON, para o harness não depender de bibliotecas. */
    static String campo(String json, String nome) {
        Matcher m = Pattern.compile("\"" + Pattern.quote(nome) + "\"\\s*:\\s*\"([^\"]*)\"").matcher(json == null ? "" : json);
        return m.find() ? m.group(1) : null;
    }
}
