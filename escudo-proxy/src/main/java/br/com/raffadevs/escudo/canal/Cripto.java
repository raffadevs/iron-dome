package br.com.raffadevs.escudo.canal;

import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.EllipticCurve;
import java.util.Arrays;

/**
 * Primitivas do canal seguro, compatíveis com a Web Crypto API do navegador:
 * ECDH na curva P-256, HKDF-SHA256 (RFC 5869) e HMAC-SHA256.
 */
public final class Cripto {

    private static final int TAMANHO_COORDENADA = 32;
    private static final ECParameterSpec P256 = carregarParametros();

    private Cripto() {
    }

    private static ECParameterSpec carregarParametros() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"));
            return ((ECPublicKey) g.generateKeyPair().getPublic()).getParams();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("JVM sem suporte a P-256", e);
        }
    }

    public static KeyPair gerarParEfemero() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"));
            return g.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Formato "raw" não comprimido do Web Crypto: 0x04 || X (32 bytes) || Y (32 bytes). */
    public static byte[] exportarRaw(PublicKey chave) {
        ECPoint w = ((ECPublicKey) chave).getW();
        byte[] saida = new byte[1 + 2 * TAMANHO_COORDENADA];
        saida[0] = 0x04;
        copiarCoordenada(w.getAffineX(), saida, 1);
        copiarCoordenada(w.getAffineY(), saida, 1 + TAMANHO_COORDENADA);
        return saida;
    }

    /**
     * Importa a chave pública do cliente e confere se o ponto está mesmo na curva. Essa
     * checagem impede o "invalid curve attack", em que um ponto forjado vaza bits da
     * chave privada do servidor.
     */
    public static PublicKey importarRaw(byte[] raw) {
        if (raw == null || raw.length != 1 + 2 * TAMANHO_COORDENADA || raw[0] != 0x04) {
            throw new IllegalArgumentException("Chave pública deve ter 65 bytes no formato não comprimido");
        }
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(raw, 1, 1 + TAMANHO_COORDENADA));
        BigInteger y = new BigInteger(1, Arrays.copyOfRange(raw, 1 + TAMANHO_COORDENADA, raw.length));
        if (!estaNaCurva(x, y)) {
            throw new IllegalArgumentException("Ponto fora da curva P-256");
        }
        try {
            return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(new ECPoint(x, y), P256));
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("Chave pública inválida", e);
        }
    }

    static boolean estaNaCurva(BigInteger x, BigInteger y) {
        EllipticCurve curva = P256.getCurve();
        BigInteger p = ((ECFieldFp) curva.getField()).getP();
        if (x.signum() < 0 || x.compareTo(p) >= 0 || y.signum() < 0 || y.compareTo(p) >= 0) {
            return false;
        }
        BigInteger esquerda = y.multiply(y).mod(p);
        BigInteger direita = x.pow(3).add(curva.getA().multiply(x)).add(curva.getB()).mod(p);
        return esquerda.equals(direita);
    }

    /** Segredo compartilhado ECDH (coordenada X, 32 bytes), igual ao deriveBits do navegador. */
    public static byte[] segredoCompartilhado(PrivateKey privada, PublicKey publicaOutroLado) {
        try {
            KeyAgreement ka = KeyAgreement.getInstance("ECDH");
            ka.init(privada);
            ka.doPhase(publicaOutroLado, true);
            return ka.generateSecret();
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("Falha no acordo de chaves", e);
        }
    }

    /** HKDF-SHA256 (RFC 5869), extração + expansão. */
    public static byte[] hkdf(byte[] ikm, byte[] sal, byte[] info, int tamanho) {
        if (tamanho > 255 * 32) {
            throw new IllegalArgumentException("Tamanho grande demais para HKDF-SHA256");
        }
        byte[] prk = hmac(sal.length == 0 ? new byte[32] : sal, ikm);
        byte[] saida = new byte[tamanho];
        byte[] anterior = new byte[0];
        int posicao = 0;
        for (int i = 1; posicao < tamanho; i++) {
            byte[] entrada = new byte[anterior.length + info.length + 1];
            System.arraycopy(anterior, 0, entrada, 0, anterior.length);
            System.arraycopy(info, 0, entrada, anterior.length, info.length);
            entrada[entrada.length - 1] = (byte) i;
            anterior = hmac(prk, entrada);
            int copiar = Math.min(anterior.length, tamanho - posicao);
            System.arraycopy(anterior, 0, saida, posicao, copiar);
            posicao += copiar;
        }
        return saida;
    }

    public static byte[] hmac(byte[] chave, byte[] dados) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(chave, "HmacSHA256"));
            return mac.doFinal(dados);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static byte[] sha256(byte[] dados) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(dados);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static byte[] sha256(String texto) {
        return sha256(texto.getBytes(StandardCharsets.UTF_8));
    }

    /** Comparação em tempo constante: não vaza, pelo tempo de resposta, quantos bytes batem. */
    public static boolean iguais(byte[] a, byte[] b) {
        return MessageDigest.isEqual(a, b);
    }

    private static void copiarCoordenada(BigInteger valor, byte[] destino, int deslocamento) {
        byte[] bytes = valor.toByteArray();
        int inicio = bytes.length > TAMANHO_COORDENADA ? bytes.length - TAMANHO_COORDENADA : 0;
        int tamanho = bytes.length - inicio;
        System.arraycopy(bytes, inicio, destino, deslocamento + TAMANHO_COORDENADA - tamanho, tamanho);
    }
}
