package br.com.raffadevs.escudo.canal;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.util.Base64;

/** Faz, em Java, exatamente o que o frontend faz com a Web Crypto API. */
public class ClienteCanalDeTeste {

    private final KeyPair par = Cripto.gerarParEfemero();
    private byte[] chaveHmac;
    private String sessaoId;

    public String chavePublicaBase64() {
        return Base64.getEncoder().encodeToString(Cripto.exportarRaw(par.getPublic()));
    }

    public void concluir(ServicoCanal.RespostaHandshake r) {
        byte[] segredo = Cripto.segredoCompartilhado(par.getPrivate(),
                Cripto.importarRaw(Base64.getDecoder().decode(r.chavePublicaServidor())));
        this.sessaoId = r.sessaoId();
        this.chaveHmac = Cripto.hkdf(segredo, Base64.getDecoder().decode(r.sal()),
                (ServicoCanal.INFO_HKDF + r.sessaoId()).getBytes(StandardCharsets.UTF_8), 32);
    }

    public Assinada assinar(String metodo, String caminho, String corpo, long tempoMs) {
        byte[] nonceBytes = new byte[16];
        new SecureRandom().nextBytes(nonceBytes);
        String nonce = Base64.getUrlEncoder().withoutPadding().encodeToString(nonceBytes);
        byte[] bytes = corpo.getBytes(StandardCharsets.UTF_8);
        String tempo = Long.toString(tempoMs);
        return new Assinada(sessaoId, tempo, nonce, ServicoCanal.assinar(chaveHmac, metodo, caminho, tempo, nonce, bytes));
    }

    public record Assinada(String sessao, String tempo, String nonce, String assinatura) {
    }
}
