package br.com.raffadevs.escudo.canal;

import br.com.raffadevs.escudo.RelogioAjustavel;
import br.com.raffadevs.escudo.config.EscudoProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;

import static br.com.raffadevs.escudo.canal.ServicoCanal.Resultado.ASSINATURA_INVALIDA;
import static br.com.raffadevs.escudo.canal.ServicoCanal.Resultado.AUSENTE;
import static br.com.raffadevs.escudo.canal.ServicoCanal.Resultado.FORA_DA_JANELA;
import static br.com.raffadevs.escudo.canal.ServicoCanal.Resultado.OK;
import static br.com.raffadevs.escudo.canal.ServicoCanal.Resultado.REPLAY;
import static br.com.raffadevs.escudo.canal.ServicoCanal.Resultado.SESSAO_DESCONHECIDA;
import static br.com.raffadevs.escudo.canal.ServicoCanal.Resultado.SESSAO_EXPIRADA;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ServicoCanalTest {

    private static final String UA = "Mozilla/5.0 (Teste)";
    private static final String CORPO = "{\"produto\":42,\"quantidade\":1}";

    private RelogioAjustavel relogio;
    private ServicoCanal servico;
    private ClienteCanalDeTeste cliente;

    @BeforeEach
    void preparar() {
        relogio = new RelogioAjustavel(Instant.parse("2026-12-20T18:00:00Z"));
        servico = new ServicoCanal(new EscudoProperties(), relogio);
        cliente = new ClienteCanalDeTeste();
        cliente.concluir(servico.handshake(cliente.chavePublicaBase64(), UA));
    }

    private ServicoCanal.Resultado validar(ClienteCanalDeTeste.Assinada a, String metodo, String caminho, String corpo, String ua) {
        return servico.validar(metodo, caminho, corpo.getBytes(StandardCharsets.UTF_8),
                a.sessao(), a.tempo(), a.nonce(), a.assinatura(), ua);
    }

    private long agora() {
        return relogio.instant().toEpochMilli();
    }

    @Test
    void aceitaRequisicaoAssinadaCorretamente() {
        var a = cliente.assinar("POST", "/api/protegido/pedidos?origem=web", CORPO, agora());
        assertEquals(OK, validar(a, "POST", "/api/protegido/pedidos?origem=web", CORPO, UA));
    }

    @Test
    void recusaReenvioDaMesmaRequisicao() {
        var a = cliente.assinar("POST", "/api/protegido/pedidos", CORPO, agora());
        assertEquals(OK, validar(a, "POST", "/api/protegido/pedidos", CORPO, UA));
        assertEquals(REPLAY, validar(a, "POST", "/api/protegido/pedidos", CORPO, UA));
    }

    @Test
    void recusaCorpoAdulterado() {
        var a = cliente.assinar("POST", "/api/protegido/pedidos", CORPO, agora());
        String adulterado = CORPO.replace("\"quantidade\":1", "\"quantidade\":1000");
        assertEquals(ASSINATURA_INVALIDA, validar(a, "POST", "/api/protegido/pedidos", adulterado, UA));
    }

    @Test
    void recusaTrocaDeMetodoOuCaminho() {
        var a = cliente.assinar("GET", "/api/protegido/pedidos/1", "", agora());
        assertEquals(ASSINATURA_INVALIDA, validar(a, "DELETE", "/api/protegido/pedidos/1", "", UA));
        assertEquals(ASSINATURA_INVALIDA, validar(a, "GET", "/api/protegido/pedidos/2", "", UA));
    }

    @Test
    void recusaCarimboDeTempoForaDaJanela() {
        var a = cliente.assinar("GET", "/api/x", "", agora() - Duration.ofMinutes(2).toMillis());
        assertEquals(FORA_DA_JANELA, validar(a, "GET", "/api/x", "", UA));
    }

    @Test
    void recusaSessaoUsadaPorOutroNavegador() {
        var a = cliente.assinar("GET", "/api/x", "", agora());
        assertEquals(SESSAO_DESCONHECIDA, validar(a, "GET", "/api/x", "", "curl/8.5.0"));
    }

    @Test
    void sessaoExpira() {
        relogio.avancar(Duration.ofMinutes(16));
        var a = cliente.assinar("GET", "/api/x", "", agora());
        assertEquals(SESSAO_EXPIRADA, validar(a, "GET", "/api/x", "", UA));
    }

    @Test
    void recusaSemCabecalhos() {
        assertEquals(AUSENTE, servico.validar("GET", "/api/x", new byte[0], null, null, null, null, UA));
    }

    @Test
    void assinaturaFeitaComOutraChaveNaoVale() {
        // Atacante que extraiu o código do frontend e tenta assinar com uma chave inventada.
        var a = cliente.assinar("GET", "/api/x", "", agora());
        String falsa = ServicoCanal.assinar(new byte[32], "GET", "/api/x", a.tempo(), a.nonce(), new byte[0]);
        assertEquals(ASSINATURA_INVALIDA, servico.validar("GET", "/api/x", new byte[0],
                a.sessao(), a.tempo(), a.nonce(), falsa, UA));
    }

    @Test
    void handshakeRecusaChaveInvalida() {
        assertThrows(IllegalArgumentException.class, () -> servico.handshake("isso não é base64!", UA));
        assertThrows(IllegalArgumentException.class,
                () -> servico.handshake(Base64.getEncoder().encodeToString(new byte[65]), UA));
    }
}
