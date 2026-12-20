package br.com.raffadevs.escudo.reputacao;

import br.com.raffadevs.escudo.RelogioAjustavel;
import br.com.raffadevs.escudo.auditoria.CadeiaAuditoria;
import br.com.raffadevs.escudo.auditoria.TipoEvento;
import br.com.raffadevs.escudo.config.EscudoProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReputacaoIpTest {

    private RelogioAjustavel relogio;
    private CadeiaAuditoria auditoria;
    private ReputacaoIp reputacao;

    @BeforeEach
    void preparar() {
        relogio = new RelogioAjustavel(Instant.parse("2026-12-20T18:00:00Z"));
        auditoria = new CadeiaAuditoria();
        reputacao = new ReputacaoIp(new EscudoProperties(), auditoria, relogio);
    }

    private void ataque(String ip) {
        auditoria.registrar(TipoEvento.WAF_BLOQUEIO, ip, "GET", "/busca", "teste");
    }

    @Test
    void baneIpDepoisDeVariosAtaques() {
        ataque("6.6.6.6");
        ataque("6.6.6.6");
        assertFalse(reputacao.banimentoRestante("6.6.6.6").isPresent());
        ataque("6.6.6.6"); // 3 x 10 pontos = limiar 30
        assertTrue(reputacao.banimentoRestante("6.6.6.6").isPresent());
        assertEquals(1L, auditoria.contadores().get(TipoEvento.IP_BANIDO));
        assertFalse(reputacao.banimentoRestante("7.7.7.7").isPresent());
    }

    @Test
    void banimentoExpira() {
        for (int i = 0; i < 3; i++) {
            ataque("6.6.6.6");
        }
        relogio.avancar(Duration.ofMinutes(16));
        assertFalse(reputacao.banimentoRestante("6.6.6.6").isPresent());
    }

    @Test
    void pontosZeramQuandoAJanelaPassa() {
        ataque("8.8.8.8");
        ataque("8.8.8.8");
        relogio.avancar(Duration.ofMinutes(11));
        ataque("8.8.8.8");
        assertEquals(10, reputacao.pontos("8.8.8.8"));
        assertFalse(reputacao.banimentoRestante("8.8.8.8").isPresent());
    }

    @Test
    void eventosSemPenalidadeNaoContam() {
        for (int i = 0; i < 100; i++) {
            auditoria.registrar(TipoEvento.WAF_ALERTA, "9.9.9.9", "GET", "/", "só alerta");
        }
        assertEquals(0, reputacao.pontos("9.9.9.9"));
    }
}
