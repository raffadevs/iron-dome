package br.com.raffadevs.escudo.auditoria;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CadeiaAuditoriaTest {

    @Test
    void cadeiaIntegraPassaNaVerificacao() {
        CadeiaAuditoria c = new CadeiaAuditoria();
        for (int i = 0; i < 20; i++) {
            c.registrar(TipoEvento.WAF_BLOQUEIO, "10.0.0." + i, "GET", "/x", "regra " + i);
        }
        CadeiaAuditoria.ResultadoVerificacao r = c.verificar();
        assertTrue(r.integra());
        assertEquals(20, r.eventosVerificados());
    }

    @Test
    void detectaEventoAdulterado() {
        CadeiaAuditoria c = new CadeiaAuditoria();
        for (int i = 0; i < 10; i++) {
            c.registrar(TipoEvento.LIMITE_EXCEDIDO, "10.0.0.1", "POST", "/login", "tentativa " + i);
        }
        // Invasor tenta apagar o rastro trocando o detalhe do evento 4.
        c.adulterar(4, "nada a ver aqui");
        CadeiaAuditoria.ResultadoVerificacao r = c.verificar();
        assertFalse(r.integra());
        assertEquals(4L, r.primeiraSequenciaAdulterada());
    }

    @Test
    void cadaEventoApontaParaOAnterior() {
        CadeiaAuditoria c = new CadeiaAuditoria();
        EventoSeguranca a = c.registrar(TipoEvento.WAF_ALERTA, "1.1.1.1", "GET", "/", "a");
        EventoSeguranca b = c.registrar(TipoEvento.WAF_ALERTA, "1.1.1.1", "GET", "/", "b");
        assertEquals(a.hash(), b.hashAnterior());
        assertEquals("0".repeat(64), a.hashAnterior());
    }

    @Test
    void continuaVerificavelDepoisDeDescartarEventosAntigos() {
        CadeiaAuditoria c = new CadeiaAuditoria();
        for (int i = 0; i < CadeiaAuditoria.CAPACIDADE + 150; i++) {
            c.registrar(TipoEvento.WAF_ALERTA, "1.1.1.1", "GET", "/", "e" + i);
        }
        CadeiaAuditoria.ResultadoVerificacao r = c.verificar();
        assertTrue(r.integra());
        assertEquals(CadeiaAuditoria.CAPACIDADE, r.eventosVerificados());
        assertEquals((long) CadeiaAuditoria.CAPACIDADE + 150, c.contadores().get(TipoEvento.WAF_ALERTA));
    }
}
