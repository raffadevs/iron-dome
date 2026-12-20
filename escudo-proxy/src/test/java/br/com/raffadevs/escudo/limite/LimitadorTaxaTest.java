package br.com.raffadevs.escudo.limite;

import br.com.raffadevs.escudo.config.EscudoProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LimitadorTaxaTest {

    private static final long SEGUNDO = 1_000_000_000L;

    private final AtomicLong nanos = new AtomicLong(0);
    private LimitadorTaxa limitador;

    @BeforeEach
    void preparar() {
        EscudoProperties props = new EscudoProperties();
        props.getLimite().setCapacidadeGlobal(10);
        props.getLimite().setRecargaPorSegundoGlobal(2);
        EscudoProperties.RegraRota login = new EscudoProperties.RegraRota();
        login.setPadrao("/login");
        login.setCapacidade(3);
        login.setRecargaPorMinuto(6);
        props.getLimite().setRotas(List.of(login));
        limitador = new LimitadorTaxa(props, nanos::get);
    }

    @Test
    void permiteRajadaAteACapacidadeDepoisBloqueia() {
        for (int i = 0; i < 10; i++) {
            assertTrue(limitador.verificar("1.1.1.1", "/produtos").permitida(), "requisição " + i);
        }
        LimitadorTaxa.Decisao d = limitador.verificar("1.1.1.1", "/produtos");
        assertFalse(d.permitida());
        assertTrue(d.segundosParaTentarDeNovo() >= 1);
    }

    @Test
    void baldeRecarregaComOTempo() {
        for (int i = 0; i < 10; i++) {
            limitador.verificar("1.1.1.1", "/produtos");
        }
        assertFalse(limitador.verificar("1.1.1.1", "/produtos").permitida());
        nanos.addAndGet(SEGUNDO); // 2 tokens por segundo
        assertTrue(limitador.verificar("1.1.1.1", "/produtos").permitida());
        assertTrue(limitador.verificar("1.1.1.1", "/produtos").permitida());
        assertFalse(limitador.verificar("1.1.1.1", "/produtos").permitida());
    }

    @Test
    void rotaSensivelTemLimiteProprio() {
        for (int i = 0; i < 3; i++) {
            assertTrue(limitador.verificar("2.2.2.2", "/login").permitida());
        }
        LimitadorTaxa.Decisao d = limitador.verificar("2.2.2.2", "/login");
        assertFalse(d.permitida());
        assertEquals("/login", d.regra());
        // As outras rotas continuam liberadas para o mesmo IP.
        assertTrue(limitador.verificar("2.2.2.2", "/produtos").permitida());
    }

    @Test
    void ipsDiferentesTemBaldesSeparados() {
        for (int i = 0; i < 10; i++) {
            limitador.verificar("3.3.3.3", "/x");
        }
        assertFalse(limitador.verificar("3.3.3.3", "/x").permitida());
        assertTrue(limitador.verificar("4.4.4.4", "/x").permitida());
    }

    @Test
    void baldesOciososSaoRemovidos() {
        limitador.verificar("5.5.5.5", "/x");
        assertEquals(1, limitador.quantidadeBaldes());
        nanos.addAndGet(60 * SEGUNDO);
        limitador.removerOciosos();
        assertEquals(0, limitador.quantidadeBaldes());
    }
}
