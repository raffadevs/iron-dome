package br.com.raffadevs.escudo.waf;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class NormalizadorTest {

    @Test
    void desfazCodificacaoDupla() {
        assertEquals("<script>", Normalizador.normalizar("%253Cscript%253E"));
    }

    @Test
    void desfazEntidadesHtml() {
        assertEquals("<script>", Normalizador.normalizar("&#x3C;script&#62;"));
        assertEquals("\"x\"", Normalizador.normalizar("&quot;x&quot;"));
    }

    @Test
    void desfazEscapesUnicodeDeJson() {
        assertEquals("<b>", Normalizador.normalizar("\\u003cb\\u003e"));
    }

    @Test
    void removeComentarioSqlEUnificaEspacos() {
        assertEquals("union select", Normalizador.normalizar("UNION/**/\t\n  SELECT"));
    }

    @Test
    void converteCaracteresDeLarguraTotal() {
        assertEquals("<script>", Normalizador.normalizar("＜ｓｃｒｉｐｔ＞"));
    }

    @Test
    void toleraPorcentagemInvalida() {
        assertEquals("100% certo <", Normalizador.normalizar("100% certo %3C"));
    }
}
