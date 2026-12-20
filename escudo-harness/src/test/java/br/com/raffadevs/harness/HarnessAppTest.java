package br.com.raffadevs.harness;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HarnessAppTest {

    @Test
    void leDoisAlvosComRotulos() {
        HarnessApp.Opcoes o = HarnessApp.Opcoes.ler(new String[]{
                "--alvo", "http://localhost:8081", "--rotulo", "Direto",
                "--alvo", "http://localhost:8080", "--rotulo", "Com escudo",
                "--token-admin", "abc", "--falhar-se-vulneravel"});
        assertEquals(List.of("http://localhost:8081", "http://localhost:8080"), List.copyOf(o.alvos.keySet()));
        assertEquals(List.of("Direto", "Com escudo"), List.copyOf(o.alvos.values()));
        assertEquals("abc", o.tokenAdmin);
        assertTrue(o.falharSeVulneravel);
    }

    @Test
    void recusaOpcoesInvalidas() {
        assertThrows(IllegalArgumentException.class, () -> HarnessApp.Opcoes.ler(new String[]{}));
        assertThrows(IllegalArgumentException.class, () -> HarnessApp.Opcoes.ler(new String[]{"--alvo", "localhost"}));
        assertThrows(IllegalArgumentException.class, () -> HarnessApp.Opcoes.ler(new String[]{"--rotulo", "x"}));
        assertThrows(IllegalArgumentException.class, () -> HarnessApp.Opcoes.ler(new String[]{"--alvo", "http://a", "--xyz"}));
    }

    @Test
    void forcaBrutaRodaPorUltimoEFiltroFunciona() {
        List<br.com.raffadevs.harness.nucleo.Caso> todos = HarnessApp.todosOsCasos(null);
        assertTrue(todos.size() >= 20);
        assertTrue(todos.get(todos.size() - 1).id().startsWith("BRU"));
        assertTrue(HarnessApp.todosOsCasos("api").stream().allMatch(c -> c.id().startsWith("API")));
    }

    @Test
    void idsSaoUnicos() {
        List<String> ids = HarnessApp.todosOsCasos(null).stream().map(br.com.raffadevs.harness.nucleo.Caso::id).toList();
        assertEquals(ids.size(), new java.util.HashSet<>(ids).size());
    }
}
