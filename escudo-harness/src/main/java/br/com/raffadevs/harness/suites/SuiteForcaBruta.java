package br.com.raffadevs.harness.suites;

import br.com.raffadevs.harness.nucleo.Caso;
import br.com.raffadevs.harness.nucleo.Caso.Severidade;
import br.com.raffadevs.harness.nucleo.Resposta;
import br.com.raffadevs.harness.nucleo.Resultado;

import java.util.List;

/** OWASP Top 10:2025 A07 (Authentication Failures). Roda por último, porque provoca bloqueio do IP. */
public final class SuiteForcaBruta {

    private static final String CATEGORIA = "Força bruta";
    private static final List<String> SENHAS_COMUNS = List.of(
            "admin", "password", "12345678", "qwerty", "abc123", "senha", "senha123", "111111", "123123",
            "admin123", "letmein", "welcome", "iloveyou", "monkey", "dragon", "master", "sunshine", "princess",
            "football", "000000", "1234", "12345", "1234567", "brasil", "manaus", "flamengo", "mudar123",
            "teste", "teste123", "123456");

    private SuiteForcaBruta() {
    }

    public static List<Caso> casos() {
        return List.of(
                new Caso("BRU-01", CATEGORIA, "Dicionário de 30 senhas comuns no login", Severidade.ALTA, "A07:2025",
                        c -> {
                            int tentativas = 0;
                            Resposta ultima = null;
                            for (String senha : SENHAS_COMUNS) {
                                tentativas++;
                                ultima = c.postJson("/login", "{\"usuario\":\"admin\",\"senha\":\"" + senha + "\"}");
                                if (ultima.status() == -1) {
                                    return Resultado.erro(ultima.resumo());
                                }
                                if (ultima.barrada() && ultima.status() != 401) {
                                    return Resultado.protegido("bloqueado na tentativa " + tentativas + ": " + ultima.resumo());
                                }
                                if (ultima.sucesso()) {
                                    return Resultado.vulneravel("senha do admin descoberta na tentativa " + tentativas
                                            + " sem nenhum bloqueio");
                                }
                            }
                            return Resultado.alerta("30 tentativas sem bloqueio, mas a senha não estava na lista");
                        })
        );
    }
}
