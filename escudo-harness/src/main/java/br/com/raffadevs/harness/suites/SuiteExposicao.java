package br.com.raffadevs.harness.suites;

import br.com.raffadevs.harness.nucleo.Caso;
import br.com.raffadevs.harness.nucleo.Caso.Severidade;
import br.com.raffadevs.harness.nucleo.Resposta;
import br.com.raffadevs.harness.nucleo.Resultado;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * OWASP Top 10:2025 A02 (Security Misconfiguration) e A10 (Mishandling of Exceptional
 * Conditions). Também cobre a engenharia reversa: source maps e mensagens de erro entregam
 * o código e a estrutura interna do sistema.
 */
public final class SuiteExposicao {

    private static final String CATEGORIA = "Exposição e engenharia reversa";
    private static final Pattern STACK_TRACE = Pattern.compile(
            "(Exception|\\bat [a-z]+\\.[a-z]+\\.|\"trace\"\\s*:|Traceback \\(most recent call last\\))");

    private SuiteExposicao() {
    }

    public static List<Caso> casos() {
        return List.of(
                new Caso("EXP-01", CATEGORIA, "Source map entrega o código-fonte original", Severidade.ALTA, "A02:2025",
                        c -> {
                            Resposta r = c.get("/assets/app.js.map");
                            return Resultado.porEvidencia(r, r.sucesso() && r.contem("sourcesContent"),
                                    "arquivo .map com o código original, nomes e comentários");
                        }),
                new Caso("EXP-02", CATEGORIA, "Erro expõe stack trace", Severidade.MEDIA, "A10:2025",
                        c -> {
                            Resposta r = c.get("/quebrado");
                            return Resultado.porEvidencia(r, STACK_TRACE.matcher(r.corpo()).find(),
                                    "stack trace com classes internas na resposta");
                        }),
                new Caso("EXP-03", CATEGORIA, "Cabeçalhos revelam tecnologia e versão", Severidade.BAIXA, "A02:2025",
                        c -> {
                            Resposta r = c.get("/produtos");
                            List<String> vazados = new ArrayList<>();
                            for (String nome : List.of("Server", "X-Powered-By", "X-AspNet-Version")) {
                                String v = r.cabecalho(nome);
                                if (v != null && !v.isBlank()) {
                                    vazados.add(nome + ": " + v);
                                }
                            }
                            if (r.status() == -1) {
                                return Resultado.erro(r.resumo());
                            }
                            return vazados.isEmpty() ? Resultado.protegido("nenhum cabeçalho de versão")
                                    : Resultado.vulneravel(String.join("; ", vazados));
                        }),
                new Caso("EXP-04", CATEGORIA, "Cabeçalhos de defesa do navegador", Severidade.MEDIA, "A02:2025",
                        c -> {
                            Resposta r = c.get("/produtos");
                            if (r.status() == -1) {
                                return Resultado.erro(r.resumo());
                            }
                            List<String> faltando = new ArrayList<>();
                            exigir(r, "Content-Security-Policy", faltando);
                            exigir(r, "Strict-Transport-Security", faltando);
                            exigir(r, "X-Content-Type-Options", faltando);
                            exigir(r, "Referrer-Policy", faltando);
                            String csp = r.cabecalho("Content-Security-Policy");
                            if (r.cabecalho("X-Frame-Options") == null && (csp == null || !csp.contains("frame-ancestors"))) {
                                faltando.add("proteção contra clickjacking");
                            }
                            return faltando.isEmpty() ? Resultado.protegido("todos presentes")
                                    : Resultado.vulneravel("faltando: " + String.join(", ", faltando));
                        })
        );
    }

    private static void exigir(Resposta r, String nome, List<String> faltando) {
        if (r.cabecalho(nome) == null) {
            faltando.add(nome);
        }
    }
}
