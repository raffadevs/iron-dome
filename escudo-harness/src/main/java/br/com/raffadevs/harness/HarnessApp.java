package br.com.raffadevs.harness;

import br.com.raffadevs.harness.nucleo.Caso;
import br.com.raffadevs.harness.nucleo.ClienteHttp;
import br.com.raffadevs.harness.nucleo.Resposta;
import br.com.raffadevs.harness.nucleo.Resultado;
import br.com.raffadevs.harness.relatorio.Execucao;
import br.com.raffadevs.harness.relatorio.Relatorio;
import br.com.raffadevs.harness.suites.SuiteApi;
import br.com.raffadevs.harness.suites.SuiteExposicao;
import br.com.raffadevs.harness.suites.SuiteForcaBruta;
import br.com.raffadevs.harness.suites.SuiteInjecao;

import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Harness de ataques controlados.
 *
 * <pre>
 * java -jar escudo-harness.jar --alvo http://localhost:8081 --rotulo Direto \
 *                              --alvo http://localhost:8080 --rotulo "Com escudo" \
 *                              --token-admin $ESCUDO_ADMIN_TOKEN --saida relatorio
 * </pre>
 *
 * Com dois alvos, o relatório mostra lado a lado o antes e o depois do escudo.
 */
public final class HarnessApp {

    static final int CODIGO_VULNERAVEL = 2;

    private HarnessApp() {
    }

    public static void main(String[] args) throws Exception {
        PrintStream out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        Opcoes op;
        try {
            op = Opcoes.ler(args);
        } catch (IllegalArgumentException e) {
            out.println("Erro: " + e.getMessage());
            out.println(Opcoes.AJUDA);
            System.exit(1);
            return;
        }
        if (op.ajuda) {
            out.println(Opcoes.AJUDA);
            return;
        }

        out.println("escudo-harness: use somente contra sistemas seus ou com autorização por escrito.");
        List<Caso> casos = todosOsCasos(op.apenas);
        List<Execucao> execucoes = new ArrayList<>();
        for (Map.Entry<String, String> alvo : op.alvos.entrySet()) {
            out.println("\n>> " + alvo.getValue() + " (" + alvo.getKey() + "): " + casos.size() + " ataques");
            execucoes.add(executar(alvo.getValue(), alvo.getKey(), casos, op.tokenAdmin, out));
        }

        out.print(Relatorio.console(execucoes));
        if (op.saida != null) {
            Relatorio.gravar(op.saida, execucoes);
            out.println("\nRelatório salvo em " + op.saida.toAbsolutePath() + " (relatorio.html e relatorio.json)");
        }

        // Em pipeline de CI, quebra o build se o último alvo (o protegido) tiver vulnerabilidade.
        Execucao ultimo = execucoes.get(execucoes.size() - 1);
        if (op.falharSeVulneravel && ultimo.quantidade(Resultado.Status.VULNERAVEL) > 0) {
            out.println("\nFalhou: " + ultimo.rotulo() + " tem " + ultimo.quantidade(Resultado.Status.VULNERAVEL)
                    + " vulnerabilidade(s) comprovada(s).");
            System.exit(CODIGO_VULNERAVEL);
        }
    }

    static List<Caso> todosOsCasos(String apenas) {
        List<Caso> todos = new ArrayList<>();
        todos.addAll(SuiteInjecao.casos());
        todos.addAll(SuiteExposicao.casos());
        todos.addAll(SuiteApi.casos());
        // Força bruta sempre por último: ela provoca o bloqueio do IP do harness.
        todos.addAll(SuiteForcaBruta.casos());
        if (apenas == null) {
            return todos;
        }
        return todos.stream().filter(c -> c.id().startsWith(apenas.toUpperCase())).toList();
    }

    static Execucao executar(String rotulo, String alvo, List<Caso> casos, String tokenAdmin, PrintStream out) {
        ClienteHttp cliente = new ClienteHttp(alvo);
        Instant inicio = Instant.now();
        List<Execucao.Item> itens = new ArrayList<>();
        for (Caso caso : casos) {
            // Zera reputação e limites do escudo entre os casos, para um não contaminar o outro.
            reiniciarEscudo(cliente, tokenAdmin);
            long t0 = System.nanoTime();
            Resultado r;
            try {
                r = caso.ataque().executar(cliente);
            } catch (Exception e) {
                r = Resultado.erro(e.getClass().getSimpleName() + ": " + e.getMessage());
            }
            long ms = (System.nanoTime() - t0) / 1_000_000;
            itens.add(new Execucao.Item(caso, r, ms));
            out.printf("  %-7s %-11s %s%n", caso.id(), r.status(), r.evidencia());
        }
        if (tokenAdmin == null) {
            out.println("  (sem --token-admin: se o alvo tiver escudo, o IP do harness pode ser banido no meio da bateria)");
        }
        return new Execucao(rotulo, alvo, inicio, itens);
    }

    private static boolean reiniciarEscudo(ClienteHttp cliente, String token) {
        if (token == null) {
            return false;
        }
        Resposta r = cliente.enviar("POST", "/__escudo/admin/reiniciar-contadores", "", "application/json",
                Map.of("X-Escudo-Admin", token));
        return r.sucesso();
    }

    static final class Opcoes {
        static final String AJUDA = """
                Uso: java -jar escudo-harness.jar --alvo URL [--rotulo NOME] [--alvo URL --rotulo NOME ...]
                                                  [--token-admin TOKEN] [--saida PASTA] [--apenas PREFIXO]
                                                  [--falhar-se-vulneravel]

                  --alvo URL               aplicação a atacar (pode repetir para comparar)
                  --rotulo NOME            nome do alvo anterior no relatório
                  --token-admin TOKEN      token do painel do escudo, para zerar bloqueios entre ataques
                  --saida PASTA            grava relatorio.html e relatorio.json
                  --apenas PREFIXO         roda só os casos cujo ID começa com PREFIXO (ex.: INJ, API-02)
                  --falhar-se-vulneravel   termina com código 2 se o último alvo tiver vulnerabilidade (CI)
                """;

        /** URL do alvo -> rótulo no relatório, na ordem informada. */
        final Map<String, String> alvos = new LinkedHashMap<>();
        String tokenAdmin;
        Path saida;
        String apenas;
        boolean falharSeVulneravel;
        boolean ajuda;

        static Opcoes ler(String[] args) {
            Opcoes o = new Opcoes();
            String ultimoAlvo = null;
            for (int i = 0; i < args.length; i++) {
                String a = args[i];
                switch (a) {
                    case "--alvo" -> {
                        ultimoAlvo = valor(args, ++i, a);
                        if (!ultimoAlvo.startsWith("http://") && !ultimoAlvo.startsWith("https://")) {
                            throw new IllegalArgumentException("--alvo precisa começar com http:// ou https://");
                        }
                        o.alvos.put(ultimoAlvo, "Alvo " + (o.alvos.size() + 1));
                    }
                    case "--rotulo" -> {
                        if (ultimoAlvo == null) {
                            throw new IllegalArgumentException("--rotulo precisa vir depois de --alvo");
                        }
                        o.alvos.put(ultimoAlvo, valor(args, ++i, a));
                    }
                    case "--token-admin" -> o.tokenAdmin = valor(args, ++i, a);
                    case "--saida" -> o.saida = Path.of(valor(args, ++i, a));
                    case "--apenas" -> o.apenas = valor(args, ++i, a);
                    case "--falhar-se-vulneravel" -> o.falharSeVulneravel = true;
                    case "--ajuda", "-h", "--help" -> o.ajuda = true;
                    default -> throw new IllegalArgumentException("opção desconhecida: " + a);
                }
            }
            if (o.alvos.isEmpty() && !o.ajuda) {
                throw new IllegalArgumentException("informe ao menos um --alvo");
            }
            return o;
        }

        private static String valor(String[] args, int i, String opcao) {
            if (i >= args.length) {
                throw new IllegalArgumentException(opcao + " precisa de um valor");
            }
            return args[i];
        }
    }
}
