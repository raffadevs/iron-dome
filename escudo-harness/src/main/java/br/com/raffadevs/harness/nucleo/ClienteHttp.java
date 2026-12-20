package br.com.raffadevs.harness.nucleo;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

/** Cliente HTTP do harness. Não segue redirecionamentos, para enxergar a resposta real do alvo. */
public class ClienteHttp {

    public static final String USER_AGENT = "escudo-harness/1.0 (+https://github.com/raffadevs/escudo-web)";

    private final String base;
    private final HttpClient http;

    public ClienteHttp(String base) {
        this.base = base.replaceAll("/+$", "");
        this.http = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER)
                .version(HttpClient.Version.HTTP_1_1)
                .build();
    }

    public String base() {
        return base;
    }

    public Resposta get(String caminhoEQuery) {
        return enviar("GET", caminhoEQuery, null, null, Map.of());
    }

    public Resposta get(String caminhoEQuery, Map<String, String> cabecalhos) {
        return enviar("GET", caminhoEQuery, null, null, cabecalhos);
    }

    public Resposta postJson(String caminho, String json) {
        return enviar("POST", caminho, json, "application/json", Map.of());
    }

    public Resposta postJson(String caminho, String json, Map<String, String> cabecalhos) {
        return enviar("POST", caminho, json, "application/json", cabecalhos);
    }

    public Resposta enviar(String metodo, String caminhoEQuery, String corpo, String tipo, Map<String, String> cabecalhos) {
        Map<String, String> todos = new LinkedHashMap<>();
        todos.put("User-Agent", USER_AGENT);
        todos.putAll(cabecalhos);
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(base + caminhoEQuery))
                .timeout(Duration.ofSeconds(15))
                .method(metodo, corpo == null ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofString(corpo, StandardCharsets.UTF_8));
        if (tipo != null) {
            b.header("Content-Type", tipo);
        }
        todos.forEach(b::header);
        long inicio = System.nanoTime();
        try {
            HttpResponse<String> r = http.send(b.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            return new Resposta(r.statusCode(), r.headers().map(), r.body(), (System.nanoTime() - inicio) / 1_000_000);
        } catch (IOException e) {
            return Resposta.falhaDeConexao(e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Resposta.falhaDeConexao("interrompido");
        }
    }

    /** Codifica um valor para ir na query string. */
    public static String q(String valor) {
        return URLEncoder.encode(valor, StandardCharsets.UTF_8);
    }
}
