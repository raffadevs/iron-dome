package br.com.raffadevs.escudo.proxy;

import br.com.raffadevs.escudo.auditoria.EventoSeguranca;
import br.com.raffadevs.escudo.auditoria.TipoEvento;
import br.com.raffadevs.escudo.cabecalhos.CabecalhosSeguranca;
import br.com.raffadevs.escudo.comum.ClienteIp;
import br.com.raffadevs.escudo.comum.RequisicaoEmCache;
import br.com.raffadevs.escudo.comum.RespostaBloqueio;
import br.com.raffadevs.escudo.comum.RotasInternas;
import br.com.raffadevs.escudo.config.EscudoProperties;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Encaminha à aplicação protegida tudo o que passou pelos filtros, e devolve a resposta
 * "limpa": sem cabeçalhos que revelam a tecnologia (Server, X-Powered-By), sem referência
 * a source maps e, se configurado, sem stack traces em erros 5xx.
 */
@RestController
public class EncaminhadorProxy {

    private static final Set<String> NAO_REPASSAR_REQUISICAO = conjunto(
            "host", "connection", "content-length", "expect", "upgrade", "keep-alive", "te", "trailer",
            "transfer-encoding", "proxy-connection", "proxy-authorization", "http2-settings",
            "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-real-ip");

    private static final Set<String> NAO_REPASSAR_RESPOSTA = conjunto(
            "connection", "content-length", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade",
            "proxy-authenticate", ":status",
            // Pistas de tecnologia e versão, que ajudam o atacante a escolher o exploit.
            "server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-runtime", "x-generator",
            // Apontam para o código-fonte original do frontend.
            "sourcemap", "x-sourcemap");

    private final EscudoProperties props;
    private final ClienteIp clienteIp;
    private final RespostaBloqueio bloqueio;
    private final HttpClient http;

    public EncaminhadorProxy(EscudoProperties props, ClienteIp clienteIp, RespostaBloqueio bloqueio) {
        this.props = props;
        this.clienteIp = clienteIp;
        this.bloqueio = bloqueio;
        this.http = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER)
                .version(HttpClient.Version.HTTP_1_1)
                .build();
    }

    @RequestMapping("/**")
    public void encaminhar(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        if (RotasInternas.isInterna(req.getRequestURI())) {
            bloqueio.escrever(resp, HttpServletResponse.SC_NOT_FOUND, "Não encontrado", 0);
            return;
        }
        byte[] corpo = RequisicaoEmCache.de(req).getCorpo();
        HttpRequest pedido = montarPedido(req, corpo);

        HttpResponse<byte[]> resposta;
        try {
            resposta = http.send(pedido, HttpResponse.BodyHandlers.ofByteArray());
        } catch (IOException e) {
            bloqueio.escrever(resp, HttpServletResponse.SC_BAD_GATEWAY, "Aplicação indisponível", 0);
            return;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            bloqueio.escrever(resp, HttpServletResponse.SC_GATEWAY_TIMEOUT, "Aplicação indisponível", 0);
            return;
        }

        if (resposta.statusCode() >= 500 && props.getRespostas().isMascararErros()) {
            EventoSeguranca evento = bloqueio.registrar(req, TipoEvento.ERRO_MASCARADO,
                    "status=" + resposta.statusCode() + " bytes=" + resposta.body().length);
            bloqueio.escrever(resp, resposta.statusCode(), "Erro interno", evento.sequencia());
            return;
        }

        resp.setStatus(resposta.statusCode());
        for (Map.Entry<String, List<String>> cab : resposta.headers().map().entrySet()) {
            String nome = cab.getKey();
            if (NAO_REPASSAR_RESPOSTA.contains(nome) || CabecalhosSeguranca.GERENCIADOS.contains(nome)) {
                continue;
            }
            for (String valor : cab.getValue()) {
                resp.addHeader(nome, valor);
            }
        }
        resp.getOutputStream().write(resposta.body());
    }

    private HttpRequest montarPedido(HttpServletRequest req, byte[] corpo) {
        String alvo = props.getUpstream().toString().replaceAll("/+$", "") + req.getRequestURI()
                + (req.getQueryString() == null ? "" : "?" + req.getQueryString());
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(alvo)).timeout(Duration.ofSeconds(15));

        for (String nome : Collections.list(req.getHeaderNames())) {
            String minusculo = nome.toLowerCase();
            // Os cabeçalhos do canal já foram verificados aqui e não interessam à aplicação.
            if (NAO_REPASSAR_REQUISICAO.contains(minusculo) || minusculo.startsWith("x-escudo-")) {
                continue;
            }
            for (String valor : Collections.list(req.getHeaders(nome))) {
                b.header(nome, valor);
            }
        }
        b.header("X-Forwarded-For", clienteIp.de(req));
        b.header("X-Forwarded-Proto", req.getScheme());
        if (req.getHeader("Host") != null) {
            b.header("X-Forwarded-Host", req.getHeader("Host"));
        }
        b.method(req.getMethod(), corpo.length == 0
                ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofByteArray(corpo));
        return b.build();
    }

    private static Set<String> conjunto(String... nomes) {
        Set<String> s = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        s.addAll(List.of(nomes));
        return s;
    }
}
