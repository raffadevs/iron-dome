package br.com.raffadevs.escudo;

import br.com.raffadevs.escudo.canal.ClienteCanalDeTeste;
import br.com.raffadevs.escudo.canal.ServicoCanal;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Sobe o escudo inteiro na frente de uma aplicação falsa (HttpServer do JDK) e confere o
 * comportamento de ponta a ponta.
 */
@SpringBootTest(properties = "escudo.admin.token=token-de-teste")
@AutoConfigureMockMvc
class EscudoIntegracaoTest {

    private static final String UA = "Mozilla/5.0 (Integracao)";
    private static final AtomicInteger PROXIMO_IP = new AtomicInteger(1);
    private static HttpServer aplicacaoFalsa;

    @Autowired
    private MockMvc mvc;

    @Autowired
    private ObjectMapper json;

    @BeforeAll
    static void subirAplicacaoFalsa() throws IOException {
        aplicacaoFalsa = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        aplicacaoFalsa.createContext("/", troca -> {
            String caminho = troca.getRequestURI().getPath();
            byte[] corpo;
            int status = 200;
            if (caminho.equals("/quebrado")) {
                status = 500;
                corpo = "java.lang.NullPointerException at br.com.empresa.Servico.salvar(Servico.java:42)"
                        .getBytes(StandardCharsets.UTF_8);
            } else {
                corpo = ("{\"ok\":true,\"caminho\":\"" + caminho + "\"}").getBytes(StandardCharsets.UTF_8);
            }
            troca.getResponseHeaders().add("Content-Type", "application/json");
            troca.getResponseHeaders().add("X-Powered-By", "Express 4.17.1");
            troca.getResponseHeaders().add("Server", "Apache/2.4.29 (Ubuntu)");
            troca.getResponseHeaders().add("Content-Security-Policy", "default-src *");
            troca.sendResponseHeaders(status, corpo.length);
            troca.getResponseBody().write(corpo);
            troca.close();
        });
        aplicacaoFalsa.start();
    }

    @AfterAll
    static void derrubar() {
        aplicacaoFalsa.stop(0);
    }

    @DynamicPropertySource
    static void apontarUpstream(DynamicPropertyRegistry r) {
        r.add("escudo.upstream", () -> "http://127.0.0.1:" + aplicacaoFalsa.getAddress().getPort());
    }

    /** Cada teste usa um IP próprio, para que bloqueios de um não banam o outro. */
    private static RequestPostProcessor ipNovo() {
        String ip = "203.0.113." + PROXIMO_IP.getAndIncrement();
        return req -> {
            req.setRemoteAddr(ip);
            return req;
        };
    }

    @Test
    void requisicaoLegitimaPassaEVoltaLimpa() throws Exception {
        mvc.perform(get("/produtos").param("busca", "teclado mecânico").with(ipNovo()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.caminho").value("/produtos"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andExpect(header().string("Content-Security-Policy", containsString("object-src 'none'")))
                .andExpect(header().doesNotExist("X-Powered-By"))
                .andExpect(header().doesNotExist("Server"));
    }

    @Test
    void sqlInjectionNaQueryEhBloqueada() throws Exception {
        mvc.perform(get("/produtos").queryParam("id", "1' OR '1'='1").with(ipNovo()))
                .andExpect(status().isForbidden())
                .andExpect(content().contentTypeCompatibleWith("application/problem+json"))
                .andExpect(jsonPath("$.incidente").isNumber())
                // A resposta não revela qual regra pegou o ataque.
                .andExpect(content().string(not(containsString("SQLI"))));
    }

    @Test
    void xssNoCorpoEhBloqueado() throws Exception {
        mvc.perform(post("/comentarios").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"texto\":\"<img src=x onerror=alert(1)>\"}").with(ipNovo()))
                .andExpect(status().isForbidden());
    }

    @Test
    void sourceMapNaoEhEntregue() throws Exception {
        mvc.perform(get("/assets/index-a1b2c3.js.map").with(ipNovo()))
                .andExpect(status().isNotFound());
    }

    @Test
    void erroDaAplicacaoEhMascarado() throws Exception {
        mvc.perform(get("/quebrado").with(ipNovo()))
                .andExpect(status().isInternalServerError())
                .andExpect(content().string(not(containsString("NullPointerException"))))
                .andExpect(jsonPath("$.incidente").isNumber());
    }

    @Test
    void ipEhBanidoDepoisDeVariosAtaques() throws Exception {
        RequestPostProcessor ip = ipNovo();
        for (int i = 0; i < 3; i++) {
            mvc.perform(get("/busca").queryParam("q", "<script>alert(" + i + ")</script>").with(ip))
                    .andExpect(status().isForbidden());
        }
        // Agora até uma requisição inocente é recusada.
        mvc.perform(get("/produtos").with(ip))
                .andExpect(status().isForbidden())
                .andExpect(header().exists("Retry-After"));
    }

    @Test
    void apiSemAssinaturaEhRecusada() throws Exception {
        mvc.perform(get("/api/protegido/produtos").with(ipNovo()))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void apiComCanalSeguroFuncionaEReplayEhRecusado() throws Exception {
        RequestPostProcessor ip = ipNovo();
        ClienteCanalDeTeste cliente = new ClienteCanalDeTeste();
        String resposta = mvc.perform(post("/__escudo/canal/handshake").header("User-Agent", UA).with(ip)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"chavePublica\":\"" + cliente.chavePublicaBase64() + "\"}"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        cliente.concluir(json.readValue(resposta, ServicoCanal.RespostaHandshake.class));

        String corpo = "{\"produto\":42}";
        ClienteCanalDeTeste.Assinada a = cliente.assinar("POST", "/api/protegido/pedidos", corpo, System.currentTimeMillis());
        MockHttpServletRequestBuilder pedido = post("/api/protegido/pedidos")
                .contentType(MediaType.APPLICATION_JSON).content(corpo)
                .header("User-Agent", UA)
                .header(ServicoCanal.CAB_SESSAO, a.sessao())
                .header(ServicoCanal.CAB_TEMPO, a.tempo())
                .header(ServicoCanal.CAB_NONCE, a.nonce())
                .header(ServicoCanal.CAB_ASSINATURA, a.assinatura())
                .with(ip);

        mvc.perform(pedido).andExpect(status().isOk()).andExpect(jsonPath("$.ok").value(true));
        mvc.perform(pedido).andExpect(status().isUnauthorized());
    }

    @Test
    void handshakeComChaveForjadaEhRecusado() throws Exception {
        mvc.perform(post("/__escudo/canal/handshake").with(ipNovo())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"chavePublica\":\"AAAA\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void painelAdminExigeToken() throws Exception {
        mvc.perform(get("/__escudo/admin/estatisticas").with(ipNovo()))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/__escudo/admin/estatisticas").header("X-Escudo-Admin", "token-de-teste").with(ipNovo()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.regrasWaf").isNumber());
        mvc.perform(get("/__escudo/admin/auditoria/verificar").header("X-Escudo-Admin", "token-de-teste").with(ipNovo()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.integra").value(true));
    }

    @Test
    void corpoGrandeDemaisEhRecusado() throws Exception {
        byte[] enorme = new byte[1_048_577];
        mvc.perform(post("/upload").contentType(MediaType.APPLICATION_OCTET_STREAM).content(enorme).with(ipNovo()))
                .andExpect(status().isPayloadTooLarge());
    }
}
