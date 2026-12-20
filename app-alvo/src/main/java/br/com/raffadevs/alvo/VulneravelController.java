package br.com.raffadevs.alvo;

import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Cada endpoint aqui tem uma falha clássica do OWASP Top 10. Os comentários "VULNERÁVEL"
 * mostram o erro e o jeito certo de fazer.
 */
@RestController
public class VulneravelController {

    private final JdbcTemplate jdbc;
    private final AtomicLong pedidos = new AtomicLong();

    public VulneravelController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /**
     * VULNERÁVEL a SQL injection: concatena a entrada na consulta.
     * Correto: jdbc.queryForList("... WHERE nome LIKE ?", "%" + busca + "%").
     */
    @GetMapping("/produtos")
    public List<Map<String, Object>> produtos(@RequestParam(defaultValue = "") String busca,
                                              HttpServletResponse resp) {
        resp.setHeader("X-Powered-By", "Spring Boot 3.3.5 / Java 17");
        return jdbc.queryForList("SELECT id, nome, preco FROM produto WHERE ativo = TRUE AND nome LIKE '%" + busca + "%'");
    }

    /**
     * VULNERÁVEL a XSS refletido: devolve a entrada dentro do HTML sem escapar.
     * Correto: HtmlUtils.htmlEscape(nome), ou um template que escape por padrão.
     */
    @GetMapping(value = "/saudacao", produces = MediaType.TEXT_HTML_VALUE)
    public String saudacao(@RequestParam(defaultValue = "visitante") String nome) {
        return "<html><body><h1>Olá, " + nome + "!</h1></body></html>";
    }

    /**
     * VULNERÁVEL a path traversal (SIMULADO: nenhum arquivo do disco é lido).
     * Correto: resolver o caminho, normalizar e conferir se continua dentro da pasta permitida.
     */
    @GetMapping("/arquivos")
    public String arquivo(@RequestParam String nome) {
        if (nome.contains("..") && nome.contains("passwd")) {
            return "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n";
        }
        return "conteúdo de " + nome;
    }

    /**
     * VULNERÁVEL a command injection (SIMULADO: nenhum comando é executado).
     * Correto: nunca passar entrada do usuário para um shell; usar ProcessBuilder com lista de argumentos e validação.
     */
    @GetMapping("/diagnostico/ping")
    public String ping(@RequestParam String host) {
        StringBuilder saida = new StringBuilder("PING " + host + ": 64 bytes, tempo=12ms\n");
        if (host.matches(".*[;&|`$].*\\b(id|whoami)\\b.*")) {
            saida.append("uid=0(root) gid=0(root) groups=0(root)\n");
        }
        return saida.toString();
    }

    /**
     * VULNERÁVEL a força bruta: sem limite de tentativas e com senha fraca.
     * Correto: limite por IP e por conta, atraso progressivo, MFA, hash com bcrypt/argon2.
     */
    @PostMapping("/login")
    public Map<String, Object> login(@RequestBody Map<String, String> credenciais, HttpServletResponse resp) {
        boolean ok = "admin".equals(credenciais.get("usuario")) && "123456".equals(credenciais.get("senha"));
        if (!ok) {
            resp.setStatus(401);
            return Map.of("erro", "credenciais inválidas");
        }
        return Map.of("token", "sessao-admin-falsa");
    }

    /** VULNERÁVEL a vazamento de informação: o erro sobe com stack trace (ver application.yml). */
    @GetMapping("/quebrado")
    public String quebrado() {
        String nulo = null;
        return nulo.trim();
    }

    // --- API "protegida": a aplicação confia em quem chamar. Atrás do escudo, só o frontend legítimo chega aqui.

    @GetMapping("/api/protegido/produtos")
    public List<Map<String, Object>> apiProdutos() {
        return jdbc.queryForList("SELECT id, nome, preco FROM produto WHERE ativo = TRUE ORDER BY id");
    }

    /** Sem idempotência: reenviar a mesma requisição cria outro pedido (ataque de replay). */
    @PostMapping("/api/protegido/pedidos")
    public Map<String, Object> criarPedido(@RequestBody Map<String, Object> pedido) {
        return Map.of("pedido", pedidos.incrementAndGet(), "recebido", pedido);
    }
}
