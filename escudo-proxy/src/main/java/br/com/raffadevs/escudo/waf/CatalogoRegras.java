package br.com.raffadevs.escudo.waf;

import br.com.raffadevs.escudo.waf.Regra.Alvo;
import br.com.raffadevs.escudo.waf.Regra.Categoria;

import java.util.List;

import static br.com.raffadevs.escudo.waf.Regra.ALTO;
import static br.com.raffadevs.escudo.waf.Regra.CRITICO;
import static br.com.raffadevs.escudo.waf.Regra.MEDIO;

/**
 * Regras padrão. Todas trabalham sobre o texto já normalizado (minúsculo, decodificado,
 * sem comentários SQL). Os testes em {@code MotorWafTest} trazem payloads reais e também
 * textos legítimos que não podem ser bloqueados.
 */
public final class CatalogoRegras {

    private CatalogoRegras() {
    }

    /** "abc" vira "a\s*b\s*c". */
    private static String espacado(String palavra) {
        return String.join("\\s*", palavra.split(""));
    }

    public static List<Regra> padrao() {
        return List.of(
                // --- SQL injection ---
                Regra.de("SQLI-001", Categoria.SQL_INJECTION, "UNION SELECT",
                        "\\bunion\\b(\\s+all|\\s+distinct)?\\s*\\(?\\s*select\\b", CRITICO),
                Regra.de("SQLI-002", Categoria.SQL_INJECTION, "Tautologia após aspas (' or '1'='1)",
                        "['\"`]\\s*\\)?\\s*(or|and|\\|\\||&&)\\s*\\(?\\s*['\"`]?[\\w-]*['\"`]?\\s*(=|<>|!=|>|<|\\blike\\b)\\s*['\"`]?[\\w-]*", CRITICO),
                Regra.de("SQLI-003", Categoria.SQL_INJECTION, "Tautologia numérica (or 1=1)",
                        "\\b(or|and)\\s+(\\d+)\\s*=\\s*\\2\\b", MEDIO),
                Regra.de("SQLI-004", Categoria.SQL_INJECTION, "Consulta empilhada (; DROP ...)",
                        ";\\s*(drop|delete|insert|update|alter|create|truncate|exec|execute|shutdown)\\s", CRITICO),
                Regra.de("SQLI-005", Categoria.SQL_INJECTION, "Injeção cega por tempo",
                        "\\b(sleep|benchmark|pg_sleep)\\s*\\(|\\bwaitfor\\s+delay\\b", CRITICO),
                Regra.de("SQLI-006", Categoria.SQL_INJECTION, "Fecha aspas e comenta o resto",
                        "['\"`]\\s*\\)?\\s*(--|#)(\\s|$)", CRITICO),
                Regra.de("SQLI-007", Categoria.SQL_INJECTION, "Leitura do catálogo do banco",
                        "\\b(information_schema|sysobjects|syscolumns|pg_catalog|sqlite_master|mysql\\.user)\\b", CRITICO),
                Regra.de("SQLI-008", Categoria.SQL_INJECTION, "Funções de extração de erro",
                        "\\b(extractvalue|updatexml|load_file|into\\s+(out|dump)file)\\b", CRITICO),

                // --- XSS ---
                Regra.de("XSS-001", Categoria.XSS, "Tag <script>", "<\\s*/?\\s*script\\b", CRITICO),
                Regra.de("XSS-002", Categoria.XSS, "Handler de evento inline (onerror=...)",
                        "[\\s\"'/<]on(error|load|click|mouse\\w+|focus\\w*|blur|submit|toggle|animation\\w+|pointer\\w+|key\\w+|begin|end)\\s*=", CRITICO),
                // O navegador ignora tab e quebra de linha dentro do esquema: "jav&#x09;ascript:" funciona.
                Regra.de("XSS-003", Categoria.XSS, "URL javascript: / vbscript:",
                        "(" + espacado("javascript") + "|" + espacado("vbscript") + "|" + espacado("livescript") + ")\\s*:",
                        CRITICO),
                Regra.de("XSS-004", Categoria.XSS, "Tags que executam conteúdo",
                        "<\\s*(iframe|object|embed|svg|math|base|meta|link|form|details|video|audio|img|body)\\b", MEDIO),
                Regra.de("XSS-005", Categoria.XSS, "Acesso a sinks perigosos",
                        "\\b(document\\.(cookie|domain|write)|window\\.location|alert\\s*\\(|prompt\\s*\\(|confirm\\s*\\(|eval\\s*\\(|string\\.fromcharcode|settimeout\\s*\\(\\s*['\"])", MEDIO),
                Regra.de("XSS-006", Categoria.XSS, "data: URI com HTML/JS",
                        "data\\s*:\\s*(text/html|application/javascript|image/svg\\+xml)", ALTO),

                // --- Path traversal / LFI ---
                Regra.de("PATH-001", Categoria.PATH_TRAVERSAL, "Sequência ../", "(\\.\\.[/\\\\]){1,}", CRITICO),
                Regra.de("PATH-002", Categoria.PATH_TRAVERSAL, "Arquivos sensíveis do sistema",
                        "(/etc/(passwd|shadow|hosts)|/proc/self/|win\\.ini|boot\\.ini|web\\.config|\\.htaccess|\\.env\\b|\\.git/)", CRITICO),

                // --- Command injection ---
                Regra.de("CMD-001", Categoria.COMMAND_INJECTION, "Encadeamento de comando de shell",
                        "(;|&&|\\|\\||\\||`|\\n)\\s*(cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|zsh|powershell|cmd|ping|nslookup|python\\d?|perl|rm|chmod)\\b", CRITICO),
                Regra.de("CMD-002", Categoria.COMMAND_INJECTION, "Substituição de comando $(...)",
                        "\\$\\(\\s*[a-z]", CRITICO),
                Regra.de("CMD-003", Categoria.COMMAND_INJECTION, "Variável de ambiente do shell",
                        "\\$\\{?(ifs|path|home|shell)\\}?", MEDIO),

                // --- SSRF ---
                Regra.de("SSRF-001", Categoria.SSRF, "Endpoint de metadados de nuvem",
                        "(169\\.254\\.169\\.254|metadata\\.google\\.internal|100\\.100\\.100\\.200|fd00:ec2::254)", CRITICO),
                Regra.de("SSRF-002", Categoria.SSRF, "Esquemas de URL perigosos",
                        "\\b(file|gopher|dict|ldap|tftp|jar|netdoc)://", CRITICO),

                // --- JNDI (Log4Shell) / injeção de template ---
                Regra.de("JNDI-001", Categoria.JNDI_INJECTION, "Lookup JNDI (Log4Shell)",
                        "\\$\\{\\s*(jndi|\\$\\{.*?\\}|lower|upper|env|sys)\\s*:", CRITICO),

                // --- Ferramentas de varredura ---
                Regra.de("SCAN-001", Categoria.SCANNER, "User-Agent de scanner",
                        "\\b(sqlmap|nikto|nmap|masscan|acunetix|wpscan|dirbuster|gobuster|nuclei|zgrab|havij|w3af|arachni|openvas)\\b",
                        CRITICO, Alvo.USER_AGENT)
        );
    }
}
