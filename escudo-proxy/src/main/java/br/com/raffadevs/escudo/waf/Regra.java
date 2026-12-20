package br.com.raffadevs.escudo.waf;

import java.util.EnumSet;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Regra de detecção. Cada regra soma pontos; a requisição só é bloqueada quando a soma
 * passa do limiar (modelo de "anomaly scoring", o mesmo do OWASP Core Rule Set). Assim um
 * indício fraco isolado não bloqueia um usuário legítimo, mas vários juntos sim.
 */
public record Regra(String id, Categoria categoria, String descricao, Pattern padrao, int pontos, Set<Alvo> alvos) {

    public static final int CRITICO = 5;
    public static final int ALTO = 4;
    public static final int MEDIO = 3;

    public enum Categoria { SQL_INJECTION, XSS, PATH_TRAVERSAL, COMMAND_INJECTION, SSRF, JNDI_INJECTION, SCANNER }

    public enum Alvo { CAMINHO, QUERY, CABECALHO, USER_AGENT, CORPO }

    static Regra de(String id, Categoria categoria, String descricao, String regex, int pontos, Alvo... alvos) {
        Set<Alvo> conjunto = alvos.length == 0
                ? EnumSet.of(Alvo.CAMINHO, Alvo.QUERY, Alvo.CABECALHO, Alvo.CORPO)
                : EnumSet.of(alvos[0], alvos);
        return new Regra(id, categoria, descricao, Pattern.compile(regex, Pattern.DOTALL), pontos, conjunto);
    }
}
