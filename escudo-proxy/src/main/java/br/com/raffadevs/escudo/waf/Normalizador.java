package br.com.raffadevs.escudo.waf;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Desfaz as técnicas de evasão mais comuns antes de aplicar as regras. Sem isso,
 * {@code %253Cscript%253E}, {@code &#x3c;script>} ou {@code UN/**&#47;ION} passariam direto.
 */
public final class Normalizador {

    private static final int MAX_DECODIFICACOES = 3;
    private static final Pattern ENTIDADE_HEX = Pattern.compile("&#x([0-9a-f]{1,6});?", Pattern.CASE_INSENSITIVE);
    private static final Pattern ENTIDADE_DEC = Pattern.compile("&#(\\d{1,7});?");
    private static final Pattern ESCAPE_UNICODE = Pattern.compile("\\\\u([0-9a-f]{4})", Pattern.CASE_INSENSITIVE);
    private static final Pattern COMENTARIO_SQL = Pattern.compile("/\\*.*?\\*/", Pattern.DOTALL);
    private static final Pattern ESPACOS = Pattern.compile("\\s+");

    private Normalizador() {
    }

    public static String normalizar(String entrada) {
        if (entrada == null || entrada.isEmpty()) {
            return "";
        }
        String atual = entrada;
        // Decodificação múltipla pega o "double encoding" (%25 3C -> %3C -> <).
        for (int i = 0; i < MAX_DECODIFICACOES; i++) {
            String decodificado = decodificarUrl(atual);
            decodificado = decodificarEntidades(decodificado);
            decodificado = decodificarEscapesUnicode(decodificado);
            if (decodificado.equals(atual)) {
                break;
            }
            atual = decodificado;
        }
        // NFKC transforma caracteres "de largura total" e similares nos equivalentes ASCII.
        atual = Normalizer.normalize(atual, Normalizer.Form.NFKC);
        atual = atual.replace('\u0000', ' ');
        atual = COMENTARIO_SQL.matcher(atual).replaceAll(" ");
        atual = ESPACOS.matcher(atual).replaceAll(" ");
        return atual.toLowerCase();
    }

    private static String decodificarUrl(String valor) {
        if (valor.indexOf('%') < 0 && valor.indexOf('+') < 0) {
            return valor;
        }
        try {
            return URLDecoder.decode(valor, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            // Sequência % inválida: decodifica só as partes válidas.
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < valor.length(); i++) {
                char c = valor.charAt(i);
                if (c == '%' && isHex(valor, i + 1) && isHex(valor, i + 2)) {
                    sb.append((char) Integer.parseInt(valor.substring(i + 1, i + 3), 16));
                    i += 2;
                } else {
                    sb.append(c);
                }
            }
            return sb.toString();
        }
    }

    private static boolean isHex(String s, int i) {
        return i < s.length() && Character.digit(s.charAt(i), 16) >= 0;
    }

    private static String decodificarEntidades(String valor) {
        if (valor.indexOf('&') < 0) {
            return valor;
        }
        String r = substituir(ENTIDADE_HEX, valor, 16);
        r = substituir(ENTIDADE_DEC, r, 10);
        return r.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"")
                .replace("&apos;", "'").replace("&colon;", ":").replace("&lpar;", "(")
                .replace("&rpar;", ")").replace("&sol;", "/").replace("&amp;", "&");
    }

    private static String decodificarEscapesUnicode(String valor) {
        if (valor.indexOf('\\') < 0) {
            return valor;
        }
        return substituir(ESCAPE_UNICODE, valor, 16);
    }

    private static String substituir(Pattern padrao, String valor, int base) {
        Matcher m = padrao.matcher(valor);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            int codigo;
            try {
                codigo = Integer.parseInt(m.group(1), base);
            } catch (NumberFormatException e) {
                codigo = -1;
            }
            String troca = Character.isValidCodePoint(codigo) ? new String(Character.toChars(codigo)) : m.group();
            m.appendReplacement(sb, Matcher.quoteReplacement(troca));
        }
        m.appendTail(sb);
        return sb.toString();
    }
}
