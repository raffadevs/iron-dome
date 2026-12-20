package br.com.raffadevs.escudo.cabecalhos;

import br.com.raffadevs.escudo.config.EscudoProperties;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;

import java.util.Set;
import java.util.TreeSet;

/**
 * Cabeçalhos que mandam o navegador se defender: CSP contra XSS, HSTS contra downgrade para
 * HTTP, frame-ancestors/X-Frame-Options contra clickjacking, nosniff contra MIME sniffing,
 * COOP/CORP contra vazamento entre origens. O escudo é a fonte da verdade desses cabeçalhos:
 * os valores vindos da aplicação protegida são descartados.
 */
@Component
public class CabecalhosSeguranca {

    public static final Set<String> GERENCIADOS = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);

    static {
        GERENCIADOS.addAll(Set.of(
                "Content-Security-Policy", "Strict-Transport-Security", "X-Content-Type-Options",
                "X-Frame-Options", "Referrer-Policy", "Permissions-Policy",
                "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy", "X-XSS-Protection"));
    }

    private final EscudoProperties.Cabecalhos config;

    public CabecalhosSeguranca(EscudoProperties props) {
        this.config = props.getCabecalhos();
    }

    public void aplicar(HttpServletResponse resp) {
        resp.setHeader("Content-Security-Policy", config.getCsp());
        resp.setHeader("Strict-Transport-Security",
                "max-age=" + config.getHstsMaxAge().toSeconds() + "; includeSubDomains");
        resp.setHeader("X-Content-Type-Options", "nosniff");
        resp.setHeader("X-Frame-Options", "DENY");
        resp.setHeader("Referrer-Policy", "no-referrer");
        resp.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
        resp.setHeader("Cross-Origin-Opener-Policy", "same-origin");
        resp.setHeader("Cross-Origin-Resource-Policy", "same-origin");
        // O filtro XSS antigo dos navegadores causava mais problemas que resolvia; a CSP o substitui.
        resp.setHeader("X-XSS-Protection", "0");
    }
}
