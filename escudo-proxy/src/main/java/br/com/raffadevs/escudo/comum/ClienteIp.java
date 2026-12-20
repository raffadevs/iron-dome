package br.com.raffadevs.escudo.comum;

import br.com.raffadevs.escudo.config.EscudoProperties;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Component;

/**
 * Descobre o IP real do cliente. Só confia em X-Forwarded-For quando configurado,
 * porque esse cabeçalho é trivial de falsificar.
 */
@Component
public class ClienteIp {

    private final EscudoProperties props;

    public ClienteIp(EscudoProperties props) {
        this.props = props;
    }

    public String de(HttpServletRequest request) {
        if (props.isConfiarXForwardedFor()) {
            String xff = request.getHeader("X-Forwarded-For");
            if (xff != null && !xff.isBlank()) {
                // O primeiro endereço da lista é o cliente original.
                return xff.split(",")[0].trim();
            }
        }
        return request.getRemoteAddr();
    }
}
