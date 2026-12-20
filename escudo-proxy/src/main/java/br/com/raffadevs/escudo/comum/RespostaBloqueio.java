package br.com.raffadevs.escudo.comum;

import br.com.raffadevs.escudo.auditoria.CadeiaAuditoria;
import br.com.raffadevs.escudo.auditoria.EventoSeguranca;
import br.com.raffadevs.escudo.auditoria.TipoEvento;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Registra o evento na auditoria e responde no formato RFC 9457, sucessora da RFC 7807 (application/problem+json).
 * A resposta traz só um número de incidente, nunca qual regra disparou: o atacante não
 * aprende o que precisa mudar no payload, e o suporte acha o evento pelo número.
 */
@Component
public class RespostaBloqueio {

    private final CadeiaAuditoria auditoria;
    private final ClienteIp clienteIp;
    private final ObjectMapper json;

    public RespostaBloqueio(CadeiaAuditoria auditoria, ClienteIp clienteIp, ObjectMapper json) {
        this.auditoria = auditoria;
        this.clienteIp = clienteIp;
        this.json = json;
    }

    public EventoSeguranca registrar(HttpServletRequest req, TipoEvento tipo, String detalhe) {
        return auditoria.registrar(tipo, clienteIp.de(req), req.getMethod(), req.getRequestURI(), detalhe);
    }

    public void bloquear(HttpServletRequest req, HttpServletResponse resp, int status, String titulo,
                         TipoEvento tipo, String detalheInterno) throws IOException {
        EventoSeguranca evento = registrar(req, tipo, detalheInterno);
        escrever(resp, status, titulo, evento.sequencia());
    }

    public void escrever(HttpServletResponse resp, int status, String titulo, long incidente) throws IOException {
        Map<String, Object> corpo = new LinkedHashMap<>();
        corpo.put("type", "about:blank");
        corpo.put("title", titulo);
        corpo.put("status", status);
        corpo.put("incidente", incidente);
        resp.resetBuffer();
        resp.setStatus(status);
        resp.setContentType("application/problem+json;charset=UTF-8");
        resp.setHeader("Cache-Control", "no-store");
        json.writeValue(resp.getOutputStream(), corpo);
    }
}
