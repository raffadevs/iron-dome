package br.com.raffadevs.escudo.waf;

import br.com.raffadevs.escudo.auditoria.TipoEvento;
import br.com.raffadevs.escudo.comum.RequisicaoEmCache;
import br.com.raffadevs.escudo.comum.RespostaBloqueio;
import br.com.raffadevs.escudo.config.EscudoProperties;
import br.com.raffadevs.escudo.waf.Regra.Alvo;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/** Passo 4: firewall de aplicação (WAF) sobre caminho, query, cabeçalhos e corpo. */
@Component
@Order(40)
public class FiltroWaf extends OncePerRequestFilter {

    private final MotorWaf motor;
    private final EscudoProperties.Waf config;
    private final RespostaBloqueio bloqueio;
    private final AntPathMatcher matcher = new AntPathMatcher();

    public FiltroWaf(MotorWaf motor, EscudoProperties props, RespostaBloqueio bloqueio) {
        this.motor = motor;
        this.config = props.getWaf();
        this.bloqueio = bloqueio;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest req) {
        return !config.isHabilitado()
                || config.getRotasIgnoradas().stream().anyMatch(p -> matcher.match(p, req.getRequestURI()));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse resp, FilterChain chain)
            throws ServletException, IOException {
        MotorWaf.ResultadoAnalise resultado = motor.analisar(extrairPartes(req));
        if (resultado.ultrapassou(config.getLimiar())) {
            String detalhe = "pontuacao=" + resultado.pontuacao() + " regras=" + resultado.ocorrencias().stream()
                    .map(o -> o.regraId() + "@" + o.alvo()).collect(Collectors.joining(","));
            if (config.getModo() == EscudoProperties.ModoWaf.BLOQUEAR) {
                bloqueio.bloquear(req, resp, HttpServletResponse.SC_FORBIDDEN, "Requisição bloqueada",
                        TipoEvento.WAF_BLOQUEIO, detalhe);
                return;
            }
            bloqueio.registrar(req, TipoEvento.WAF_ALERTA, detalhe);
        }
        chain.doFilter(req, resp);
    }

    Map<Alvo, List<String>> extrairPartes(HttpServletRequest req) {
        Map<Alvo, List<String>> partes = new EnumMap<>(Alvo.class);
        partes.put(Alvo.CAMINHO, List.of(req.getRequestURI()));

        List<String> query = new ArrayList<>();
        String qs = req.getQueryString();
        if (qs != null) {
            for (String par : qs.split("&")) {
                int i = par.indexOf('=');
                query.add(i < 0 ? par : par.substring(0, i));
                if (i >= 0) {
                    query.add(par.substring(i + 1));
                }
            }
        }
        partes.put(Alvo.QUERY, query);

        List<String> cabecalhos = new ArrayList<>();
        adicionar(cabecalhos, req.getHeader("Referer"));
        adicionar(cabecalhos, req.getHeader("Origin"));
        adicionar(cabecalhos, req.getHeader("User-Agent"));
        adicionar(cabecalhos, req.getHeader("X-Forwarded-Host"));
        // Cookies são analisados um a um: o separador "; " não pode parecer encadeamento de shell.
        String cookie = req.getHeader("Cookie");
        if (cookie != null) {
            for (String c : cookie.split(";")) {
                int i = c.indexOf('=');
                adicionar(cabecalhos, i < 0 ? c.trim() : c.substring(i + 1).trim());
            }
        }
        partes.put(Alvo.CABECALHO, cabecalhos);
        partes.put(Alvo.USER_AGENT, req.getHeader("User-Agent") == null ? List.of() : List.of(req.getHeader("User-Agent")));

        String tipo = req.getContentType() == null ? "" : req.getContentType().toLowerCase();
        boolean binario = tipo.startsWith("multipart/") || tipo.startsWith("application/octet-stream")
                || tipo.startsWith("image/") || tipo.startsWith("video/") || tipo.startsWith("audio/");
        if (!binario) {
            RequisicaoEmCache cache = RequisicaoEmCache.de(req);
            if (cache.getCorpo().length > 0) {
                partes.put(Alvo.CORPO, List.of(cache.getCorpoComoTexto()));
            }
        }
        return partes;
    }

    private static void adicionar(List<String> lista, String valor) {
        if (valor != null && !valor.isBlank()) {
            lista.add(valor);
        }
    }
}
