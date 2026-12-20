package br.com.raffadevs.escudo.canal;

import br.com.raffadevs.escudo.auditoria.TipoEvento;
import br.com.raffadevs.escudo.comum.RequisicaoEmCache;
import br.com.raffadevs.escudo.comum.RespostaBloqueio;
import br.com.raffadevs.escudo.config.EscudoProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/** Passo 5: nas rotas protegidas, só passa requisição assinada pelo canal seguro. */
@Component
@Order(50)
public class FiltroAssinatura extends OncePerRequestFilter {

    private final ServicoCanal canal;
    private final EscudoProperties.Canal config;
    private final RespostaBloqueio bloqueio;
    private final AntPathMatcher matcher = new AntPathMatcher();

    public FiltroAssinatura(ServicoCanal canal, EscudoProperties props, RespostaBloqueio bloqueio) {
        this.canal = canal;
        this.config = props.getCanal();
        this.bloqueio = bloqueio;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest req) {
        return config.getRotasProtegidas().stream().noneMatch(p -> matcher.match(p, req.getRequestURI()));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse resp, FilterChain chain)
            throws ServletException, IOException {
        String caminho = req.getRequestURI() + (req.getQueryString() == null ? "" : "?" + req.getQueryString());
        ServicoCanal.Resultado r = canal.validar(req.getMethod(), caminho, RequisicaoEmCache.de(req).getCorpo(),
                req.getHeader(ServicoCanal.CAB_SESSAO), req.getHeader(ServicoCanal.CAB_TEMPO),
                req.getHeader(ServicoCanal.CAB_NONCE), req.getHeader(ServicoCanal.CAB_ASSINATURA),
                req.getHeader("User-Agent"));
        if (r == ServicoCanal.Resultado.OK) {
            chain.doFilter(req, resp);
            return;
        }
        TipoEvento tipo = switch (r) {
            case REPLAY -> TipoEvento.REPLAY_DETECTADO;
            case SESSAO_DESCONHECIDA, SESSAO_EXPIRADA -> TipoEvento.SESSAO_INVALIDA;
            default -> TipoEvento.ASSINATURA_INVALIDA;
        };
        // O cliente legítimo precisa saber se deve refazer o handshake; o motivo exato fica só na auditoria.
        if (r == ServicoCanal.Resultado.SESSAO_EXPIRADA || r == ServicoCanal.Resultado.SESSAO_DESCONHECIDA) {
            resp.setHeader("X-Escudo-Renovar-Sessao", "1");
        }
        bloqueio.bloquear(req, resp, HttpServletResponse.SC_UNAUTHORIZED, "Requisição não autenticada", tipo, r.name());
    }
}
