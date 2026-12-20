package br.com.raffadevs.escudo.limite;

import br.com.raffadevs.escudo.auditoria.TipoEvento;
import br.com.raffadevs.escudo.comum.ClienteIp;
import br.com.raffadevs.escudo.comum.RespostaBloqueio;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/** Passo 3: limite de taxa por IP e por rota sensível. */
@Component
@Order(30)
public class FiltroLimiteTaxa extends OncePerRequestFilter {

    private final LimitadorTaxa limitador;
    private final ClienteIp clienteIp;
    private final RespostaBloqueio bloqueio;

    public FiltroLimiteTaxa(LimitadorTaxa limitador, ClienteIp clienteIp, RespostaBloqueio bloqueio) {
        this.limitador = limitador;
        this.clienteIp = clienteIp;
        this.bloqueio = bloqueio;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse resp, FilterChain chain)
            throws ServletException, IOException {
        LimitadorTaxa.Decisao decisao = limitador.verificar(clienteIp.de(req), req.getRequestURI());
        if (!decisao.permitida()) {
            resp.setHeader("Retry-After", Long.toString(decisao.segundosParaTentarDeNovo()));
            bloqueio.bloquear(req, resp, 429, "Muitas requisições", TipoEvento.LIMITE_EXCEDIDO,
                    "regra=" + decisao.regra());
            return;
        }
        if (decisao.restantes() != Long.MAX_VALUE) {
            resp.setHeader("X-RateLimit-Remaining", Long.toString(decisao.restantes()));
        }
        chain.doFilter(req, resp);
    }
}
