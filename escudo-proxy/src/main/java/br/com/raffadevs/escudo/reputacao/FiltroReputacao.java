package br.com.raffadevs.escudo.reputacao;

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
import java.time.Duration;
import java.util.Optional;

/** Passo 2: IP banido não chega a ser analisado, o que também poupa CPU durante um ataque. */
@Component
@Order(20)
public class FiltroReputacao extends OncePerRequestFilter {

    private final ReputacaoIp reputacao;
    private final ClienteIp clienteIp;
    private final RespostaBloqueio bloqueio;

    public FiltroReputacao(ReputacaoIp reputacao, ClienteIp clienteIp, RespostaBloqueio bloqueio) {
        this.reputacao = reputacao;
        this.clienteIp = clienteIp;
        this.bloqueio = bloqueio;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse resp, FilterChain chain)
            throws ServletException, IOException {
        Optional<Duration> restante = reputacao.banimentoRestante(clienteIp.de(req));
        if (restante.isPresent()) {
            resp.setHeader("Retry-After", Long.toString(Math.max(1, restante.get().toSeconds())));
            // Sem novo evento por requisição: um IP banido martelando não pode inundar a auditoria.
            bloqueio.escrever(resp, HttpServletResponse.SC_FORBIDDEN, "Acesso temporariamente bloqueado", 0);
            return;
        }
        chain.doFilter(req, resp);
    }
}
