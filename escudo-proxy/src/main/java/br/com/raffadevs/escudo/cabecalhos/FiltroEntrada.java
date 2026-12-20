package br.com.raffadevs.escudo.cabecalhos;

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
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Passo 1 da cadeia: aplica os cabeçalhos de segurança (inclusive nas respostas de
 * bloqueio), barra source maps e lê o corpo uma vez, com limite de tamanho.
 */
@Component
@Order(10)
public class FiltroEntrada extends OncePerRequestFilter {

    private final EscudoProperties props;
    private final CabecalhosSeguranca cabecalhos;
    private final RespostaBloqueio bloqueio;

    public FiltroEntrada(EscudoProperties props, CabecalhosSeguranca cabecalhos, RespostaBloqueio bloqueio) {
        this.props = props;
        this.cabecalhos = cabecalhos;
        this.bloqueio = bloqueio;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse resp, FilterChain chain)
            throws ServletException, IOException {
        cabecalhos.aplicar(resp);

        // Source map entrega o código-fonte original, com nomes e comentários: é o primeiro
        // arquivo que quem faz engenharia reversa procura.
        if (props.getRespostas().isBloquearSourceMaps() && req.getRequestURI().toLowerCase().endsWith(".map")) {
            bloqueio.bloquear(req, resp, HttpServletResponse.SC_NOT_FOUND, "Não encontrado",
                    TipoEvento.SOURCE_MAP_BLOQUEADO, req.getRequestURI());
            return;
        }

        long declarado = req.getContentLengthLong();
        if (declarado > props.getCorpoMaxBytes()) {
            bloqueio.bloquear(req, resp, 413, "Corpo grande demais", TipoEvento.CORPO_GRANDE_DEMAIS,
                    "Content-Length=" + declarado);
            return;
        }
        RequisicaoEmCache emCache;
        try {
            emCache = new RequisicaoEmCache(req, props.getCorpoMaxBytes());
        } catch (RequisicaoEmCache.CorpoGrandeDemaisException e) {
            bloqueio.bloquear(req, resp, 413, "Corpo grande demais", TipoEvento.CORPO_GRANDE_DEMAIS, e.getMessage());
            return;
        }
        chain.doFilter(emCache, resp);
    }
}
