package br.com.raffadevs.escudo.admin;

import br.com.raffadevs.escudo.auditoria.CadeiaAuditoria;
import br.com.raffadevs.escudo.auditoria.EventoSeguranca;
import br.com.raffadevs.escudo.auditoria.TipoEvento;
import br.com.raffadevs.escudo.canal.Cripto;
import br.com.raffadevs.escudo.canal.ServicoCanal;
import br.com.raffadevs.escudo.comum.RespostaBloqueio;
import br.com.raffadevs.escudo.comum.RotasInternas;
import br.com.raffadevs.escudo.config.EscudoProperties;
import br.com.raffadevs.escudo.limite.LimitadorTaxa;
import br.com.raffadevs.escudo.reputacao.ReputacaoIp;
import br.com.raffadevs.escudo.waf.MotorWaf;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Painel administrativo do escudo. Protegido por token no cabeçalho X-Escudo-Admin; sem
 * token configurado o painel não existe (404), para não oferecer superfície de ataque.
 */
@RestController
@RequestMapping(RotasInternas.ADMIN)
public class AdminController {

    private final EscudoProperties props;
    private final CadeiaAuditoria auditoria;
    private final ReputacaoIp reputacao;
    private final LimitadorTaxa limitador;
    private final ServicoCanal canal;
    private final MotorWaf waf;
    private final RespostaBloqueio bloqueio;

    public AdminController(EscudoProperties props, CadeiaAuditoria auditoria, ReputacaoIp reputacao,
                           LimitadorTaxa limitador, ServicoCanal canal, MotorWaf waf, RespostaBloqueio bloqueio) {
        this.props = props;
        this.auditoria = auditoria;
        this.reputacao = reputacao;
        this.limitador = limitador;
        this.canal = canal;
        this.waf = waf;
        this.bloqueio = bloqueio;
    }

    @GetMapping("/eventos")
    public List<EventoSeguranca> eventos(@RequestParam(defaultValue = "100") int limite,
                                         HttpServletRequest req, HttpServletResponse resp) throws IOException {
        if (!autorizado(req, resp)) {
            return null;
        }
        return auditoria.recentes(Math.min(Math.max(limite, 1), 1000));
    }

    @GetMapping("/auditoria/verificar")
    public CadeiaAuditoria.ResultadoVerificacao verificar(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        if (!autorizado(req, resp)) {
            return null;
        }
        return auditoria.verificar();
    }

    @GetMapping("/estatisticas")
    public Map<String, Object> estatisticas(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        if (!autorizado(req, resp)) {
            return null;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        Map<TipoEvento, Long> contadores = auditoria.contadores();
        m.put("eventosPorTipo", contadores);
        m.put("ipsBanidos", reputacao.totalBanidos());
        m.put("sessoesCanalAtivas", canal.sessoesAtivas());
        m.put("regrasWaf", waf.quantidadeRegras());
        m.put("modoWaf", props.getWaf().getModo());
        m.put("upstream", props.getUpstream().toString());
        return m;
    }

    /** Usado pelo harness entre uma bateria de ataques e outra. */
    @PostMapping("/reiniciar-contadores")
    public Map<String, String> reiniciar(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        if (!autorizado(req, resp)) {
            return null;
        }
        reputacao.limpar();
        limitador.limpar();
        bloqueio.registrar(req, TipoEvento.ADMIN_ACAO, "reputacao e limites reiniciados");
        return Map.of("status", "ok");
    }

    private boolean autorizado(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String configurado = props.getAdmin().getToken();
        if (configurado == null || configurado.isBlank()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        String recebido = req.getHeader("X-Escudo-Admin");
        boolean ok = recebido != null && Cripto.iguais(
                Cripto.sha256(configurado), Cripto.sha256(recebido.getBytes(StandardCharsets.UTF_8)));
        if (!ok) {
            bloqueio.bloquear(req, resp, HttpServletResponse.SC_UNAUTHORIZED, "Não autorizado",
                    TipoEvento.ADMIN_ACESSO_NEGADO, recebido == null ? "sem token" : "token incorreto");
        }
        return ok;
    }
}
