package br.com.raffadevs.escudo.canal;

import br.com.raffadevs.escudo.auditoria.TipoEvento;
import br.com.raffadevs.escudo.comum.RespostaBloqueio;
import br.com.raffadevs.escudo.comum.RotasInternas;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;

@RestController
public class CanalController {

    private final ServicoCanal canal;
    private final RespostaBloqueio bloqueio;

    public CanalController(ServicoCanal canal, RespostaBloqueio bloqueio) {
        this.canal = canal;
        this.bloqueio = bloqueio;
    }

    @PostMapping(RotasInternas.HANDSHAKE)
    public ResponseEntity<ServicoCanal.RespostaHandshake> handshake(@RequestBody(required = false) PedidoHandshake pedido,
                                                                    HttpServletRequest req,
                                                                    HttpServletResponse resp) throws IOException {
        try {
            ServicoCanal.RespostaHandshake r = canal.handshake(pedido == null ? null : pedido.chavePublica(),
                    req.getHeader("User-Agent"));
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(r);
        } catch (IllegalArgumentException e) {
            bloqueio.bloquear(req, resp, HttpServletResponse.SC_BAD_REQUEST, "Handshake inválido",
                    TipoEvento.HANDSHAKE_INVALIDO, e.getMessage());
            return null;
        } catch (IllegalStateException e) {
            bloqueio.escrever(resp, HttpServletResponse.SC_SERVICE_UNAVAILABLE, "Tente novamente em instantes", 0);
            return null;
        }
    }

    public record PedidoHandshake(String chavePublica) {
    }
}
