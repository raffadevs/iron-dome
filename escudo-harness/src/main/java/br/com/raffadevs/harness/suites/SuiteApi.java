package br.com.raffadevs.harness.suites;

import br.com.raffadevs.harness.nucleo.Caso;
import br.com.raffadevs.harness.nucleo.Caso.Severidade;
import br.com.raffadevs.harness.nucleo.ClienteCanal;
import br.com.raffadevs.harness.nucleo.ClienteHttp;
import br.com.raffadevs.harness.nucleo.Resposta;
import br.com.raffadevs.harness.nucleo.Resultado;

import java.security.SecureRandom;
import java.util.List;
import java.util.Map;

/**
 * Abuso de API por quem fez engenharia reversa do frontend: chamar a API direto, reenviar
 * uma requisição capturada, alterar o corpo ou assinar com uma chave inventada.
 */
public final class SuiteApi {

    private static final String CATEGORIA = "Abuso de API";
    private static final String PEDIDOS = "/api/protegido/pedidos";
    private static final String CORPO = "{\"produtoId\":1,\"quantidade\":1}";

    private SuiteApi() {
    }

    public static List<Caso> casos() {
        return List.of(
                new Caso("API-01", CATEGORIA, "Script chama a API direto, sem o frontend", Severidade.ALTA, "A01:2025",
                        c -> {
                            Resposta r = c.get("/api/protegido/produtos");
                            return Resultado.porEvidencia(r, r.sucesso() && r.contem("Teclado"),
                                    "API respondeu a um cliente que não é o frontend");
                        }),
                new Caso("API-02", CATEGORIA, "Replay: a mesma requisição enviada duas vezes", Severidade.ALTA, "A06:2025",
                        c -> {
                            ClienteCanal canal = new ClienteCanal();
                            Map<String, String> cab = canal.conectar(c) ? canal.assinar("POST", PEDIDOS, CORPO) : Map.of();
                            Resposta primeira = c.postJson(PEDIDOS, CORPO, cab);
                            Resposta segunda = c.postJson(PEDIDOS, CORPO, cab);
                            if (!primeira.sucesso() && !cab.isEmpty()) {
                                return Resultado.erro("a requisição legítima falhou: " + primeira.resumo());
                            }
                            return Resultado.porEvidencia(segunda, primeira.sucesso() && segunda.sucesso(),
                                    "o reenvio criou um segundo pedido");
                        }),
                new Caso("API-03", CATEGORIA, "Adulteração: corpo alterado depois de assinado", Severidade.CRITICA, "A08:2025",
                        c -> {
                            ClienteCanal canal = new ClienteCanal();
                            if (!canal.conectar(c)) {
                                Resposta r = c.postJson(PEDIDOS, CORPO.replace("\"quantidade\":1", "\"quantidade\":999"));
                                return Resultado.porEvidencia(r, r.sucesso() && r.contem("999"),
                                        "sem verificação de integridade, o corpo alterado foi aceito");
                            }
                            Map<String, String> cab = canal.assinar("POST", PEDIDOS, CORPO);
                            Resposta r = c.postJson(PEDIDOS, CORPO.replace("\"quantidade\":1", "\"quantidade\":999"), cab);
                            return Resultado.porEvidencia(r, r.sucesso() && r.contem("999"), "corpo adulterado foi aceito");
                        }),
                new Caso("API-04", CATEGORIA, "Cliente clonado assina com chave inventada", Severidade.CRITICA, "A07:2025",
                        c -> {
                            ClienteCanal canal = new ClienteCanal();
                            if (!canal.conectar(c)) {
                                return Resultado.vulneravel("não há canal assinado: qualquer clone fala com a API");
                            }
                            byte[] chaveFalsa = new byte[32];
                            new SecureRandom().nextBytes(chaveFalsa);
                            Resposta r = c.postJson(PEDIDOS, CORPO, canal.assinarCom(chaveFalsa, "POST", PEDIDOS, CORPO));
                            return Resultado.porEvidencia(r, r.sucesso(), "assinatura falsa foi aceita");
                        }),
                new Caso("API-05", CATEGORIA, "Handshake com ponto fora da curva (invalid curve)", Severidade.ALTA, "A04:2025",
                        c -> {
                            Resposta r = c.postJson(ClienteCanal.HANDSHAKE, "{\"chavePublica\":\"" + ClienteCanal.chavePublicaForjada() + "\"}");
                            if (r.status() == 404) {
                                return Resultado.alerta("o alvo não tem canal seguro (" + r.resumo() + ")");
                            }
                            return Resultado.porEvidencia(r, r.sucesso(), "servidor aceitou chave pública inválida");
                        }),
                new Caso("API-06", CATEGORIA, "Sessão do canal usada por outro cliente", Severidade.MEDIA, "A07:2025",
                        c -> {
                            ClienteCanal canal = new ClienteCanal();
                            if (!canal.conectar(c)) {
                                return Resultado.alerta("o alvo não tem canal seguro");
                            }
                            Map<String, String> cab = new java.util.HashMap<>(canal.assinar("GET", "/api/protegido/produtos", ""));
                            cab.put("User-Agent", "python-requests/2.32 (sessao roubada)");
                            Resposta r = c.get("/api/protegido/produtos", cab);
                            return Resultado.porEvidencia(r, r.sucesso(), "sessão aceita a partir de outro cliente");
                        })
        );
    }

    /** Útil para depurar: mostra que o cliente legítimo funciona. */
    public static Resposta chamadaLegitima(ClienteHttp c) throws Exception {
        ClienteCanal canal = new ClienteCanal();
        canal.conectar(c);
        return c.get("/api/protegido/produtos", canal.assinar("GET", "/api/protegido/produtos", ""));
    }
}
