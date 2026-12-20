package br.com.raffadevs.escudo.waf;

import br.com.raffadevs.escudo.waf.Regra.Alvo;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;

/**
 * Aplica as regras sobre as partes da requisição e soma a pontuação de anomalia. Uma regra
 * só pontua uma vez por requisição, mesmo que apareça em vários parâmetros.
 */
@Component
public class MotorWaf {

    /** Textos gigantes são cortados para que um regex não vire vetor de ReDoS. */
    static final int MAX_CARACTERES_POR_VALOR = 16_384;

    private final List<Regra> regras;

    public MotorWaf() {
        this(CatalogoRegras.padrao());
    }

    public MotorWaf(List<Regra> regras) {
        this.regras = List.copyOf(regras);
    }

    public ResultadoAnalise analisar(Map<Alvo, List<String>> partes) {
        List<Ocorrencia> ocorrencias = new ArrayList<>();
        Set<String> regrasDisparadas = new HashSet<>();
        int pontuacao = 0;

        for (Map.Entry<Alvo, List<String>> parte : partes.entrySet()) {
            for (String bruto : parte.getValue()) {
                if (bruto == null || bruto.isEmpty()) {
                    continue;
                }
                String texto = Normalizador.normalizar(cortar(bruto));
                for (Regra regra : regras) {
                    if (!regra.alvos().contains(parte.getKey()) || regrasDisparadas.contains(regra.id())) {
                        continue;
                    }
                    Matcher m = regra.padrao().matcher(texto);
                    if (m.find()) {
                        regrasDisparadas.add(regra.id());
                        pontuacao += regra.pontos();
                        ocorrencias.add(new Ocorrencia(regra.id(), regra.categoria(), regra.descricao(),
                                parte.getKey(), trecho(texto, m.start(), m.end())));
                    }
                }
            }
        }
        return new ResultadoAnalise(pontuacao, List.copyOf(ocorrencias));
    }

    public int quantidadeRegras() {
        return regras.size();
    }

    private static String cortar(String valor) {
        return valor.length() > MAX_CARACTERES_POR_VALOR ? valor.substring(0, MAX_CARACTERES_POR_VALOR) : valor;
    }

    private static String trecho(String texto, int inicio, int fim) {
        int de = Math.max(0, inicio - 10);
        int ate = Math.min(texto.length(), Math.max(fim, inicio + 1) + 10);
        String t = texto.substring(de, ate);
        return t.length() > 80 ? t.substring(0, 80) : t;
    }

    public record Ocorrencia(String regraId, Regra.Categoria categoria, String descricao, Alvo alvo, String trecho) {
    }

    public record ResultadoAnalise(int pontuacao, List<Ocorrencia> ocorrencias) {
        public boolean ultrapassou(int limiar) {
            return pontuacao >= limiar;
        }
    }
}
