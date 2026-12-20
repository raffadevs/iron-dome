package br.com.raffadevs.escudo.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * Todas as configurações do escudo, no prefixo {@code escudo.*} do application.yml.
 */
@Validated
@ConfigurationProperties(prefix = "escudo")
public class EscudoProperties {

    /** Endereço da aplicação protegida, para onde as requisições aprovadas são encaminhadas. */
    private URI upstream = URI.create("http://localhost:8081");

    /**
     * Só ative quando o escudo estiver atrás de um balanceador confiável. Caso contrário,
     * um atacante falsifica o cabeçalho X-Forwarded-For e escapa do limite de taxa.
     */
    private boolean confiarXForwardedFor = false;

    /** Tamanho máximo do corpo aceito. Corpos maiores recebem 413 antes de qualquer análise. */
    private int corpoMaxBytes = 1_048_576;

    private Waf waf = new Waf();
    private Limite limite = new Limite();
    private Reputacao reputacao = new Reputacao();
    private Canal canal = new Canal();
    private Admin admin = new Admin();
    private Respostas respostas = new Respostas();
    private Cabecalhos cabecalhos = new Cabecalhos();

    public enum ModoWaf { BLOQUEAR, MONITORAR }

    public static class Waf {
        private boolean habilitado = true;
        /** Pontuação de anomalia a partir da qual a requisição é bloqueada. */
        private int limiar = 5;
        private ModoWaf modo = ModoWaf.BLOQUEAR;
        /** Rotas que o WAF não inspeciona (ex.: upload de binários). */
        private List<String> rotasIgnoradas = new ArrayList<>();

        public boolean isHabilitado() { return habilitado; }
        public void setHabilitado(boolean habilitado) { this.habilitado = habilitado; }
        public int getLimiar() { return limiar; }
        public void setLimiar(int limiar) { this.limiar = limiar; }
        public ModoWaf getModo() { return modo; }
        public void setModo(ModoWaf modo) { this.modo = modo; }
        public List<String> getRotasIgnoradas() { return rotasIgnoradas; }
        public void setRotasIgnoradas(List<String> rotasIgnoradas) { this.rotasIgnoradas = rotasIgnoradas; }
    }

    public static class Limite {
        private boolean habilitado = true;
        /** Balde global por IP. */
        private int capacidadeGlobal = 120;
        private double recargaPorSegundoGlobal = 20;
        /** Baldes extras, mais rígidos, para rotas sensíveis (login, handshake...). */
        private List<RegraRota> rotas = new ArrayList<>();

        public boolean isHabilitado() { return habilitado; }
        public void setHabilitado(boolean habilitado) { this.habilitado = habilitado; }
        public int getCapacidadeGlobal() { return capacidadeGlobal; }
        public void setCapacidadeGlobal(int capacidadeGlobal) { this.capacidadeGlobal = capacidadeGlobal; }
        public double getRecargaPorSegundoGlobal() { return recargaPorSegundoGlobal; }
        public void setRecargaPorSegundoGlobal(double v) { this.recargaPorSegundoGlobal = v; }
        public List<RegraRota> getRotas() { return rotas; }
        public void setRotas(List<RegraRota> rotas) { this.rotas = rotas; }
    }

    public static class RegraRota {
        private String padrao;
        private int capacidade;
        private double recargaPorMinuto;

        public String getPadrao() { return padrao; }
        public void setPadrao(String padrao) { this.padrao = padrao; }
        public int getCapacidade() { return capacidade; }
        public void setCapacidade(int capacidade) { this.capacidade = capacidade; }
        public double getRecargaPorMinuto() { return recargaPorMinuto; }
        public void setRecargaPorMinuto(double recargaPorMinuto) { this.recargaPorMinuto = recargaPorMinuto; }
    }

    public static class Reputacao {
        private boolean habilitado = true;
        /** Pontos de infração que levam ao banimento temporário do IP. */
        private int limiarBanimento = 30;
        private Duration janela = Duration.ofMinutes(10);
        private Duration duracaoBanimento = Duration.ofMinutes(15);

        public boolean isHabilitado() { return habilitado; }
        public void setHabilitado(boolean habilitado) { this.habilitado = habilitado; }
        public int getLimiarBanimento() { return limiarBanimento; }
        public void setLimiarBanimento(int limiarBanimento) { this.limiarBanimento = limiarBanimento; }
        public Duration getJanela() { return janela; }
        public void setJanela(Duration janela) { this.janela = janela; }
        public Duration getDuracaoBanimento() { return duracaoBanimento; }
        public void setDuracaoBanimento(Duration duracaoBanimento) { this.duracaoBanimento = duracaoBanimento; }
    }

    public static class Canal {
        /** Rotas que só aceitam requisições assinadas pelo canal seguro. */
        private List<String> rotasProtegidas = new ArrayList<>(List.of("/api/**"));
        /** Diferença máxima de relógio aceita entre cliente e servidor. */
        private Duration janelaTempo = Duration.ofSeconds(30);
        private Duration validadeSessao = Duration.ofMinutes(15);
        /** Amarra a sessão ao User-Agent que fez o handshake. */
        private boolean vincularUserAgent = true;

        public List<String> getRotasProtegidas() { return rotasProtegidas; }
        public void setRotasProtegidas(List<String> rotasProtegidas) { this.rotasProtegidas = rotasProtegidas; }
        public Duration getJanelaTempo() { return janelaTempo; }
        public void setJanelaTempo(Duration janelaTempo) { this.janelaTempo = janelaTempo; }
        public Duration getValidadeSessao() { return validadeSessao; }
        public void setValidadeSessao(Duration validadeSessao) { this.validadeSessao = validadeSessao; }
        public boolean isVincularUserAgent() { return vincularUserAgent; }
        public void setVincularUserAgent(boolean vincularUserAgent) { this.vincularUserAgent = vincularUserAgent; }
    }

    public static class Admin {
        /** Token do painel administrativo. Vazio = painel desligado (responde 404). */
        private String token = "";

        public String getToken() { return token; }
        public void setToken(String token) { this.token = token; }
    }

    public static class Respostas {
        /** Troca respostas 5xx da aplicação por um erro genérico, escondendo stack traces. */
        private boolean mascararErros = true;
        /** Bloqueia arquivos .map, que entregariam o código-fonte original do frontend. */
        private boolean bloquearSourceMaps = true;

        public boolean isMascararErros() { return mascararErros; }
        public void setMascararErros(boolean mascararErros) { this.mascararErros = mascararErros; }
        public boolean isBloquearSourceMaps() { return bloquearSourceMaps; }
        public void setBloquearSourceMaps(boolean bloquearSourceMaps) { this.bloquearSourceMaps = bloquearSourceMaps; }
    }

    public static class Cabecalhos {
        private String csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                + "img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; "
                + "frame-ancestors 'none'; form-action 'self'";
        private Duration hstsMaxAge = Duration.ofDays(365);

        public String getCsp() { return csp; }
        public void setCsp(String csp) { this.csp = csp; }
        public Duration getHstsMaxAge() { return hstsMaxAge; }
        public void setHstsMaxAge(Duration hstsMaxAge) { this.hstsMaxAge = hstsMaxAge; }
    }

    public URI getUpstream() { return upstream; }
    public void setUpstream(URI upstream) { this.upstream = upstream; }
    public boolean isConfiarXForwardedFor() { return confiarXForwardedFor; }
    public void setConfiarXForwardedFor(boolean v) { this.confiarXForwardedFor = v; }
    public int getCorpoMaxBytes() { return corpoMaxBytes; }
    public void setCorpoMaxBytes(int corpoMaxBytes) { this.corpoMaxBytes = corpoMaxBytes; }
    public Waf getWaf() { return waf; }
    public void setWaf(Waf waf) { this.waf = waf; }
    public Limite getLimite() { return limite; }
    public void setLimite(Limite limite) { this.limite = limite; }
    public Reputacao getReputacao() { return reputacao; }
    public void setReputacao(Reputacao reputacao) { this.reputacao = reputacao; }
    public Canal getCanal() { return canal; }
    public void setCanal(Canal canal) { this.canal = canal; }
    public Admin getAdmin() { return admin; }
    public void setAdmin(Admin admin) { this.admin = admin; }
    public Respostas getRespostas() { return respostas; }
    public void setRespostas(Respostas respostas) { this.respostas = respostas; }
    public Cabecalhos getCabecalhos() { return cabecalhos; }
    public void setCabecalhos(Cabecalhos cabecalhos) { this.cabecalhos = cabecalhos; }
}
