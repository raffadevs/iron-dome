package br.com.raffadevs.escudo.comum;

import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

/**
 * Lê o corpo da requisição uma única vez, com limite de tamanho, para que o WAF, a
 * validação de assinatura e o proxy possam usar os mesmos bytes.
 */
public class RequisicaoEmCache extends HttpServletRequestWrapper {

    private final byte[] corpo;

    public RequisicaoEmCache(HttpServletRequest request, int limiteBytes) throws IOException, CorpoGrandeDemaisException {
        super(request);
        this.corpo = lerComLimite(request.getInputStream(), limiteBytes);
    }

    private static byte[] lerComLimite(InputStream in, int limite) throws IOException, CorpoGrandeDemaisException {
        ByteArrayOutputStream saida = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int total = 0;
        int lidos;
        while ((lidos = in.read(buffer)) != -1) {
            total += lidos;
            if (total > limite) {
                throw new CorpoGrandeDemaisException(limite);
            }
            saida.write(buffer, 0, lidos);
        }
        return saida.toByteArray();
    }

    public byte[] getCorpo() {
        return corpo;
    }

    public String getCorpoComoTexto() {
        return new String(corpo, StandardCharsets.UTF_8);
    }

    @Override
    public ServletInputStream getInputStream() {
        ByteArrayInputStream origem = new ByteArrayInputStream(corpo);
        return new ServletInputStream() {
            @Override public boolean isFinished() { return origem.available() == 0; }
            @Override public boolean isReady() { return true; }
            @Override public void setReadListener(ReadListener listener) { throw new UnsupportedOperationException(); }
            @Override public int read() { return origem.read(); }
        };
    }

    @Override
    public BufferedReader getReader() {
        return new BufferedReader(new InputStreamReader(getInputStream(), StandardCharsets.UTF_8));
    }

    public static RequisicaoEmCache de(HttpServletRequest request) {
        HttpServletRequest atual = request;
        while (atual instanceof HttpServletRequestWrapper wrapper) {
            if (atual instanceof RequisicaoEmCache cache) {
                return cache;
            }
            atual = (HttpServletRequest) wrapper.getRequest();
        }
        throw new IllegalStateException("A requisição não passou pelo FiltroEntrada");
    }

    public static class CorpoGrandeDemaisException extends Exception {
        public CorpoGrandeDemaisException(int limite) {
            super("Corpo maior que " + limite + " bytes");
        }
    }
}
