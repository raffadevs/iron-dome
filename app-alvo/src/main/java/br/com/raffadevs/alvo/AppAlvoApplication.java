package br.com.raffadevs.alvo;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * ATENÇÃO: aplicação vulnerável de propósito. Existe só para o harness provar o que o
 * escudo bloqueia. Escuta apenas em 127.0.0.1 e não lê arquivos nem executa comandos de
 * verdade: path traversal e command injection são simulados.
 */
@SpringBootApplication
public class AppAlvoApplication {

    public static void main(String[] args) {
        SpringApplication.run(AppAlvoApplication.class, args);
    }
}
