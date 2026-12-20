package br.com.raffadevs.escudo;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * Escudo-web: proxy reverso que fica na frente de qualquer aplicação web e a protege
 * sem exigir mudanças no código dela.
 */
@SpringBootApplication
@ConfigurationPropertiesScan
@EnableScheduling
public class EscudoProxyApplication {

    public static void main(String[] args) {
        SpringApplication.run(EscudoProxyApplication.class, args);
    }
}
