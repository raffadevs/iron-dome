package br.com.raffadevs.escudo.canal;

import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.util.Arrays;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CriptoTest {

    private static final HexFormat HEX = HexFormat.of();

    /** Caso de teste 1 da RFC 5869 (HKDF com SHA-256). */
    @Test
    void hkdfBateComVetorOficialDaRfc5869() {
        byte[] ikm = HEX.parseHex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        byte[] sal = HEX.parseHex("000102030405060708090a0b0c");
        byte[] info = HEX.parseHex("f0f1f2f3f4f5f6f7f8f9");
        byte[] okm = Cripto.hkdf(ikm, sal, info, 42);
        assertEquals("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
                HEX.formatHex(okm));
    }

    @Test
    void ecdhGeraOMesmoSegredoNosDoisLados() {
        KeyPair cliente = Cripto.gerarParEfemero();
        KeyPair servidor = Cripto.gerarParEfemero();
        byte[] ladoCliente = Cripto.segredoCompartilhado(cliente.getPrivate(),
                Cripto.importarRaw(Cripto.exportarRaw(servidor.getPublic())));
        byte[] ladoServidor = Cripto.segredoCompartilhado(servidor.getPrivate(),
                Cripto.importarRaw(Cripto.exportarRaw(cliente.getPublic())));
        assertArrayEquals(ladoCliente, ladoServidor);
        assertEquals(32, ladoCliente.length);
    }

    @Test
    void exportarRawTemSempre65Bytes() {
        for (int i = 0; i < 50; i++) {
            byte[] raw = Cripto.exportarRaw(Cripto.gerarParEfemero().getPublic());
            assertEquals(65, raw.length);
            assertEquals(0x04, raw[0]);
        }
    }

    @Test
    void rejeitaPontoForaDaCurva() {
        byte[] raw = Cripto.exportarRaw(Cripto.gerarParEfemero().getPublic());
        raw[64] ^= 0x01; // altera um bit de Y: o ponto deixa de pertencer à curva
        assertThrows(IllegalArgumentException.class, () -> Cripto.importarRaw(raw));
    }

    @Test
    void rejeitaFormatoInvalido() {
        assertThrows(IllegalArgumentException.class, () -> Cripto.importarRaw(new byte[33]));
        byte[] comprimido = Arrays.copyOf(Cripto.exportarRaw(Cripto.gerarParEfemero().getPublic()), 65);
        comprimido[0] = 0x02;
        assertThrows(IllegalArgumentException.class, () -> Cripto.importarRaw(comprimido));
    }

    @Test
    void comparacaoEmTempoConstante() {
        assertTrue(Cripto.iguais(new byte[]{1, 2, 3}, new byte[]{1, 2, 3}));
        assertFalse(Cripto.iguais(new byte[]{1, 2, 3}, new byte[]{1, 2, 4}));
        assertFalse(Cripto.iguais(new byte[]{1, 2, 3}, new byte[]{1, 2}));
    }
}
