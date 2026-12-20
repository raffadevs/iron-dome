INSERT INTO produto VALUES (1, 'Teclado mecânico', 349.90, TRUE);
INSERT INTO produto VALUES (2, 'Mouse sem fio', 129.90, TRUE);
INSERT INTO produto VALUES (3, 'Monitor 27 polegadas', 1899.00, TRUE);
INSERT INTO produto VALUES (4, 'Protótipo secreto (inativo)', 9999.00, FALSE);

-- Dados "sensíveis" que o harness tenta extrair via SQL injection.
INSERT INTO usuario VALUES (1, 'admin', '$2a$10$SEGREDO.QUE.NAO.DEVIA.VAZAR');
