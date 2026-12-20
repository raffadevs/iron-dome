CREATE TABLE produto (
    id     INT PRIMARY KEY,
    nome   VARCHAR(100) NOT NULL,
    preco  DECIMAL(10, 2) NOT NULL,
    ativo  BOOLEAN NOT NULL
);

CREATE TABLE usuario (
    id         INT PRIMARY KEY,
    login      VARCHAR(50) NOT NULL,
    senha_hash VARCHAR(100) NOT NULL
);
