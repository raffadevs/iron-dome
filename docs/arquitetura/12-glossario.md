# 12 · Glossário

| Termo | Significado neste projeto |
|---|---|
| **Âncora** | Hash do evento imediatamente anterior ao mais antigo retido em memória; ponto de partida da verificação da cadeia |
| **Anomaly scoring** (pontuação de anomalia) | Cada regra do WAF soma pontos; só a soma acima do limiar bloqueia |
| **App-alvo** | Aplicação vulnerável de propósito, usada como alvo no laboratório |
| **Canal seguro** | Protocolo de handshake ECDH e assinatura HMAC entre o cliente e o escudo |
| **Cadeia de auditoria** | Lista de eventos em que cada um guarda o hash do anterior |
| **Defesa em profundidade** | Várias camadas independentes de proteção, para que a falha de uma não comprometa o todo |
| **ECDH** | Elliptic Curve Diffie-Hellman: dois lados chegam ao mesmo segredo trocando só chaves públicas |
| **Engenharia reversa** | Estudar o código entregue ao navegador para entender ou imitar o cliente |
| **Evidência** | Prova, na resposta, de que um ataque funcionou (dado vazado, script refletido, pedido duplicado) |
| **Falso positivo** | Requisição legítima bloqueada |
| **Handshake** | Troca inicial de chaves públicas que cria a sessão do canal |
| **Harness** | Ferramenta que dispara ataques controlados e relata o resultado |
| **HKDF** | Função de derivação de chave baseada em HMAC (RFC 5869) |
| **HMAC** | Código de autenticação de mensagem baseado em hash (RFC 2104) |
| **Incidente** | Número da sequência do evento de auditoria, devolvido ao cliente no lugar do motivo do bloqueio |
| **Invalid curve attack** | Ataque que envia um ponto fora da curva para extrair bits da chave privada do servidor |
| **Limiar** | Pontuação a partir da qual o WAF bloqueia (padrão 5) |
| **Nonce** | Valor aleatório de uso único em cada requisição assinada |
| **Normalização** | Desfazer codificações e disfarces antes de aplicar as regras |
| **Ofuscação** | Transformação do código para dificultar a leitura sem mudar o comportamento |
| **Replay** | Reenvio de uma requisição válida capturada |
| **Reputação** | Pontos de infração acumulados por um IP numa janela de tempo |
| **SRI** | Subresource Integrity: o navegador confere o hash do script antes de executá-lo |
| **Source map** | Arquivo `.map` que liga o código minificado ao código-fonte original |
| **Tamper-evident** | Que permite detectar adulteração, ainda que não a impeça |
| **Token bucket** | Algoritmo de limite de taxa: um balde enche a ritmo constante e cada requisição gasta um token |
| **Upstream** | A aplicação protegida, para onde o escudo encaminha |
| **WAF** | Web Application Firewall: firewall que entende HTTP |
