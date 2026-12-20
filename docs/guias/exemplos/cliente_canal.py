"""
Cliente do canal seguro do Iron Dome em Python, para integrações servidor-a-servidor,
scripts de carga autorizados ou testes. Implementa o protocolo v1 descrito em
docs/guias/referencia-api.md.

    pip install cryptography requests
    python cliente_canal.py http://localhost:8080
"""
import base64
import hashlib
import hmac
import secrets
import sys
import time

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

INFO_HKDF = "iron-dome/v1/hmac|"


class CanalSeguro:
    def __init__(self, base: str, user_agent: str = "cliente-python/1.0"):
        self.base = base.rstrip("/")
        self.http = requests.Session()
        # A sessão fica amarrada a este User-Agent: use sempre o mesmo.
        self.http.headers["User-Agent"] = user_agent
        self.sessao = None
        self.chave = None

    def conectar(self) -> None:
        privada = ec.generate_private_key(ec.SECP256R1())
        publica = privada.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        r = self.http.post(f"{self.base}/__escudo/canal/handshake",
                           json={"chavePublica": base64.b64encode(publica).decode()})
        r.raise_for_status()
        dados = r.json()

        servidor = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), base64.b64decode(dados["chavePublicaServidor"]))
        segredo = privada.exchange(ec.ECDH(), servidor)
        self.chave = HKDF(algorithm=hashes.SHA256(), length=32,
                          salt=base64.b64decode(dados["sal"]),
                          info=(INFO_HKDF + dados["sessaoId"]).encode()).derive(segredo)
        self.sessao = dados["sessaoId"]

    def cabecalhos(self, metodo: str, caminho: str, corpo: bytes = b"") -> dict:
        tempo = str(int(time.time() * 1000))
        nonce = secrets.token_urlsafe(16)
        hash_corpo = base64.b64encode(hashlib.sha256(corpo).digest()).decode()
        canonico = "\n".join([metodo.upper(), caminho, tempo, nonce, hash_corpo])
        assinatura = hmac.new(self.chave, canonico.encode(), hashlib.sha256).digest()
        return {
            "X-Escudo-Sessao": self.sessao,
            "X-Escudo-Timestamp": tempo,
            "X-Escudo-Nonce": nonce,
            "X-Escudo-Assinatura": base64.b64encode(assinatura).decode(),
        }

    def requisitar(self, metodo: str, caminho: str, json_texto: str | None = None) -> requests.Response:
        if self.chave is None:
            self.conectar()
        corpo = (json_texto or "").encode()
        r = self._enviar(metodo, caminho, corpo)
        if r.status_code == 401 and r.headers.get("X-Escudo-Renovar-Sessao") == "1":
            self.conectar()
            r = self._enviar(metodo, caminho, corpo)
        return r

    def _enviar(self, metodo: str, caminho: str, corpo: bytes) -> requests.Response:
        cab = self.cabecalhos(metodo, caminho, corpo)
        if corpo:
            cab["Content-Type"] = "application/json"
        # O corpo vai exatamente como foi assinado: nada de reserializar.
        return self.http.request(metodo, self.base + caminho, data=corpo or None, headers=cab)


if __name__ == "__main__":
    canal = CanalSeguro(sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080")
    print("produtos:", canal.requisitar("GET", "/api/protegido/produtos").text)
    print("pedido:  ", canal.requisitar("POST", "/api/protegido/pedidos", '{"produtoId":1,"quantidade":2}').text)
