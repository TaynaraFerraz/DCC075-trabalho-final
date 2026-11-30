"""
Versao SEGURA do mesmo servico, usando AES-GCM (cifragem autenticada).

Mesma logica de negocio do service.py vulneravel, mas:
  - nonce aleatorio de 12 bytes (nunca reaproveitado)
  - tag de autenticacao verificada ANTES de qualquer uso do conteudo
  - mensagem de erro GENERICA para qualquer falha de verificacao
    (nao diferencia "padding invalido" de qualquer outro problema,
    porque GCM nem tem padding)

Rodar:
    python secure/service_gcm.py
Porta: 5001   (para rodar ao mesmo tempo que o service.py vulneravel, na 5000)
"""

import os
import logging
from flask import Flask, request, jsonify
from Crypto.Cipher import AES

app = Flask(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")

SERVER_KEY = os.urandom(16)  # AES-128-GCM
NONCE_SIZE = 12
TAG_SIZE = 16

request_counter = {"profile_calls": 0}


def cifrar_gcm(plaintext: bytes) -> bytes:
    """Cifra em AES-GCM. Retorna nonce || ciphertext || tag."""
    nonce = os.urandom(NONCE_SIZE)  # novo nonce aleatorio a cada chamada
    cipher = AES.new(SERVER_KEY, AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return nonce + ct + tag


def decifrar_gcm(token: bytes) -> bytes:
    """
    Decifra nonce || ciphertext || tag.
    Lanca ValueError se a tag de autenticacao nao bater -- ou seja,
    se QUALQUER bit do token foi alterado no caminho.
    """
    if len(token) < NONCE_SIZE + TAG_SIZE:
        raise ValueError("token invalido")
    nonce = token[:NONCE_SIZE]
    tag = token[-TAG_SIZE:]
    ct = token[NONCE_SIZE:-TAG_SIZE]
    cipher = AES.new(SERVER_KEY, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ct, tag)  # <- verifica integridade aqui


@app.post("/login")
def login():
    data = request.get_json(force=True)
    usuario = data.get("usuario", "visitante")
    plaintext = f"admin=0;usuario={usuario};exp=9999999999".encode()
    token = cifrar_gcm(plaintext)
    logging.info(f"[LOGIN-GCM] usuario={usuario} token={token.hex()[:32]}...")
    return jsonify(token=token.hex())


@app.post("/profile")
def profile():
    request_counter["profile_calls"] += 1

    hex_token = request.get_json(force=True).get("token", "")
    try:
        token = bytes.fromhex(hex_token)
    except ValueError:
        return jsonify(error="token invalido"), 400

    try:
        plaintext = decifrar_gcm(token)
    except ValueError:
        # Mensagem GENERICA: nao revela SE foi a tag, o nonce ou o
        # formato que falhou. E a mesma mensagem sempre.
        return jsonify(error="token invalido"), 400

    texto = plaintext.decode(errors="replace")
    if b"admin=1" in plaintext:
        resposta = "ACESSO ADMIN CONCEDIDO - bem-vindo, superusuario"
    else:
        resposta = "acesso usuario comum"

    return jsonify(mensagem=resposta, sessao=texto)


@app.get("/stats")
def stats():
    return jsonify(request_counter)


if __name__ == "__main__":
    print(f"[+] Chave do servidor GCM: {SERVER_KEY.hex()}")
    print("[+] Servico SEGURO (AES-GCM) em: http://127.0.0.1:5001")
    app.run(host="127.0.0.1", port=5001, debug=False)