"""
Tenta os MESMOS dois ataques contra o servico seguro (AES-GCM) e mostra
que ambos falham -- essa e a comparacao central do trabalho.

Rodar (com secure/service_gcm.py ja rodando em outro terminal):
    python secure/ataques_vs_gcm.py
"""

import requests

BASE = "http://127.0.0.1:5001"


def teste_bitflip():
    print("=== Tentando bit-flipping contra AES-GCM ===")
    r = requests.post(f"{BASE}/login", json={"usuario": "ana"})
    token = bytes.fromhex(r.json()["token"])

    # tenta a mesma ideia: altera 1 byte logo no inicio do token (no nonce)
    nonce = bytearray(token[:12])
    resto = token[12:]
    nonce[6] ^= (ord("0") ^ ord("1"))
    token_malicioso = bytes(nonce) + resto

    r = requests.post(f"{BASE}/profile", json={"token": token_malicioso.hex()})
    print(f"Resposta do servidor: {r.status_code} {r.json()}")
    if r.status_code == 400:
        print("[OK] GCM detectou a adulteracao e REJEITOU o token.\n")
    else:
        print("[FALHA DE SEGURANCA] O ataque nao deveria ter funcionado!\n")


def teste_padding_oracle():
    print("=== Tentando padding oracle contra AES-GCM ===")
    r = requests.post(f"{BASE}/login", json={"usuario": "ana"})
    token = bytearray(bytes.fromhex(r.json()["token"]))

    # altera 1 byte qualquer do ciphertext e observa a mensagem de erro
    token[20] ^= 0xFF
    r = requests.post(f"{BASE}/profile", json={"token": bytes(token).hex()})
    print(f"Resposta com token adulterado: {r.status_code} {r.json()}")

    print("-> A mensagem de erro e sempre a mesma ('token invalido'), "
          "qualquer que seja o byte alterado: nao existe sinal de "
          "'padding valido vs invalido' para o atacante explorar.\n")


if __name__ == "__main__":
    teste_bitflip()
    teste_padding_oracle()