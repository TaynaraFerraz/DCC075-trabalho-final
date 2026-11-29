# DCC075 — Trabalho Final: Ataques a AES-CBC vs. Proteção com AES-GCM

Experimento prático desenvolvido para a disciplina **DCC075 — Segurança de Sistemas (UFJF)** que demonstra, em ambiente local, duas vulnerabilidades clássicas de cifragem simétrica sem verificação de integridade (**AES-CBC**) e como a cifragem autenticada (**AES-GCM**) mitiga ambas.

## Visão Geral

O repositório compara duas versões de um mesmo serviço HTTP de sessão (Flask):

- **Versão vulnerável (`vulnerable/`, porta `5000`):** cifra tokens de sessão com **AES-128-CBC** e padding **PKCS#7**, sem autenticação de integridade, e retorna mensagens de erro distintas para falha de padding.
  - Permite **Bit-Flipping** no IV para elevar privilégio (`admin=0` → `admin=1`) sem conhecer a chave.
  - Permite **Padding Oracle** (ataque de Vaudenay) para recuperar o plaintext completo byte a byte.
- **Versão segura (`secure/`, porta `5001`):** substitui o modo por **AES-128-GCM** (AEAD), com nonce aleatório de 12 bytes por token, verificação de tag de 16 bytes antes de usar o plaintext e resposta de erro genérica (`token invalido`).

## Comparação Técnica: AES-CBC vs. AES-GCM

| Aspecto | Serviço Vulnerável (`AES-128-CBC`) | Serviço Seguro (`AES-128-GCM`) |
| --- | --- | --- |
| Porta padrão | `5000` | `5001` |
| Estrutura do token | `IV (16B) \|\| ciphertext` | `nonce (12B) \|\| ciphertext \|\| tag (16B)` |
| Padding | PKCS#7 | Não utiliza padding |
| Integridade / Autenticidade | Nenhuma | Tag GCM de 16B verificada via `decrypt_and_verify` |
| Resposta de erro | Distinta (`padding invalido`) | Uniforme (`token invalido`) |
| Bit-Flipping | **Vulnerável** (promove para `admin=1`) | **Mitigado** (`400 token invalido`) |
| Padding Oracle | **Vulnerável** (recupera o plaintext) | **Mitigado** (sem padding e sem oráculo de erro) |

## Endpoints dos Serviços

| Método | Rota | Descrição |
| --- | --- | --- |
| `POST` | `/login` | Recebe `{"usuario": "ana"}` e retorna um token de sessão em hexadecimal |
| `POST` | `/profile` | Recebe `{"token": "<hex>"}`, decifra/valida o token e informa o nível de acesso |
| `GET` | `/stats` | Retorna o total de chamadas recebidas em `/profile` |
| `POST` | `/reset_stats` | Zera o contador de chamadas *(disponível em `vulnerable/service.py`)* |

## Pré-requisitos

Python 3.10+ e as dependências abaixo:

```bash
pip install flask pycryptodome requests
```

## Como Executar

Todos os comandos abaixo devem ser executados a partir da **raiz do repositório**.

### 1. Serviço vulnerável (AES-CBC) e fluxo normal

Terminal 1 — subir o serviço vulnerável (porta `5000`):

```bash
python vulnerable/service.py
```

Terminal 2 — testar o fluxo legítimo de login e consulta de perfil:

```bash
python vulnerable/client_demo.py
```

### 2. Ataques contra o serviço vulnerável

Com `vulnerable/service.py` rodando no Terminal 1, execute no Terminal 2:

```bash
python attacks/bitflip.py
python attacks/padding_oracle.py
```

Os scripts de ataque aceitam `--base-url`, `--usuario` e `--timeout`. Exemplo:

```bash
python attacks/padding_oracle.py --base-url http://127.0.0.1:5000 --usuario ana
```

**Resultados esperados:**
- O `bitflip.py` deve terminar com `[SUCESSO]` e mostrar a resposta de acesso administrativo (`ACESSO ADMIN CONCEDIDO`).
- O `padding_oracle.py` deve recuperar um texto parecido com:

```text
b'admin=0;usuario=ana;exp=9999999999'
```

> O padding oracle realiza milhares de requisições ao servidor e pode levar alguns segundos.

### 3. Serviço seguro (AES-GCM) e verificação da mitigação

Terminal 1 — subir o serviço seguro (porta `5001`, pode rodar em paralelo com o vulnerável):

```bash
python secure/service_gcm.py
```

Terminal 2 — executar os mesmos ataques contra o serviço AES-GCM:

```bash
python secure/ataques_vs_gcm.py
```

**Resultados esperados:**
- Na tentativa de **bit-flipping**, o servidor detecta a adulteração pela falha na verificação da tag e rejeita o token com `400 {'error': 'token invalido'}`, exibindo `[OK] GCM detectou a adulteracao e REJEITOU o token.`.
- Na tentativa de **padding oracle**, qualquer alteração no ciphertext retorna exatamente a mesma resposta genérica `400 {'error': 'token invalido'}`, eliminando o sinal que o atacante explorava no modo CBC.
