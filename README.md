# UNH-RSA-Handshake — Canal chiffré hybride RSA / AES-256

Module de sécurité pour API de messagerie interne implémentant un **handshake RSA-2048** suivi d'un **chiffrement symétrique AES-256-GCM**.

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     secure-net (isolé)                       │
│                                                             │
│  ┌──────────────┐    1. GET /public-key     ┌────────────┐  │
│  │              │ ◄──────────────────────── │            │  │
│  │              │    2. POST /handshake      │            │  │
│  │  rsa-server  │ ◄──────────────────────── │  rsa-client│  │
│  │  (Flask)     │    3. POST /message        │  (Python)  │  │
│  │              │ ◄──────────────────────── │            │  │
│  └──────────────┘                           └────────────┘  │
│        │                                                    │
│     /keys (volume Docker)                                   │
└─────────────────────────────────────────────────────────────┘
```

### Flux du handshake

1. Le **client** récupère la clé publique RSA du serveur (`GET /public-key`)
2. Le client génère une **clé AES-256** aléatoire, la chiffre avec la clé publique RSA (padding OAEP/SHA-256) et l'envoie au serveur (`POST /handshake`)
3. Le serveur déchiffre la clé AES avec sa clé privée, la stocke en mémoire (TTL 1 h) et retourne un `session_id`
4. Chaque message est chiffré en **AES-256-GCM** (IV 12 octets || ciphertext || tag 16 octets) et envoyé à `POST /message` avec l'en-tête `X-Session-ID`

## Démarrage rapide

```bash
# Construire et lancer les services
docker compose up --build

# Mode interactif avec le client
docker attach rsa-client-demo
```

## Endpoints du serveur

| Méthode | Route          | Description                              |
|---------|----------------|------------------------------------------|
| GET     | `/public-key`  | Retourne la clé publique RSA en PEM      |
| POST    | `/handshake`   | Échange de clé de session chiffrée       |
| POST    | `/message`     | Réception d'un message chiffré AES-GCM   |
| GET     | `/health`      | Vérification de l'état du serveur        |

## Sécurité

- **RSA-2048** avec padding OAEP (SHA-256) pour l'échange de clés
- **AES-256-GCM** pour le chiffrement authentifié des messages
- Réseau Docker **totalement isolé** (`internal: true`)
- Journalisation de toutes les tentatives d'accès non authentifiées
- TTL de 1 heure sur les sessions pour limiter l'exposition

## Structure du projet

```
UNH-RSA-Handshake/
├── server/
│   ├── app.py              # Serveur Flask
│   ├── requirements.txt
│   └── Dockerfile
├── client/
│   ├── client.py           # Client interactif
│   ├── requirements.txt
│   └── Dockerfile
├── keys/                   # Volume pour clés RSA persistantes
├── docker-compose.yml
└── README.md
```
