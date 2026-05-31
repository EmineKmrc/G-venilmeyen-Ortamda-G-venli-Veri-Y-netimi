# kryptonite

Secure data management web app for the Information Security and Cryptography term project.

## Stack
- Frontend: React (Vite)
- Backend: Python (FastAPI)
- Data store: SQLite
- Containerization: Docker + Docker Compose

## Security Design (Medium Level)
- Regex input control for 5 sensitive fields: IBAN, credit card, email, T.C. ID, phone.
- Extra validators:
   - Credit card Luhn checksum.
   - T.C. Kimlik No checksum rules.
- Symmetric encryption:
   - AES-256-GCM for payload encryption.
   - Passphrase-based AES uses `scrypt` KDF (salted).
- Asymmetric encryption:
   - RSA-3072 per user key pairs.
   - Symmetric data keys are wrapped with RSA-OAEP (SHA-256).
- Integrity and authenticity:
   - SHA-256 hash over encrypted record envelope.
   - RSA-PSS signatures over the hash.
- Access control:
   - JWT bearer tokens (HS256 with expiry).
   - Protected endpoints for signing and secure record access.
- Password security:
   - Argon2 hashing via Passlib (salted and adaptive).

## Project Scope Mapping to Course Requirements
- A. Regex validation/classification: implemented with 5 required fields plus checksum checks.
- B. Symmetric encryption: AES-256-GCM used for protected content.
- C. Asymmetric encryption/signature: RSA-OAEP key wrapping + RSA-PSS signature verification.
- D. Hashing and password storage: SHA-256 for integrity, Argon2 password hashes.

## Secure Record Workflow
1. User authenticates and receives JWT.
2. User sends sensitive fields and secret message to `/secure-records`.
3. Backend validates all sensitive inputs.
4. Backend encrypts payload with random AES key (AES-256-GCM).
5. AES key is encrypted with user RSA public key (OAEP).
6. Backend stores only encrypted data and metadata in SQLite.
7. On read, hash and signature are verified before decryption.

## Quick Start
1. Build and run:
    ```bash
    docker compose up -d --build
    ```
2. Open frontend: http://localhost:5173
3. Open backend docs: http://localhost:8000/docs

## Important Notes
- Change `APP_SECRET` to a long random value in production.
- SQLite file is created under `/app/data/kryptonite.db` in container.
- This project is designed for education; for production use, add HSM/KMS style key management and audit logging.
