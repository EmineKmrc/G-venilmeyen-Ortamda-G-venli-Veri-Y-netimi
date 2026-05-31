import json
import os

from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.crypto import (
    decrypt_aes_gcm,
    decrypt_data_key_for_owner,
    decrypt_with_raw_aes_key,
    encrypt_aes_gcm,
    encrypt_data_key_for_owner,
    encrypt_with_raw_aes_key,
    export_public_key_pem,
    generate_rsa_keypair_pem,
    sha256_hex,
    sign_message,
    verify_signature,
)
from app.schemas import (
    CreateSecureRecordRequest,
    CreateSecureRecordResponse,
    DecryptRequest,
    DecryptResponse,
    EncryptRequest,
    EncryptResponse,
    HashRequest,
    HashResponse,
    LoginRequest,
    RegisterRequest,
    SecureRecordDetailResponse,
    SecureRecordListResponse,
    SecureRecordPayload,
    SecureRecordSummary,
    SignRequest,
    SignResponse,
    TokenResponse,
    ValidationRequest,
    ValidationResponse,
    VerifyRequest,
    VerifyResponse,
)
from app.security import create_token, get_current_subject, hash_password, verify_password
from app.store import (
    create_user,
    get_secure_record,
    get_user_by_username,
    init_db,
    insert_secure_record,
    list_secure_records,
)
from app.validators import validate_sensitive_fields

app = FastAPI(title="kryptonite", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in settings.cors_origins.split(",")],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def startup_event() -> None:
    init_db()


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "env": settings.app_env}


@app.post("/auth/register")
def register(payload: RegisterRequest) -> dict[str, str]:
    private_key_pem, public_key_pem = generate_rsa_keypair_pem()
    created = create_user(
        username=payload.username,
        email=payload.email,
        password_hash=hash_password(payload.password),
        public_key_pem=public_key_pem,
        private_key_pem=private_key_pem,
    )
    if not created:
        raise HTTPException(status_code=409, detail="Username or email already exists")
    return {"message": "User created"}


@app.post("/auth/login", response_model=TokenResponse)
def login(payload: LoginRequest) -> TokenResponse:
    user = get_user_by_username(payload.username)
    if not user or not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    return TokenResponse(token=create_token(payload.username))


@app.post("/validate", response_model=ValidationResponse)
def validate(payload: ValidationRequest) -> ValidationResponse:
    results = validate_sensitive_fields(payload.model_dump())
    return ValidationResponse(**results)


@app.post("/crypto/encrypt", response_model=EncryptResponse)
def encrypt(payload: EncryptRequest) -> EncryptResponse:
    ciphertext_b64, nonce_b64, salt_b64 = encrypt_aes_gcm(payload.plaintext, payload.passphrase)
    return EncryptResponse(ciphertext_b64=ciphertext_b64, nonce_b64=nonce_b64, salt_b64=salt_b64)


@app.post("/crypto/decrypt", response_model=DecryptResponse)
def decrypt(payload: DecryptRequest) -> DecryptResponse:
    try:
        plaintext = decrypt_aes_gcm(payload.ciphertext_b64, payload.nonce_b64, payload.salt_b64, payload.passphrase)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Decryption failed") from exc
    return DecryptResponse(plaintext=plaintext)


@app.post("/crypto/sign", response_model=SignResponse)
def sign(payload: SignRequest, subject: str = Depends(get_current_subject)) -> SignResponse:
    user = get_user_by_username(subject)
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return SignResponse(signer_username=subject, signature_b64=sign_message(payload.message, user["private_key_pem"]))


@app.post("/crypto/verify", response_model=VerifyResponse)
def verify(payload: VerifyRequest, subject: str = Depends(get_current_subject)) -> VerifyResponse:
    if not get_user_by_username(subject):
        raise HTTPException(status_code=401, detail="User not found")
    signer = get_user_by_username(payload.signer_username)
    if not signer:
        raise HTTPException(status_code=404, detail="Signer not found")
    return VerifyResponse(valid=verify_signature(payload.message, payload.signature_b64, signer["public_key_pem"]))


@app.post("/crypto/hash", response_model=HashResponse)
def hash_data(payload: HashRequest) -> HashResponse:
    return HashResponse(sha256_hex=sha256_hex(payload.data))


@app.get("/crypto/public-key")
def public_key() -> dict[str, str]:
    return {"public_key_pem": export_public_key_pem()}


@app.post("/secure-records", response_model=CreateSecureRecordResponse)
def create_secure_record(
    payload: CreateSecureRecordRequest,
    subject: str = Depends(get_current_subject),
) -> CreateSecureRecordResponse:
    validation_input = {
        "iban": payload.iban,
        "credit_card": payload.credit_card,
        "email": payload.email,
        "tc_kimlik_no": payload.tc_kimlik_no,
        "phone": payload.phone,
    }
    validation = validate_sensitive_fields(validation_input)
    if not all(validation.values()):
        raise HTTPException(status_code=400, detail={"message": "Sensitive fields are invalid", "validation": validation})

    user = get_user_by_username(subject)
    if not user:
        raise HTTPException(status_code=401, detail="User not found")

    clear_payload = {
        "iban": payload.iban,
        "credit_card": payload.credit_card,
        "email": payload.email,
        "tc_kimlik_no": payload.tc_kimlik_no,
        "phone": payload.phone,
        "secret_message": payload.secret_message,
    }
    serialized_payload = json.dumps(clear_payload, ensure_ascii=True, sort_keys=True, separators=(",", ":"))

    data_key = os.urandom(32)
    encrypted_key_b64 = encrypt_data_key_for_owner(data_key, user["public_key_pem"])
    ciphertext_b64, nonce_b64 = encrypt_with_raw_aes_key(serialized_payload, data_key)

    integrity_base = f"{encrypted_key_b64}.{nonce_b64}.{ciphertext_b64}"
    payload_hash = sha256_hex(integrity_base)
    signature_b64 = sign_message(payload_hash, user["private_key_pem"])

    record_id = insert_secure_record(
        owner_username=subject,
        label=payload.label,
        encrypted_key_b64=encrypted_key_b64,
        ciphertext_b64=ciphertext_b64,
        nonce_b64=nonce_b64,
        payload_hash=payload_hash,
        signature_b64=signature_b64,
    )
    stored = get_secure_record(record_id, subject)
    return CreateSecureRecordResponse(id=record_id, label=payload.label, owner=subject, created_at=stored["created_at"])


@app.get("/secure-records", response_model=SecureRecordListResponse)
def get_secure_records(subject: str = Depends(get_current_subject)) -> SecureRecordListResponse:
    user = get_user_by_username(subject)
    if not user:
        raise HTTPException(status_code=401, detail="User not found")

    rows = list_secure_records(subject)
    records = []
    for row in rows:
        valid_signature = verify_signature(row["payload_hash"], row["signature_b64"], user["public_key_pem"])
        records.append(
            SecureRecordSummary(
                id=row["id"],
                label=row["label"],
                owner=row["owner_username"],
                payload_hash=row["payload_hash"],
                signature_valid=valid_signature,
                created_at=row["created_at"],
            )
        )
    return SecureRecordListResponse(records=records)


@app.get("/secure-records/{record_id}", response_model=SecureRecordDetailResponse)
def get_secure_record_detail(record_id: int, subject: str = Depends(get_current_subject)) -> SecureRecordDetailResponse:
    user = get_user_by_username(subject)
    if not user:
        raise HTTPException(status_code=401, detail="User not found")

    row = get_secure_record(record_id, subject)
    if not row:
        raise HTTPException(status_code=404, detail="Record not found")

    integrity_base = f"{row['encrypted_key_b64']}.{row['nonce_b64']}.{row['ciphertext_b64']}"
    computed_hash = sha256_hex(integrity_base)
    integrity_valid = computed_hash == row["payload_hash"]
    signature_valid = verify_signature(row["payload_hash"], row["signature_b64"], user["public_key_pem"])
    if not integrity_valid or not signature_valid:
        raise HTTPException(status_code=409, detail="Record integrity or signature validation failed")

    try:
        data_key = decrypt_data_key_for_owner(row["encrypted_key_b64"], user["private_key_pem"])
        plaintext = decrypt_with_raw_aes_key(row["ciphertext_b64"], row["nonce_b64"], data_key)
        payload = json.loads(plaintext)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Record decryption failed") from exc

    return SecureRecordDetailResponse(
        id=row["id"],
        label=row["label"],
        owner=row["owner_username"],
        payload_hash=row["payload_hash"],
        signature_valid=signature_valid,
        integrity_valid=integrity_valid,
        created_at=row["created_at"],
        payload=SecureRecordPayload(**payload),
    )
