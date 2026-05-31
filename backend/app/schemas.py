from pydantic import BaseModel, EmailStr, Field


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=50)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    token: str


class ValidationRequest(BaseModel):
    iban: str
    credit_card: str
    email: str
    tc_kimlik_no: str
    phone: str


class ValidationResponse(BaseModel):
    iban: bool
    credit_card: bool
    email: bool
    tc_kimlik_no: bool
    phone: bool


class EncryptRequest(BaseModel):
    plaintext: str
    passphrase: str = Field(min_length=14)


class EncryptResponse(BaseModel):
    ciphertext_b64: str
    nonce_b64: str
    salt_b64: str


class DecryptRequest(BaseModel):
    ciphertext_b64: str
    nonce_b64: str
    salt_b64: str
    passphrase: str = Field(min_length=14)


class DecryptResponse(BaseModel):
    plaintext: str


class SignRequest(BaseModel):
    message: str


class SignResponse(BaseModel):
    signer_username: str
    signature_b64: str


class VerifyRequest(BaseModel):
    signer_username: str
    message: str
    signature_b64: str


class VerifyResponse(BaseModel):
    valid: bool


class HashRequest(BaseModel):
    data: str


class HashResponse(BaseModel):
    sha256_hex: str


class CreateSecureRecordRequest(BaseModel):
    label: str = Field(min_length=3, max_length=80)
    iban: str
    credit_card: str
    email: str
    tc_kimlik_no: str
    phone: str
    secret_message: str = Field(min_length=1, max_length=5000)


class CreateSecureRecordResponse(BaseModel):
    id: int
    label: str
    owner: str
    created_at: str


class SecureRecordSummary(BaseModel):
    id: int
    label: str
    owner: str
    payload_hash: str
    signature_valid: bool
    created_at: str


class SecureRecordListResponse(BaseModel):
    records: list[SecureRecordSummary]


class SecureRecordPayload(BaseModel):
    iban: str
    credit_card: str
    email: str
    tc_kimlik_no: str
    phone: str
    secret_message: str


class SecureRecordDetailResponse(BaseModel):
    id: int
    label: str
    owner: str
    payload_hash: str
    signature_valid: bool
    integrity_valid: bool
    created_at: str
    payload: SecureRecordPayload
