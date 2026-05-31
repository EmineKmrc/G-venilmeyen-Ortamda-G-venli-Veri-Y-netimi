import React from 'react';
import { useMemo, useState } from "react";
import { getJson, getJsonAuth, postJson } from "./api";

const initialValidationForm = {
    iban: "",
    credit_card: "",
    email: "",
    tc_kimlik_no: "",
    phone: "",
};

const initialValidationResult = {
    iban: null,
    credit_card: null,
    email: null,
    tc_kimlik_no: null,
    phone: null,
};

export default function App() {
    const [health, setHealth] = useState(null);
    const [authMessage, setAuthMessage] = useState("");
    const [cryptoMessage, setCryptoMessage] = useState("");
    const [registerForm, setRegisterForm] = useState({ username: "", email: "", password: "" });
    const [loginForm, setLoginForm] = useState({ username: "", password: "" });
    const [currentUser, setCurrentUser] = useState("");
    const [token, setToken] = useState("");

    const [validationForm, setValidationForm] = useState(initialValidationForm);
    const [validationResult, setValidationResult] = useState(initialValidationResult);

    const [encryptForm, setEncryptForm] = useState({ plaintext: "", passphrase: "" });
    const [encryptedPayload, setEncryptedPayload] = useState({ ciphertext_b64: "", nonce_b64: "", salt_b64: "" });
    const [decryptOutput, setDecryptOutput] = useState("");

    const [signatureMessage, setSignatureMessage] = useState("");
    const [signature, setSignature] = useState("");
    const [verifyResult, setVerifyResult] = useState(null);

    const [hashInput, setHashInput] = useState("");
    const [hashOutput, setHashOutput] = useState("");

    const [recordForm, setRecordForm] = useState({
        label: "Kisisel Not",
        iban: "",
        credit_card: "",
        email: "",
        tc_kimlik_no: "",
        phone: "",
        secret_message: "",
    });
    const [recordMessage, setRecordMessage] = useState("");
    const [records, setRecords] = useState([]);
    const [recordIdForDetail, setRecordIdForDetail] = useState("");
    const [recordDetail, setRecordDetail] = useState(null);

    const validationSummary = useMemo(() => {
        const values = Object.values(validationResult);
        if (values.every((v) => v === null)) {
            return "Not validated yet";
        }
        return values.every(Boolean) ? "All fields valid" : "Some fields are invalid";
    }, [validationResult]);

    async function checkHealth() {
        try {
            const data = await getJson("/health");
            setHealth(data);
        } catch (error) {
            setHealth({ status: "error", env: String(error.message) });
        }
    }

    async function register() {
        setAuthMessage("");
        try {
            await postJson("/auth/register", registerForm);
            setAuthMessage("User registration completed.");
        } catch (error) {
            setAuthMessage(String(error.message));
        }
    }

    async function login() {
        setAuthMessage("");
        try {
            const data = await postJson("/auth/login", loginForm);
            setToken(data.token);
            setCurrentUser(loginForm.username);
            setAuthMessage("Login successful.");
        } catch (error) {
            setAuthMessage(String(error.message));
        }
    }

    async function validateFields() {
        try {
            const data = await postJson("/validate", validationForm);
            setValidationResult(data);
        } catch (error) {
            setCryptoMessage(String(error.message));
        }
    }

    async function encryptData() {
        setCryptoMessage("");
        try {
            const data = await postJson("/crypto/encrypt", encryptForm);
            setEncryptedPayload(data);
            setCryptoMessage("Encryption successful.");
        } catch (error) {
            setCryptoMessage(String(error.message));
        }
    }

    async function decryptData() {
        try {
            const data = await postJson("/crypto/decrypt", {
                ...encryptedPayload,
                passphrase: encryptForm.passphrase,
            });
            setDecryptOutput(data.plaintext);
        } catch (error) {
            setDecryptOutput(String(error.message));
        }
    }

    async function signData() {
        try {
            const data = await postJson("/crypto/sign", { message: signatureMessage }, token);
            setSignature(data.signature_b64);
        } catch (error) {
            setSignature(String(error.message));
        }
    }

    async function verifySignature() {
        try {
            const data = await postJson("/crypto/verify", {
                signer_username: currentUser,
                message: signatureMessage,
                signature_b64: signature,
            }, token);
            setVerifyResult(data.valid);
        } catch (error) {
            setVerifyResult(String(error.message));
        }
    }

    async function hashData() {
        try {
            const data = await postJson("/crypto/hash", { data: hashInput });
            setHashOutput(data.sha256_hex);
        } catch (error) {
            setHashOutput(String(error.message));
        }
    }

    async function createSecureRecord() {
        setRecordMessage("");
        try {
            const data = await postJson("/secure-records", recordForm, token);
            setRecordMessage(`Secure record created. ID: ${data.id}`);
            await loadRecords();
        } catch (error) {
            setRecordMessage(String(error.message));
        }
    }

    async function loadRecords() {
        try {
            const data = await getJsonAuth("/secure-records", token);
            setRecords(data.records || []);
        } catch (error) {
            setRecordMessage(String(error.message));
        }
    }

    async function loadRecordDetail() {
        try {
            const data = await getJsonAuth(`/secure-records/${recordIdForDetail}`, token);
            setRecordDetail(data);
        } catch (error) {
            setRecordDetail({ error: String(error.message) });
        }
    }

    return (
        <main className="page">
            <header className="hero">
                <h1>kryptonite</h1>
                <p>Secure data management starter implementation.</p>
                <button onClick={checkHealth}>Check Backend Health</button>
                {health && <p className="status">Backend: {health.status} ({health.env})</p>}
            </header>

            <section className="card">
                <h2>Authentication</h2>
                <div className="grid two">
                    <div>
                        <h3>Register</h3>
                        <input
                            placeholder="Username"
                            value={registerForm.username}
                            onChange={(e) => setRegisterForm({ ...registerForm, username: e.target.value })}
                        />
                        <input
                            placeholder="Email"
                            value={registerForm.email}
                            onChange={(e) => setRegisterForm({ ...registerForm, email: e.target.value })}
                        />
                        <input
                            type="password"
                            placeholder="Password"
                            value={registerForm.password}
                            onChange={(e) => setRegisterForm({ ...registerForm, password: e.target.value })}
                        />
                        <button onClick={register}>Register</button>
                    </div>
                    <div>
                        <h3>Login</h3>
                        <input
                            placeholder="Username"
                            value={loginForm.username}
                            onChange={(e) => setLoginForm({ ...loginForm, username: e.target.value })}
                        />
                        <input
                            type="password"
                            placeholder="Password"
                            value={loginForm.password}
                            onChange={(e) => setLoginForm({ ...loginForm, password: e.target.value })}
                        />
                        <button onClick={login}>Login</button>
                        <p className="mono">Token: {token || "-"}</p>
                    </div>
                </div>
                <p>{authMessage}</p>
            </section>

            <section className="card">
                <h2>Regex Validation (5 Sensitive Fields)</h2>
                <div className="grid two">
                    <input
                        placeholder="IBAN (TR + 24 digits)"
                        value={validationForm.iban}
                        onChange={(e) => setValidationForm({ ...validationForm, iban: e.target.value })}
                    />
                    <input
                        placeholder="Credit Card"
                        value={validationForm.credit_card}
                        onChange={(e) => setValidationForm({ ...validationForm, credit_card: e.target.value })}
                    />
                    <input
                        placeholder="Email"
                        value={validationForm.email}
                        onChange={(e) => setValidationForm({ ...validationForm, email: e.target.value })}
                    />
                    <input
                        placeholder="TC Kimlik No"
                        value={validationForm.tc_kimlik_no}
                        onChange={(e) => setValidationForm({ ...validationForm, tc_kimlik_no: e.target.value })}
                    />
                    <input
                        placeholder="Phone"
                        value={validationForm.phone}
                        onChange={(e) => setValidationForm({ ...validationForm, phone: e.target.value })}
                    />
                </div>
                <button onClick={validateFields}>Validate</button>
                <p className="status">{validationSummary}</p>
                <pre>{JSON.stringify(validationResult, null, 2)}</pre>
            </section>

            <section className="card">
                <h2>AES-256 Encryption / Decryption</h2>
                <input
                    placeholder="Plaintext"
                    value={encryptForm.plaintext}
                    onChange={(e) => setEncryptForm({ ...encryptForm, plaintext: e.target.value })}
                />
                <input
                    placeholder="Passphrase (min 14 chars)"
                    value={encryptForm.passphrase}
                    onChange={(e) => setEncryptForm({ ...encryptForm, passphrase: e.target.value })}
                />
                <div className="actions">
                    <button onClick={encryptData}>Encrypt</button>
                    <button onClick={decryptData}>Decrypt</button>
                </div>
                <p>{cryptoMessage}</p>
                <pre>{JSON.stringify(encryptedPayload, null, 2)}</pre>
                <p>Decrypted output: {decryptOutput || "-"}</p>
            </section>

            <section className="card">
                <h2>Digital Signature + SHA-256</h2>
                <input
                    placeholder="Message to sign"
                    value={signatureMessage}
                    onChange={(e) => setSignatureMessage(e.target.value)}
                />
                <div className="actions">
                    <button onClick={signData}>Sign</button>
                    <button onClick={verifySignature}>Verify</button>
                </div>
                <p className="mono">Signature: {signature || "-"}</p>
                <p>Verify result: {verifyResult === null ? "-" : String(verifyResult)}</p>

                <input
                    placeholder="Data to hash (SHA-256)"
                    value={hashInput}
                    onChange={(e) => setHashInput(e.target.value)}
                />
                <button onClick={hashData}>Hash</button>
                <p className="mono">SHA-256: {hashOutput || "-"}</p>
            </section>

            <section className="card">
                <h2>Authenticated Secure Records</h2>
                <p>All fields are regex-validated, encrypted with AES-256-GCM, key-wrapped via RSA-OAEP, and signed.</p>
                <div className="grid two">
                    <input
                        placeholder="Label"
                        value={recordForm.label}
                        onChange={(e) => setRecordForm({ ...recordForm, label: e.target.value })}
                    />
                    <input
                        placeholder="IBAN"
                        value={recordForm.iban}
                        onChange={(e) => setRecordForm({ ...recordForm, iban: e.target.value })}
                    />
                    <input
                        placeholder="Credit Card"
                        value={recordForm.credit_card}
                        onChange={(e) => setRecordForm({ ...recordForm, credit_card: e.target.value })}
                    />
                    <input
                        placeholder="Email"
                        value={recordForm.email}
                        onChange={(e) => setRecordForm({ ...recordForm, email: e.target.value })}
                    />
                    <input
                        placeholder="TC Kimlik No"
                        value={recordForm.tc_kimlik_no}
                        onChange={(e) => setRecordForm({ ...recordForm, tc_kimlik_no: e.target.value })}
                    />
                    <input
                        placeholder="Phone"
                        value={recordForm.phone}
                        onChange={(e) => setRecordForm({ ...recordForm, phone: e.target.value })}
                    />
                </div>
                <textarea
                    placeholder="Secret message"
                    value={recordForm.secret_message}
                    onChange={(e) => setRecordForm({ ...recordForm, secret_message: e.target.value })}
                />
                <div className="actions">
                    <button onClick={createSecureRecord}>Create Secure Record</button>
                    <button onClick={loadRecords}>List My Records</button>
                </div>
                <p>{recordMessage}</p>
                <pre>{JSON.stringify(records, null, 2)}</pre>

                <div className="actions">
                    <input
                        placeholder="Record ID"
                        value={recordIdForDetail}
                        onChange={(e) => setRecordIdForDetail(e.target.value)}
                    />
                    <button onClick={loadRecordDetail}>Get Record Detail</button>
                </div>
                <pre>{recordDetail ? JSON.stringify(recordDetail, null, 2) : "-"}</pre>
            </section>
        </main>
    );
}
