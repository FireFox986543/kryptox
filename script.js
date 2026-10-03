const enc = new TextEncoder();

const hashPepper = "_BorsMentaf1ng";
const hashPepper2 = "0H4Ch1cKnV0Ln3k.";

const pkgField = document.getElementById('pkg');
const pwdField = document.getElementById('pwd');

const iframe = document.getElementById("viewport");

async function solve() {
    document.getElementById('content').classList.add('transformed');

    try {
        const pkg = await pkgToHash(pkgField.value);
        const pwd = pwdField.value;

        const response = await fetch('/src/' + pkg + ".sec");

        if (!response.ok)
            throw new Error(`Error (${response.status}) ${response.statusText}`);

        const text = await response.text();
        const decrypted = await decrypt(text, pwd);

        writeToIFrame(decrypted);
    } catch (error) {
        alert(error);
    }
}

function writeToIFrame(what) {
    iframe.style.background = 'white';
    iframe.contentDocument.open();
    iframe.contentDocument.write(what);
    iframe.contentDocument.close();
}

async function deriveKey(password, salt) {
    const passwordKey = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);

    return await crypto.subtle.deriveKey(
        {
            name: "PBKDF2",
            salt: salt,
            iterations: 500000,
            hash: "SHA-256",
        },
        passwordKey, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
    );
}

async function encrypt(plaintext, password) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));

    const key = await deriveKey(password, salt);
    const ciphertext = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: iv },
        key,
        enc.encode(plaintext)
    );

    const combined = new Uint8Array(salt.length + iv.length + ciphertext.byteLength);
    combined.set(salt, 0);
    combined.set(iv, salt.length);
    combined.set(new Uint8Array(ciphertext), salt.length + iv.length);

    return combined.toBase64();
}

async function decrypt(base64, password) {
    const combinedBuffer = Uint8Array.fromBase64(base64);
    const salt = combinedBuffer.subarray(0, 16);
    const iv = combinedBuffer.subarray(16, 28);
    const ciphertext = combinedBuffer.subarray(28);

    const key = await deriveKey(password, salt);
    const decrypted = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: iv },
        key,
        ciphertext
    );

    return new TextDecoder().decode(decrypted);
}

async function sha256(input) {
    const data = await crypto.subtle.digest("SHA-256", enc.encode(input));
    return new Uint8Array(data).toHex();
}
async function sha256_raw(raw) {
    const data = await crypto.subtle.digest("SHA-256", raw);
    return data;
}

async function pkgToHash(pkg) {
    const l = pkg.length;
    let manyHash = enc.encode(`${l}_${pkg}${pkg}${hashPepper2}-${l * l}`);

    for (let i = 0; i < 64_000; i++) {
        manyHash = await sha256_raw(manyHash);
    }

    const manyHashHexy = new Uint8Array(manyHash).toHex();

    return await sha256(pkg + hashPepper + manyHashHexy);
}