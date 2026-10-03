const enc = new TextEncoder();

const endpoint = "https://kryptox-cdn.puszedli.workers.dev/";

const hashPepper = "_BorsMentaf1ng";
const hashPepper2 = "0H4Ch1cKnV0Ln3k.";

const pkgField = document.getElementById('pkg');
const pwdField = document.getElementById('pwd');

const iframe = document.getElementById("viewport");

async function solve() {
    document.getElementById('content').classList.add('transformed');

    try {
        let pkgS = pkgField.value;
        let isImage = false;

        if (pkgS.startsWith('@')) {
            isImage = true
            pkgS = pkgS.substring(1, pkgS.length);
        }

        const pkg = await pkgToHash(pkgS);
        const pwd = pwdField.value;

        const decrypted = await fetchPKG(pkg, pwd, !isImage);

        if (isImage) {
            const url = getImageUrl(decrypted);
            writeToIFrame(createImageContext(url));
        }
        else
            writeToIFrame(decrypted);
    } catch (error) {
        alert(error);
    }
}
async function download() {
    try {
        let pkgS = pkgField.value;

        if (pkgS.startsWith('@')) {
            pkgS = pkgS.substring(1, pkgS.length);
        }

        const pkg = await pkgToHash(pkgS);
        const pwd = pwdField.value;

        const decrypted = await fetchPKG(pkg, pwd, false);

        downloadFile(decrypted, pkgS + '.usec', 'application/octet-stream');
    } catch (error) {
        alert(error);
    }
}

function iframeLoaded() {
    console.log('load happened');

}
function writeToIFrame(what) {
    iframe.style.background = 'white';

    const doc = iframe.contentDocument;
    doc.open();
    doc.write(what);
    doc.close();

    doc.querySelectorAll('img[data-rel]').forEach((e) => handleHTMLImage(e));
}
async function handleHTMLImage(e) {
    const t = e.dataset.rel;
    pkg = t.substring(t.indexOf('@') + 1, t.indexOf('&'));
    pwd = t.substring(t.indexOf('&') + 1, t.length);

    console.log('Handling image', pkg);

    try {
        const decrypted = await fetchPKG(pkg, pwd, false);
        e.src = getImageUrl(decrypted);
    } catch (error) {
        console.warn('Failed to load image', pkg, error);
    }
}
async function fetchPKG(pkg, pwd, text = false) {
    if (!pkg.endsWith('.sec'))
        pkg += '.sec';

    const response = await fetch(endpoint + 'src/' + pkg);

    if (!response.ok)
        throw new Error(`Error (${response.status}) ${response.statusText}`);

    const bytes = await response.bytes();
    const decrypted = await decrypt_raw(bytes, pwd);

    if (text)
        return new TextDecoder().decode(decrypted);
    else
        return decrypted;
}
function getImageUrl(decrypted) {
    return URL.createObjectURL(new Blob([decrypted], { type: 'image/jpeg' }))
}
function createImageContext(url) {
    return `<body style="padding: 0; margin:0; background: black"><div style="width: calc(100vw - 40px); height: calc(100vh - 40px); background: url(${url}); background-size: contain; background-position: center center; background-repeat: no-repeat; margin: 20px"></div></body>`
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

async function decrypt(bytes, password) {
    const raw = await decrypt_raw(bytes, password);
    return new TextDecoder().decode(raw);
}
async function decrypt_raw(bytes, password) {
    const salt = bytes.subarray(0, 16);
    const iv = bytes.subarray(16, 28);
    const ciphertext = bytes.subarray(28);

    const key = await deriveKey(password, salt);
    const decrypted = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: iv },
        key,
        ciphertext
    );
    return decrypted;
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

// CREDIT: https://coreui.io/answers/how-to-download-a-file-in-javascript/
function downloadFile(data, filename, type = 'text/plain') {
    const blob = new Blob([data], { type })
    const url = URL.createObjectURL(blob)

    const link = document.createElement('a')
    link.href = url
    link.download = filename
    document.body.appendChild(link)
    link.click()

    document.body.removeChild(link)
    URL.revokeObjectURL(url)
}