const FLAG_SHA256 = "44e69174300d02855601d74620de993e3ff064b2187e65d04ae5bfb7f07b9e9c";

function mostrarPistasConsola() {
    console.log(
        "%c🤖 BENDER DICE: ¿Buscando la Parte 2/3 del CTF?",
        "color: #FF6D00; font-size: 16px; font-weight: bold;"
    );
    console.log(
        "%c[PARTE 2/3 - HEXADECIMAL]: 504c344e3354",
        "color: #00BCD4; font-size: 13px; font-family: monospace;"
    );
    console.info("Tip: Convierte ese valor hexadecimal a texto ASCII (por ejemplo, en CyberChef o con JS).");
}

async function sha256Hex(texto) {
    const data = new TextEncoder().encode(texto);
    const hashBuffer = await crypto.subtle.digest("SHA-256", data);
    return Array.from(new Uint8Array(hashBuffer))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
}

async function escanearTransmision() {
    const scanStatus = document.getElementById("scanStatus");
    scanStatus.textContent = "Escaneando frecuencias de Planet Express...";

    try {
        const res = await fetch("/api/ctf/pista", { credentials: "include" });
        if (!res.ok) {
            throw new Error(`HTTP ${res.status}`);
        }
        const data = await res.json();
        scanStatus.textContent = `✅ ${data.mensaje}`;
    } catch (error) {
        scanStatus.textContent =
            "⚠️ Backend Node.js no detectado. Ejecuta 'npm start' para interceptar el header HTTP (o en modo estático usa Parte 3: 3000).";
    }
}

async function verificarFlag(event) {
    event.preventDefault();

    const input = document.getElementById("flagInput");
    const feedback = document.getElementById("ctfFeedback");
    const flag = input.value.trim();

    if (!flag) {
        feedback.className = "ctf-feedback err";
        feedback.textContent = "Ingresa una flag antes de verificar.";
        return;
    }

    feedback.className = "ctf-feedback";
    feedback.textContent = "Verificando credenciales...";

    try {
        const res = await fetch("/api/ctf/verify", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            credentials: "include",
            body: JSON.stringify({ flag })
        });

        const contentType = res.headers.get("content-type") || "";
        if (!contentType.includes("application/json")) {
            throw new Error("NO_BACKEND");
        }

        const data = await res.json();
        if (res.ok && data.ok) {
            sessionStorage.setItem("ctf_cv_unlocked", "true");
            feedback.className = "ctf-feedback ok";
            feedback.textContent = `✅ ${data.mensaje}`;
            setTimeout(() => {
                window.location.href = data.redirect || "curriculum.html";
            }, 650);
            return;
        }

        feedback.className = "ctf-feedback err";
        feedback.textContent = `❌ ${data.mensaje || "Flag incorrecta."}`;
    } catch (err) {
        // Respaldo estático (si se abre sin servidor Node.js) usando SHA-256
        const hash = await sha256Hex(flag);
        if (hash === FLAG_SHA256) {
            sessionStorage.setItem("ctf_cv_unlocked", "true");
            feedback.className = "ctf-feedback ok";
            feedback.textContent = "✅ ¡Flag correcta! Desbloqueando currículum...";
            setTimeout(() => {
                window.location.href = "curriculum.html";
            }, 650);
        } else {
            feedback.className = "ctf-feedback err";
            feedback.textContent = "❌ Flag incorrecta. Revisa las 3 pistas e inténtalo de nuevo.";
        }
    }
}

document.addEventListener("DOMContentLoaded", () => {
    mostrarPistasConsola();

    const params = new URLSearchParams(window.location.search);
    if (params.get("locked") === "1") {
        const alertBox = document.getElementById("ctfLockedAlert");
        if (alertBox) alertBox.hidden = false;
    }

    document.getElementById("btnEscanear")?.addEventListener("click", escanearTransmision);
    document.getElementById("ctfForm")?.addEventListener("submit", verificarFlag);
});
