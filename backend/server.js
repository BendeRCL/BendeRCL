const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

// Cargar variables de entorno desde backend/.env o desde la raíz si existe
require("dotenv").config({ path: path.join(__dirname, ".env") });
require("dotenv").config();

const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");

const app = express();
const PORT = process.env.PORT || 3000;

// Configuración del CTF para proteger curriculum.html
const CTF_FLAG = process.env.CTF_FLAG || "FLAG{B3ND3R_PL4N3T_3000}";
const CTF_COOKIE_NAME = "ctf_cv_token";
const CTF_SIGNING_KEY = process.env.CTF_SECRET || crypto.randomBytes(32).toString("hex");

function parseCookies(cookieHeader = "") {
  const cookies = {};
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) cookies[key] = decodeURIComponent(val);
  }
  return cookies;
}

function crearTokenCtf() {
  const payload = Buffer.from(JSON.stringify({ unlocked: true, iat: Date.now() })).toString("base64url");
  const sig = crypto.createHmac("sha256", CTF_SIGNING_KEY).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}

function verificarTokenCtf(token) {
  if (!token || !token.includes(".")) return false;
  const [payload, sig] = token.split(".");
  const expectedSig = crypto.createHmac("sha256", CTF_SIGNING_KEY).update(payload).digest("base64url");
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length) return false;
  return crypto.timingSafeEqual(sigBuf, expBuf);
}

function tieneAccesoCtf(req) {
  const cookies = parseCookies(req.headers.cookie);
  return verificarTokenCtf(cookies[CTF_COOKIE_NAME]);
}

// Desactivar cabecera X-Powered-By y aplicar cabeceras básicas de seguridad
app.disable("x-powered-by");
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  next();
});

// Configuración de CORS restringida a orígenes permitidos
const defaultAllowedOrigins = [
  "http://localhost:3000",
  "http://127.0.0.1:3000",
  "http://localhost:5500",
  "http://127.0.0.1:5500",
  "http://localhost:5501",
  "http://127.0.0.1:5501",
  "http://localhost:5502",
  "http://127.0.0.1:5502"
];
const extraOrigins = (process.env.ALLOWED_ORIGINS || "")
  .split(",")
  .map((o) => o.trim())
  .filter(Boolean);
const allowedOrigins = new Set([...defaultAllowedOrigins, ...extraOrigins]);

app.use(cors((req, callback) => {
  const origin = req.headers.origin;
  const proto = (req.headers["x-forwarded-proto"] || req.protocol || "http").split(",")[0].trim();
  const host = req.headers.host;
  const isSameOrigin = Boolean(
    host && (origin === `${proto}://${host}` || origin === `https://${host}` || origin === `http://${host}`)
  );

  if (!origin || isSameOrigin || allowedOrigins.has(origin)) {
    return callback(null, { origin: true, credentials: true });
  }
  return callback(new Error("Origen no permitido por CORS"));
}));
app.use(express.json());

// Configuración de conexión a PostgreSQL
// En Render.com se provee automáticamente DATABASE_URL (con SSL requerido).
// En local se toman las variables de .env individuales.
const poolConfig = process.env.DATABASE_URL
  ? {
      connectionString: process.env.DATABASE_URL,
      ssl: { rejectUnauthorized: false }
    }
  : {
      host: process.env.DB_HOST || "localhost",
      port: Number(process.env.DB_PORT || 5432),
      database: process.env.DB_DATABASE || "personajes",
      user: process.env.DB_USER || "postgres",
      password: process.env.DB_PASSWORD,
      ssl: process.env.DB_SSL === "true" ? { rejectUnauthorized: false } : false
    };

const pool = new Pool(poolConfig);

// Función para inicializar tablas y datos iniciales en PostgreSQL si no existen
async function inicializarBaseDatos() {
  try {
    const rutaSql = path.join(__dirname, "crear_base_datos_personajes.sql");
    if (fs.existsSync(rutaSql)) {
      const check = await pool.query(`
        SELECT EXISTS (
          SELECT FROM information_schema.tables 
          WHERE table_schema = 'public' AND table_name = 'personajes'
        ) as existe;
      `);

      if (!check.rows[0].existe) {
        const sql = fs.readFileSync(rutaSql, "utf-8");
        await pool.query(sql);
        console.log("🐘 Base de datos inicializada desde cero con éxito.");
      } else {
        const countRes = await pool.query("SELECT COUNT(*) FROM personajes;");
        if (parseInt(countRes.rows[0].count, 10) === 0) {
          const sql = fs.readFileSync(rutaSql, "utf-8");
          await pool.query(sql);
          console.log("🐘 Tablas creadas y personajes insertados con éxito.");
        } else {
          console.log(`🐘 Base de datos lista (${countRes.rows[0].count} personajes existentes).`);
        }
      }
    }
  } catch (error) {
    console.warn("Aviso al inicializar base de datos:", error.message);
  }
}

// Proteger el acceso directo a curriculum.html mediante el desafío CTF
const rutaFrontend = path.join(__dirname, "..", "frontend");
const rutaCurriculumPrivado = path.join(__dirname, "private", "curriculum.html");

// Rate limiter en memoria para /api/ctf/verify (máx. 10 intentos cada 5 minutos por IP)
const ctfIntentos = new Map();
const CTF_RATE_WINDOW_MS = 5 * 60 * 1000;
const CTF_RATE_MAX_INTENTOS = 10;

function limitarIntentosCtf(req, res, next) {
  const ip = req.ip || req.socket?.remoteAddress || "unknown";
  const ahora = Date.now();
  const registro = ctfIntentos.get(ip);

  if (!registro || ahora > registro.resetAt) {
    ctfIntentos.set(ip, { count: 1, resetAt: ahora + CTF_RATE_WINDOW_MS });
    return next();
  }

  if (registro.count >= CTF_RATE_MAX_INTENTOS) {
    return res.status(429).json({
      ok: false,
      mensaje: "Demasiados intentos fallidos. Espera unos minutos antes de volver a intentar."
    });
  }

  registro.count += 1;
  return next();
}

app.get(["/curriculum.html", "/curriculum"], (req, res) => {
  if (tieneAccesoCtf(req)) {
    return res.sendFile(rutaCurriculumPrivado);
  }
  return res.redirect("/ctf.html?locked=1");
});

// Servir archivos estáticos del frontend (HTML, CSS, JS, imágenes, etc.)
app.use(express.static(rutaFrontend));

// Endpoints del CTF para desbloquear "Averiguame" (curriculum.html)
app.get("/api/ctf/pista", (req, res) => {
  res.setHeader("X-Planet-Express-Secret", "MzAwMA==");
  res.json({
    estado: "transmision_interceptada",
    mensaje: "Transmisión de Planet Express recibida. La Parte 3/3 viaja oculta en una cabecera HTTP (Response Header) de esta respuesta.",
    pista: "Abre DevTools > Network (Red), inspecciona esta petición y decodifica el valor Base64 de X-Planet-Express-Secret."
  });
});

app.get("/api/ctf/status", (req, res) => {
  res.json({ unlocked: tieneAccesoCtf(req) });
});

app.post("/api/ctf/verify", limitarIntentosCtf, (req, res) => {
  const flagIngresada = typeof req.body?.flag === "string" ? req.body.flag.trim() : "";
  const hashIngresado = crypto.createHash("sha256").update(flagIngresada).digest();
  const hashCorrecto = crypto.createHash("sha256").update(CTF_FLAG).digest();

  if (crypto.timingSafeEqual(hashIngresado, hashCorrecto)) {
    const token = crearTokenCtf();
    const esHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
    const secureAttr = esHttps ? "; Secure" : "";
    res.setHeader(
      "Set-Cookie",
      `${CTF_COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600${secureAttr}`
    );
    return res.json({
      ok: true,
      mensaje: "¡Acceso concedido! Redirigiendo al currículum...",
      redirect: "/curriculum.html"
    });
  }

  return res.status(401).json({
    ok: false,
    mensaje: "Flag incorrecta. Revisa las 3 pistas (Código fuente, Consola y Red/Network)."
  });
});

app.post("/api/ctf/logout", (req, res) => {
  const esHttps = req.secure || req.headers["x-forwarded-proto"] === "https" || process.env.NODE_ENV === "production";
  const secureAttr = esHttps ? "; Secure" : "";
  res.setHeader("Set-Cookie", `${CTF_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secureAttr}`);
  res.json({ ok: true });
});

/** Devuelve la etiqueta del entorno de ejecución actual. */
function obtenerEntorno() {
  return process.env.DATABASE_URL ? "Producción (Render / Cloud)" : "Desarrollo Local";
}

// Endpoint de estado de la API
app.get("/api", (req, res) => {
  res.json({
    estado: "ok",
    mensaje: "Backend de consulta funcionando.",
    entorno: obtenerEntorno()
  });
});

// Endpoint para forzar la inicialización/revisión de la BD (protegido en producción)
app.get("/api/init-db", async (req, res) => {
  if (process.env.DATABASE_URL) {
    const adminToken = process.env.ADMIN_INIT_TOKEN;
    const providedToken = req.headers["x-admin-token"];
    if (!adminToken || providedToken !== adminToken) {
      return res.status(403).json({ mensaje: "Endpoint restringido en producción." });
    }
  }

  try {
    await inicializarBaseDatos();
    res.json({ mensaje: "Base de datos inicializada correctamente." });
  } catch (error) {
    console.error("Error en /api/init-db:", error.message);
    res.status(500).json({ mensaje: "Error al inicializar la base de datos." });
  }
});

// Consulta de personajes desde PostgreSQL mediante INNER JOIN con especies
app.get("/api/personajes", async (req, res) => {
  try {
    const consulta = `
      SELECT
          p.personaje_id AS id,
          p.nombre,
          p.ocupacion,
          p.descripcion,
          p.imagen AS image,
          e.nombre AS especie
      FROM personajes AS p
      INNER JOIN especies AS e
          ON p.especie_id = e.especie_id
      ORDER BY p.personaje_id;
    `;
    const resultado = await pool.query(consulta);
    res.json(resultado.rows);
  } catch (error) {
    console.error("Error al consultar personajes:", error.message);
    res.status(500).json({ mensaje: "Error al consultar la base de datos PostgreSQL." });
  }
});

// Consulta dos tablas relacionadas mediante INNER JOIN (demo productos)
app.get("/api/productos", async (req, res) => {
  try {
    const consulta = `
      SELECT
          p.producto_id,
          p.nombre,
          p.descripcion,
          p.precio,
          c.nombre AS categoria
      FROM demo_productos AS p
      INNER JOIN demo_categorias AS c
          ON p.categoria_id = c.categoria_id
      ORDER BY p.nombre;
    `;
    const resultado = await pool.query(consulta);
    res.json(resultado.rows);
  } catch (error) {
    console.error("Error al consultar productos:", error.message);
    res.status(500).json({ mensaje: "Error al consultar la base de datos." });
  }
});

// Iniciar servidor
app.listen(PORT, async () => {
  console.log(`🚀 Servidor Planet Express escuchando en el puerto ${PORT}`);
  await inicializarBaseDatos();
});
