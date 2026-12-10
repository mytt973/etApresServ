/**
 * Et Après ? — API + serveur local zéro dépendance.
 *
 * - Expose une API JSON (authentification, profil, candidatures, quiz,
 *   rendez-vous, questions, stages).
 * - Persiste les données dans backend/data/db.json (écriture atomique).
 * - Peut aussi servir le frontend statique en local (STATIC_DIR, par défaut
 *   le dossier parent) pour que `npm start` fonctionne en un seul process.
 *
 * Déploiement (Render Web Service) :
 *   Root directory : backend
 *   Build command  : (vide)
 *   Start command  : node server.js
 *   Variables      : CORS_ORIGIN=https://ton-site.netlify.app
 */
import http from "node:http";
import { createReadStream, statSync, readFileSync, writeFileSync, renameSync, unlinkSync, mkdirSync } from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, process.env.STATIC_DIR || "..");
const SEED_DB_PATH = path.join(__dirname, "data", "db.json");
const DB_PATH = process.env.DB_PATH ? path.resolve(process.env.DB_PATH) : SEED_DB_PATH;
const PORT = Number(process.env.PORT) || 3000;
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 7; // 7 jours
const MAX_BODY_BYTES = 1024 * 1024;
const CORS_ORIGIN = process.env.CORS_ORIGIN || "*";
// URL du service EmailLanding (Render) qui envoie les emails de notification.
const EMAIL_SERVICE_URL = String(process.env.EMAIL_SERVICE_URL || "").replace(/\/+$/, "");
const EMAIL_REQUEST_TIMEOUT_MS = Number(process.env.EMAIL_REQUEST_TIMEOUT_MS) || 90000; // laisse le temps à Render de sortir de veille

const DIPLOMAS = [
  "Non renseigné",
  "CAP / BEP",
  "Baccalauréat",
  "Bac+1",
  "Bac+2 (BTS / DUT)",
  "Bac+3 (Licence / Bachelor)",
  "Bac+4",
  "Bac+5 (Master / Ingénieur)",
  "Doctorat",
];

const COUNSELORS = [
  {
    id: "oceane",
    name: "Océane",
    role: "Conseillère orientation",
    description: "Douce et à l'écoute, elle t'aide à mettre des mots sur ce qui te plaît vraiment.",
  },
  {
    id: "lilou",
    name: "Lilou",
    role: "Conseillère stages",
    description: "Pleine d'énergie, elle te déniche des pistes de stages concrètes près de chez toi.",
  },
  {
    id: "iliana",
    name: "Iliana",
    role: "Conseillère projet",
    description: "Posée et rassurante, elle t'aide à transformer tes doutes en un vrai plan d'action.",
  },
  {
    id: "alex",
    name: "Alex",
    role: "Conseiller parcours",
    description: "Pragmatique et bienveillant, il t'aide à faire le lien entre tes idées et le monde pro.",
  },
  {
    id: "jessy",
    name: "Jessy",
    role: "Conseiller motivation",
    description: "Enthousiaste et motivant, il te booste pour oser faire le premier pas.",
  },
];

/* ------------------------------------------------------------------ */
/* Base JSON                                                           */
/* ------------------------------------------------------------------ */

function loadDb() {
  try {
    if (DB_PATH !== SEED_DB_PATH) {
      try {
        statSync(DB_PATH);
      } catch {
        // Premier démarrage sur un disque persistant : on copie la base seed.
        mkdirSync(path.dirname(DB_PATH), { recursive: true });
        writeFileSync(DB_PATH, readFileSync(SEED_DB_PATH, "utf8"), "utf8");
        console.log(`Base initialisée depuis le seed : ${DB_PATH}`);
      }
    }
    const db = JSON.parse(readFileSync(DB_PATH, "utf8"));
    db.users ||= [];
    db.sessions ||= [];
    db.applications ||= [];
    db.quizSessions ||= [];
    db.questions ||= [];
    db.stages ||= [];
    // Migration douce.
    db.users.forEach((user) => {
      if (user.stageDate && !user.stageStartDate && !user.stageEndDate) {
        user.stageStartDate = user.stageDate;
      }
      delete user.stageDate;
      if (typeof user.appointmentRequested !== "boolean") {
        user.appointmentRequested = false;
      }
      if (user.appointmentRequested && !user.appointmentCounselor) {
        // Ancienne demande sans choix : on garde la trace sans imposer de conseiller.
        user.appointmentCounselor = null;
      }
      if (!user.appointmentRequested) {
        user.appointmentCounselor = user.appointmentCounselor || null;
        user.appointmentRequestedAt = user.appointmentRequestedAt || null;
      }
      if (user.appointmentCounselor === undefined) user.appointmentCounselor = null;
      if (user.appointmentRequestedAt === undefined) user.appointmentRequestedAt = null;
    });
    return db;
  } catch (error) {
    console.error(`Impossible de lire ${DB_PATH} :`, error.message);
    process.exit(1);
  }
}

const db = loadDb();

function persistDb() {
  db.meta = {
    ...(db.meta || {}),
    version: db.meta?.version || 1,
    updatedAt: new Date().toISOString(),
  };
  const tmpPath = `${DB_PATH}.tmp`;
  writeFileSync(tmpPath, JSON.stringify(db, null, 2), "utf8");
  try {
    renameSync(tmpPath, DB_PATH);
  } catch {
    // Windows : si le renommage échoue, on remplace explicitement.
    try {
      unlinkSync(DB_PATH);
    } catch {
      /* ignore */
    }
    renameSync(tmpPath, DB_PATH);
  }
}

/* ------------------------------------------------------------------ */
/* Utilitaires                                                         */
/* ------------------------------------------------------------------ */

function publicUser(user) {
  if (!user) return null;
  const { passwordHash, ...rest } = user;
  return rest;
}

function normalizeEmail(email) {
  return String(email || "").trim().toLowerCase();
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  if (typeof stored !== "string" || !stored.includes(":")) return false;
  const [salt, hash] = stored.split(":");
  if (!salt || !hash) return false;
  try {
    const candidate = crypto.scryptSync(password, salt, 64);
    const expected = Buffer.from(hash, "hex");
    return candidate.length === expected.length && crypto.timingSafeEqual(candidate, expected);
  } catch {
    return false;
  }
}

function pruneSessions() {
  const now = Date.now();
  const before = db.sessions.length;
  db.sessions = db.sessions.filter((session) => session.expiresAt > now);
  return db.sessions.length !== before;
}

function createSession(userId) {
  pruneSessions();
  const token = crypto.randomBytes(32).toString("hex");
  db.sessions.push({
    token,
    userId,
    createdAt: new Date().toISOString(),
    expiresAt: Date.now() + SESSION_TTL_MS,
  });
  return token;
}

function getSessionFromRequest(req) {
  const header = req.headers.authorization || "";
  const match = /^Bearer\s+([a-f0-9]{64})$/i.exec(header.trim());
  if (!match) return null;
  const token = match[1].toLowerCase();
  const session = db.sessions.find((item) => item.token === token);
  if (!session) return null;
  if (session.expiresAt <= Date.now()) {
    db.sessions = db.sessions.filter((item) => item.token !== token);
    persistDb();
    return null;
  }
  return session;
}

function getUserFromRequest(req) {
  const session = getSessionFromRequest(req);
  if (!session) return null;
  return db.users.find((user) => user.id === session.userId) || null;
}

function sanitizeText(value, maxLength) {
  return String(value ?? "").trim().slice(0, maxLength);
}

function getCounselor(id) {
  const value = sanitizeText(id, 40).toLowerCase();
  return COUNSELORS.find((counselor) => counselor.id === value) || null;
}

function getLatestAffinity(userId) {
  const latest = db.quizSessions
    .filter((session) => session.userId === userId)
    .sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)))[0];
  if (!latest) return "Non renseignée";
  return latest.topSectorTitle || latest.topSector || "Non renseignée";
}

/**
 * Prévient le service EmailLanding qu'un rendez-vous vient d'être demandé.
 * L'envoi est "best effort" : un échec ne bloque jamais la prise de RDV.
 */
async function notifyAppointment(user, counselor) {
  if (!EMAIL_SERVICE_URL) {
    console.warn("[email] EMAIL_SERVICE_URL non définie : email de rendez-vous non envoyé.");
    return false;
  }

  const payload = {
    nom: user.lastName,
    prenom: user.firstName,
    affinite: getLatestAffinity(user.id),
    email: user.email || "",
    conseiller: counselor ? `${counselor.name} — ${counselor.role}` : "",
  };

  try {
    const response = await fetch(`${EMAIL_SERVICE_URL}/send-appointment`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(EMAIL_REQUEST_TIMEOUT_MS),
    });

    if (!response.ok) {
      const detail = await response.text().catch(() => "");
      console.error(`[email] Échec de l'envoi (${response.status}) : ${detail.slice(0, 300)}`);
      return false;
    }

    return true;
  } catch (error) {
    console.error("[email] Impossible de joindre le service EmailLanding :", error.message);
    return false;
  }
}

/* ------------------------------------------------------------------ */
/* Réponses HTTP                                                       */
/* ------------------------------------------------------------------ */

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": CORS_ORIGIN,
    "Access-Control-Allow-Methods": "GET,POST,PATCH,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Max-Age": "86400",
  };
}

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Content-Length": Buffer.byteLength(body),
    ...corsHeaders(),
  });
  res.end(body);
}

function sendError(res, status, message) {
  sendJson(res, status, { error: message });
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error("Requête trop volumineuse."), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!chunks.length) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(Object.assign(new Error("Corps JSON invalide."), { status: 400 }));
      }
    });
    req.on("error", reject);
  });
}

/* ------------------------------------------------------------------ */
/* API                                                                 */
/* ------------------------------------------------------------------ */

async function handleApi(req, res, pathname) {
  const method = req.method || "GET";

  /* ---- Préflight CORS ---- */
  if (method === "OPTIONS") {
    res.writeHead(204, { ...corsHeaders(), "Content-Length": "0" });
    return res.end();
  }

  /* ---- Données publiques ---- */
  if (method === "GET" && pathname === "/api/health") {
    return sendJson(res, 200, { ok: true, date: new Date().toISOString() });
  }

  if (method === "GET" && pathname === "/api/questions") {
    return sendJson(res, 200, { questions: db.questions });
  }

  if (method === "GET" && pathname === "/api/stages") {
    return sendJson(res, 200, { stages: db.stages });
  }

  if (method === "GET" && pathname === "/api/counselors") {
    return sendJson(res, 200, { counselors: COUNSELORS });
  }

  /* ---- Authentification ---- */
  if (method === "POST" && pathname === "/api/auth/register") {
    const body = await readJsonBody(req);
    const firstName = sanitizeText(body.firstName, 60);
    const lastName = sanitizeText(body.lastName, 60);
    const email = normalizeEmail(body.email);
    const password = String(body.password || "");
    const diploma = DIPLOMAS.includes(body.diploma) ? body.diploma : "Non renseigné";

    if (!firstName) return sendError(res, 400, "Le prénom est obligatoire.");
    if (!lastName) return sendError(res, 400, "Le nom est obligatoire.");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
      return sendError(res, 400, "Adresse email invalide.");
    }
    if (password.length < 6) {
      return sendError(res, 400, "Le mot de passe doit contenir au moins 6 caractères.");
    }
    if (db.users.some((user) => user.email === email)) {
      return sendError(res, 409, "Un compte existe déjà avec cette adresse email.");
    }

    const now = new Date().toISOString();
    const user = {
      id: `u_${crypto.randomBytes(8).toString("hex")}`,
      firstName,
      lastName,
      email,
      passwordHash: hashPassword(password),
      diploma,
      city: "",
      phone: "",
      stageStartDate: "",
      stageEndDate: "",
      appointmentRequested: false,
      appointmentCounselor: null,
      appointmentRequestedAt: null,
      createdAt: now,
      updatedAt: now,
    };

    db.users.push(user);
    const token = createSession(user.id);
    persistDb();
    return sendJson(res, 201, { token, user: publicUser(user) });
  }

  if (method === "POST" && pathname === "/api/auth/login") {
    const body = await readJsonBody(req);
    const email = normalizeEmail(body.email);
    const password = String(body.password || "");
    const user = db.users.find((item) => item.email === email);

    if (!user || !verifyPassword(password, user.passwordHash)) {
      return sendError(res, 401, "Email ou mot de passe incorrect.");
    }

    const token = createSession(user.id);
    persistDb();
    return sendJson(res, 200, { token, user: publicUser(user) });
  }

  if (method === "POST" && pathname === "/api/auth/logout") {
    const session = getSessionFromRequest(req);
    if (session) {
      db.sessions = db.sessions.filter((item) => item.token !== session.token);
      persistDb();
    }
    return sendJson(res, 200, { ok: true });
  }

  /* ---- Routes authentifiées ---- */
  const user = getUserFromRequest(req);
  if (!user) {
    return sendError(res, 401, "Session expirée ou inexistante. Reconnecte-toi.");
  }

  if (method === "GET" && pathname === "/api/me") {
    const applications = db.applications
      .filter((application) => application.userId === user.id)
      .sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)));
    const quizSessions = db.quizSessions
      .filter((session) => session.userId === user.id)
      .sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)));
    return sendJson(res, 200, { user: publicUser(user), applications, quizSessions });
  }

  if (method === "PATCH" && pathname === "/api/me") {
    const body = await readJsonBody(req);

    if (body.firstName !== undefined) {
      const value = sanitizeText(body.firstName, 60);
      if (!value) return sendError(res, 400, "Le prénom ne peut pas être vide.");
      user.firstName = value;
    }
    if (body.lastName !== undefined) {
      const value = sanitizeText(body.lastName, 60);
      if (!value) return sendError(res, 400, "Le nom ne peut pas être vide.");
      user.lastName = value;
    }
    if (body.city !== undefined) {
      user.city = sanitizeText(body.city, 80);
    }
    if (body.phone !== undefined) {
      const value = sanitizeText(body.phone, 30);
      if (value && !/^[0-9+().\s-]{6,30}$/.test(value)) {
        return sendError(res, 400, "Numéro de téléphone invalide.");
      }
      user.phone = value;
    }
    if (body.diploma !== undefined) {
      if (!DIPLOMAS.includes(body.diploma)) {
        return sendError(res, 400, "Diplôme invalide.");
      }
      user.diploma = body.diploma;
    }
    const isValidDateInput = (value) =>
      !value || (/^\d{4}-\d{2}-\d{2}$/.test(value) && !Number.isNaN(Date.parse(value)));

    const nextStageStart = body.stageStartDate !== undefined
      ? String(body.stageStartDate || "").trim()
      : user.stageStartDate || "";
    const nextStageEnd = body.stageEndDate !== undefined
      ? String(body.stageEndDate || "").trim()
      : user.stageEndDate || "";

    if (!isValidDateInput(nextStageStart)) {
      return sendError(res, 400, "Date de début de stage invalide.");
    }
    if (!isValidDateInput(nextStageEnd)) {
      return sendError(res, 400, "Date de fin de stage invalide.");
    }
    if (nextStageStart && nextStageEnd && nextStageEnd < nextStageStart) {
      return sendError(res, 400, "La date de fin de stage doit être postérieure à la date de début.");
    }

    user.stageStartDate = nextStageStart;
    user.stageEndDate = nextStageEnd;

    user.updatedAt = new Date().toISOString();
    persistDb();
    return sendJson(res, 200, { user: publicUser(user) });
  }

  if (method === "POST" && pathname === "/api/me/appointment") {
    if (user.appointmentRequested) {
      return sendError(res, 409, "Tu as déjà demandé un rendez-vous. On te contacte très bientôt !");
    }
    const body = await readJsonBody(req);
    const counselor = getCounselor(body.counselorId);
    if (!counselor) {
      return sendError(res, 400, "Choisis un conseiller pour prendre rendez-vous.");
    }

    user.appointmentRequested = true;
    user.appointmentCounselor = {
      id: counselor.id,
      name: counselor.name,
      role: counselor.role,
    };
    user.appointmentRequestedAt = new Date().toISOString();
    user.updatedAt = new Date().toISOString();
    persistDb();

    // Notification par email (asynchrone : on ne fait pas attendre l'utilisateur).
    notifyAppointment(user, counselor).catch((error) => {
      console.error("[email] Erreur inattendue :", error);
    });

    return sendJson(res, 200, { user: publicUser(user) });
  }

  if (method === "POST" && pathname === "/api/me/quiz-sessions") {
    const body = await readJsonBody(req);
    const answers = Array.isArray(body.answers)
      ? body.answers.slice(0, 50).map((value) => (Number.isInteger(value) ? value : -1))
      : [];
    const recommendations = Array.isArray(body.recommendations)
      ? body.recommendations.filter((value) => typeof value === "string").slice(0, 3)
      : [];
    const topSector = sanitizeText(body.topSector, 40);
    const topSectorTitle = sanitizeText(body.topSectorTitle, 120);

    const quizSession = {
      id: `qs_${crypto.randomBytes(6).toString("hex")}`,
      userId: user.id,
      answers,
      recommendations,
      topSector,
      topSectorTitle,
      createdAt: new Date().toISOString(),
    };
    db.quizSessions.push(quizSession);
    persistDb();
    return sendJson(res, 201, { quizSession });
  }

  if (method === "POST" && pathname === "/api/applications") {
    const body = await readJsonBody(req);
    const stageId = Number(body.stageId);
    const stage = db.stages.find((item) => item.id === stageId);
    if (!stage) return sendError(res, 404, "Cette offre de stage n'existe plus.");

    const alreadyApplied = db.applications.some(
      (application) => application.userId === user.id && application.stageId === stageId
    );
    if (alreadyApplied) {
      return sendError(res, 409, "Tu as déjà postulé à cette offre. Retrouve-la dans ton espace.");
    }

    const application = {
      id: `app_${crypto.randomBytes(6).toString("hex")}`,
      userId: user.id,
      stageId,
      stageTitle: stage.title,
      company: stage.company,
      location: stage.location,
      sectorId: stage.sectorId,
      sectorName: stage.sectorName,
      message: sanitizeText(body.message, 2000),
      status: "envoyee",
      createdAt: new Date().toISOString(),
    };
    db.applications.push(application);
    persistDb();
    return sendJson(res, 201, { application });
  }

  return sendError(res, 404, "Route API inconnue.");
}

/* ------------------------------------------------------------------ */
/* Fichiers statiques                                                  */
/* ------------------------------------------------------------------ */

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".gif": "image/gif",
  ".svg": "image/svg+xml",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
  ".ttf": "font/ttf",
  ".otf": "font/otf",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
};

const PRIVATE_ROOTS = new Set([
  "data",
  "node_modules",
  "src",
  ".git",
  ".vscode",
  "backend",
  "dist",
  "scripts",
  "server.js",
  "package.json",
  "package-lock.json",
  "vite.config.js",
  "netlify.toml",
  "README.md",
]);

function serveStatic(req, res, pathname) {
  if (req.method !== "GET" && req.method !== "HEAD") {
    return sendError(res, 405, "Méthode non autorisée.");
  }

  let relative = pathname;
  if (relative === "/") relative = "/et_apr_s_orientation_et_stages.html";

  let decoded;
  try {
    decoded = decodeURIComponent(relative);
  } catch {
    return sendError(res, 400, "Chemin invalide.");
  }

  const segments = decoded.replace(/\\/g, "/").split("/").filter(Boolean);
  if (!segments.length) return sendError(res, 404, "Fichier introuvable.");
  if (segments.some((segment) => segment === ".." || segment.startsWith("."))) {
    return sendError(res, 404, "Fichier introuvable.");
  }
  if (PRIVATE_ROOTS.has(segments[0])) {
    return sendError(res, 404, "Fichier introuvable.");
  }

  const filePath = path.resolve(ROOT_DIR, ...segments);
  if (filePath !== ROOT_DIR && !filePath.startsWith(ROOT_DIR + path.sep)) {
    return sendError(res, 404, "Fichier introuvable.");
  }

  let stats;
  try {
    stats = statSync(filePath);
  } catch {
    return sendError(res, 404, "Fichier introuvable.");
  }
  if (!stats.isFile()) return sendError(res, 404, "Fichier introuvable.");

  const extension = path.extname(filePath).toLowerCase();
  const headers = {
    "Content-Type": MIME_TYPES[extension] || "application/octet-stream",
    "Content-Length": stats.size,
    "Cache-Control": extension === ".html" ? "no-store" : "no-cache",
  };

  if (req.method === "HEAD") {
    res.writeHead(200, headers);
    return res.end();
  }

  res.writeHead(200, headers);
  createReadStream(filePath)
    .on("error", () => {
      if (!res.headersSent) sendError(res, 500, "Erreur de lecture du fichier.");
      else res.destroy();
    })
    .pipe(res);
}

/* ------------------------------------------------------------------ */
/* Serveur                                                             */
/* ------------------------------------------------------------------ */

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
  const pathname = url.pathname;

  try {
    if (pathname.startsWith("/api/")) {
      await handleApi(req, res, pathname);
      return;
    }
    serveStatic(req, res, pathname);
  } catch (error) {
    console.error(error);
    const status = error?.status || 500;
    const message = status >= 500 ? "Erreur interne du serveur." : error.message;
    if (!res.headersSent) sendError(res, status, message);
    else res.destroy();
  }
});

server.listen(PORT, () => {
  console.log(`Et Après ? est en ligne sur http://localhost:${PORT}`);
  console.log(`API : http://localhost:${PORT}/api/health`);
  console.log(`Base de données : ${DB_PATH}`);
  console.log(`Frontend servi depuis : ${ROOT_DIR}`);
});