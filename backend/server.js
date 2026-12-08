// =====================================================================
//  VeriFlow backend — server.js
//  Express 5 + MySQL (mysql2/promise) + per-tab sessions + MetaMask wallet linking
//
//  Sessions: NO cookies, NO express-session.
//  Each browser tab gets its own token at login (tab_session), stores it in
//  sessionStorage, and sends it back in the "x-veriflow-tab-session" header.
//  Tokens live in memory, so restarting the server logs everyone out (fine for dev).
// =====================================================================

require("dotenv").config();

const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const mysql = require("mysql2/promise");
const { ethers } = require("ethers");

const app = express();
const PORT = Number(process.env.PORT) || 5000;
const TAB_HEADER = "x-veriflow-tab-session";
const SESSION_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours

// ---------------------------------------------------------------------
// BLOCKCHAIN CONFIG (escrow contract on Sepolia)
// ---------------------------------------------------------------------
const ESCROW_ADDRESS = String(process.env.ESCROW_CONTRACT_ADDRESS || "").trim();
const INR_PER_ETH = Number(process.env.INR_PER_ETH) || 10000000; // demo rate: ₹1,00,00,000 = 1 ETH
const SEPOLIA_CHAIN_ID = 11155111;
const RPC_URL = process.env.SEPOLIA_RPC_URL || "https://ethereum-sepolia-rpc.publicnode.com";
const VERIFY_ONCHAIN = process.env.VERIFY_ONCHAIN !== "false";

const ESCROW_ABI = [
  "function fund(uint256 projectId, address freelancer) payable",
  "function releaseToFreelancer(uint256 projectId)",
  "function resolveDispute(uint256 projectId, bool payFreelancer)",
  "function getEscrow(uint256 projectId) view returns (address client, address freelancer, uint256 amount, uint8 status)",
  "function admin() view returns (address)",
  "function totalLocked() view returns (uint256)",
  "event Funded(uint256 indexed projectId, address indexed client, address indexed freelancer, uint256 amount)",
  "event Released(uint256 indexed projectId, address indexed freelancer, uint256 amount)",
  "event DisputeResolved(uint256 indexed projectId, bool paidFreelancer, address recipient, uint256 amount)",
];
const escrowIface = new ethers.Interface(ESCROW_ABI);

let rpcProvider = null;
const chain = () =>
  (rpcProvider ||= new ethers.JsonRpcProvider(RPC_URL, SEPOLIA_CHAIN_ID, { staticNetwork: true }));

// Same formula is used in the browser, so both sides agree on the exact amount.
const ethForBudget = (budgetInr) => (Number(budgetInr) / INR_PER_ETH).toFixed(6);

class ChainError extends Error {}

/**
 * Checks a transaction on Sepolia: it must be confirmed, successful, sent to OUR
 * escrow contract, and contain the expected event for this project.
 * Returns { args, from } or throws ChainError with a readable message.
 */
async function verifyEscrowTx(txHash, eventName, projectId) {
  if (!ESCROW_ADDRESS) throw new ChainError("Escrow contract address is not configured on the server (.env).");
  if (!VERIFY_ONCHAIN) return null;

  // MetaMask may confirm before the public Sepolia node has indexed the transaction,
  // so wait (up to 45 s) instead of failing immediately.
  let receipt;
  try {
    receipt = await chain().waitForTransaction(txHash, 1, 45000);
  } catch (err) {
    if (err.code === "TIMEOUT") {
      throw new ChainError("Sepolia has not confirmed this transaction yet. Wait a minute and refresh the page — it will sync automatically.");
    }
    throw new ChainError("Could not reach Sepolia to verify the transaction: " + (err.shortMessage || err.message));
  }
  if (!receipt) throw new ChainError("Transaction not found yet. Wait a minute and refresh the page.");
  if (receipt.status !== 1) throw new ChainError("This transaction failed on-chain.");

  for (const log of receipt.logs) {
    if (log.address.toLowerCase() !== ESCROW_ADDRESS.toLowerCase()) continue;
    let parsed;
    try {
      parsed = escrowIface.parseLog(log);
    } catch {
      continue;
    }
    if (parsed?.name === eventName && Number(parsed.args.projectId) === Number(projectId)) {
      return { args: parsed.args, from: receipt.from };
    }
  }
  throw new ChainError(`This transaction is not a ${eventName} event for project #${projectId} on the VeriFlow escrow.`);
}

const sameAddr = (a, b) => String(a || "").toLowerCase() === String(b || "").toLowerCase();

// ---------------------------------------------------------------------
// 1. MIDDLEWARE: CORS + JSON
// ---------------------------------------------------------------------
const allowedOrigins = (process.env.FRONTEND_ORIGIN ||
  "http://127.0.0.1:5500,http://localhost:5500")
  .split(",")
  .map((o) => o.trim())
  .filter(Boolean);

app.use(
  cors({
    origin(origin, cb) {
      // allow tools like Postman (no origin) and the listed frontend origins
      if (!origin || allowedOrigins.includes(origin)) return cb(null, true);
      return cb(new Error(`CORS blocked origin ${origin}. Add it to FRONTEND_ORIGIN in .env`));
    },
    credentials: true,
    allowedHeaders: ["Content-Type", TAB_HEADER],
    methods: ["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
  })
);

app.use(express.json({ limit: "1mb" }));

// ---------------------------------------------------------------------
// 2. DATABASE
// ---------------------------------------------------------------------
const pool = mysql.createPool({
  host: process.env.DB_HOST || "localhost",
  user: process.env.DB_USER || "root",
  password: process.env.DB_PASSWORD || "",
  database: process.env.DB_NAME || "veriflow",
  waitForConnections: true,
  connectionLimit: 10,
  dateStrings: true, // DATE/DATETIME come back as plain strings
});

// The password column may be called password_hash or password in your DB.
// Detected at startup so either works.
let PASSWORD_COL = "password_hash";

async function q(sql, params = []) {
  const [rows] = await pool.query(sql, params);
  return rows;
}

// ---------------------------------------------------------------------
// 3. PER-TAB SESSIONS
// ---------------------------------------------------------------------
const tabSessions = new Map(); // token -> { userId, createdAt }

function createTabSession(userId) {
  const token = crypto.randomBytes(32).toString("hex");
  tabSessions.set(token, { userId, createdAt: Date.now() });
  return token;
}

// Remove expired sessions every 10 minutes
setInterval(() => {
  const now = Date.now();
  for (const [token, s] of tabSessions) {
    if (now - s.createdAt > SESSION_TTL_MS) tabSessions.delete(token);
  }
}, 10 * 60 * 1000).unref();

// Attach req.tabToken / req.userId on every request (if the header is valid)
app.use((req, res, next) => {
  const token = req.get(TAB_HEADER);
  const session = token ? tabSessions.get(token) : null;

  if (session && Date.now() - session.createdAt <= SESSION_TTL_MS) {
    req.tabToken = token;
    req.userId = session.userId;
  } else if (session) {
    tabSessions.delete(token); // expired
  }
  next();
});

// ---------------------------------------------------------------------
// 4. AUTH HELPERS
// ---------------------------------------------------------------------
const USER_FIELDS = "id, name, email, role, wallet_address, created_at";

async function loadUser(id) {
  const rows = await q(`SELECT ${USER_FIELDS} FROM users WHERE id = ?`, [id]);
  return rows[0] || null;
}

// requireAuth("client", "admin") → only those roles; requireAuth() → any logged-in user
function requireAuth(...roles) {
  return async (req, res, next) => {
    if (!req.userId) {
      return res.status(401).json({ success: false, message: "Not logged in." });
    }
    const user = await loadUser(req.userId);
    if (!user) {
      tabSessions.delete(req.tabToken);
      return res.status(401).json({ success: false, message: "Account no longer exists." });
    }
    if (roles.length && !roles.includes(user.role)) {
      return res.status(403).json({ success: false, message: "You do not have access to this action." });
    }
    req.user = user;
    next();
  };
}

const isEmail = (v) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(v || ""));
const isTxHash = (v) => /^0x[0-9a-fA-F]{64}$/.test(String(v || ""));
const isAddress = (v) => /^0x[0-9a-fA-F]{40}$/.test(String(v || ""));
const toId = (v) => {
  const n = Number(v);
  return Number.isInteger(n) && n > 0 ? n : null;
};
const bad = (res, message, code = 400) => res.status(code).json({ success: false, message });

async function logEvent(projectId, actorId, message) {
  try {
    await q("INSERT INTO project_events (project_id, actor_id, message) VALUES (?, ?, ?)", [
      projectId,
      actorId,
      message,
    ]);
  } catch (err) {
    console.warn("Could not log project event:", err.message);
  }
}

// Shared project query (with names, wallets and application count)
const PROJECT_SELECT = `
  SELECT p.*,
         c.name AS client_name, c.wallet_address AS client_wallet,
         f.name AS freelancer_name, f.wallet_address AS freelancer_wallet,
         (SELECT COUNT(*) FROM applications a WHERE a.project_id = p.id) AS application_count,
         (SELECT r.rating FROM reviews r WHERE r.project_id = p.id LIMIT 1) AS review_rating,
         (SELECT r.comment FROM reviews r WHERE r.project_id = p.id LIMIT 1) AS review_comment,
         (SELECT COUNT(*) FROM project_messages m WHERE m.project_id = p.id) AS message_count,
         (SELECT COUNT(*) FROM project_messages m WHERE m.project_id = p.id AND m.sender_role = 'freelancer'
            AND p.disputed_at IS NOT NULL AND m.created_at >= p.disputed_at) AS freelancer_replies,
         (SELECT COUNT(*) FROM project_messages m WHERE m.project_id = p.id AND m.sender_role = 'client'
            AND p.disputed_at IS NOT NULL AND m.created_at >= p.disputed_at) AS client_replies
  FROM projects p
  JOIN users c ON c.id = p.client_id
  LEFT JOIN users f ON f.id = p.freelancer_id
`;

const APPLICATION_SELECT = `
  SELECT a.*,
         p.title AS project_title, p.client_id, p.status AS project_status,
         f.name AS freelancer_name, f.email AS freelancer_email,
         f.wallet_address AS freelancer_wallet
  FROM applications a
  JOIN projects p ON p.id = a.project_id
  JOIN users f ON f.id = a.freelancer_id
`;

async function getProject(id) {
  const rows = await q(`${PROJECT_SELECT} WHERE p.id = ?`, [id]);
  return rows[0] || null;
}

// ---------------------------------------------------------------------
// 5. HEALTH
// ---------------------------------------------------------------------
async function healthHandler(req, res) {
  try {
    await q("SELECT 1");
    res.json({ success: true, status: "ok", database: "Connected", version: "tab-session-v2" });
  } catch (err) {
    res.status(500).json({ success: false, message: "Database not reachable: " + err.message });
  }
}
app.get("/api/health", healthHandler);

// Public settings the frontend needs for MetaMask
app.get("/api/config", (req, res) => {
  res.json({
    success: true,
    escrow_address: ESCROW_ADDRESS || null,
    chain_id: SEPOLIA_CHAIN_ID,
    chain_id_hex: "0x" + SEPOLIA_CHAIN_ID.toString(16),
    inr_per_eth: INR_PER_ETH,
    escrow_abi: ESCROW_ABI,
    verify_onchain: VERIFY_ONCHAIN,
  });
});

// ---------------------------------------------------------------------
// 6. AUTH ROUTES
// ---------------------------------------------------------------------
app.post("/api/auth/register", async (req, res) => {
  const name = String(req.body?.name || "").trim();
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  const role = String(req.body?.role || "");

  if (name.length < 2) return bad(res, "Please enter your full name.");
  if (!isEmail(email)) return bad(res, "Please enter a valid email address.");
  if (password.length < 8) return bad(res, "Password must be at least 8 characters.");
  if (!["client", "freelancer"].includes(role)) return bad(res, "Role must be client or freelancer.");

  const existing = await q("SELECT id FROM users WHERE email = ?", [email]);
  if (existing.length) return bad(res, "An account with this email already exists.", 409);

  const hash = await bcrypt.hash(password, 10);
  await q(`INSERT INTO users (name, email, ${PASSWORD_COL}, role) VALUES (?, ?, ?, ?)`, [
    name,
    email,
    hash,
    role,
  ]);

  res.status(201).json({ success: true, message: "Account created. Please sign in." });
});

app.post("/api/auth/login", async (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");

  if (!email || !password) return bad(res, "Email and password are required.");

  const rows = await q(
    `SELECT id, name, email, role, wallet_address, ${PASSWORD_COL} AS pw FROM users WHERE email = ?`,
    [email]
  );
  const row = rows[0];

  // Passwords inserted manually in phpMyAdmin as plain text will never match a bcrypt compare.
  const ok =
    row && typeof row.pw === "string" && row.pw.startsWith("$2")
      ? await bcrypt.compare(password, row.pw)
      : false;

  if (!ok) return bad(res, "Invalid email or password.", 401);

  // If this tab was already logged in as someone else, drop the old token
  if (req.tabToken) tabSessions.delete(req.tabToken);

  const user = {
    id: row.id,
    name: row.name,
    email: row.email,
    role: row.role,
    wallet_address: row.wallet_address,
  };

  res.json({
    success: true,
    message: "Login successful.",
    user,
    tab_session: createTabSession(user.id),
  });
});

app.get("/api/auth/me", requireAuth(), (req, res) => {
  res.json({ success: true, user: req.user });
});

app.post("/api/auth/logout", (req, res) => {
  if (req.tabToken) tabSessions.delete(req.tabToken);
  res.json({ success: true, message: "Logged out." });
});

// Link a MetaMask wallet: the user signs "Link this wallet to VeriFlow account #<id>"
app.patch("/api/auth/wallet", requireAuth(), async (req, res) => {
  const address = String(req.body?.wallet_address || "");
  const signature = String(req.body?.signature || "");

  if (!isAddress(address)) return bad(res, "Invalid wallet address.");
  if (!signature) return bad(res, "Signature is required.");

  const message = `Link this wallet to VeriFlow account #${req.user.id}`;
  let recovered;
  try {
    recovered = ethers.verifyMessage(message, signature);
  } catch {
    return bad(res, "Invalid signature.");
  }
  if (recovered.toLowerCase() !== address.toLowerCase()) {
    return bad(res, "Signature does not match this wallet.");
  }

  const taken = await q("SELECT id FROM users WHERE LOWER(wallet_address) = LOWER(?) AND id <> ?", [
    address,
    req.user.id,
  ]);
  if (taken.length) return bad(res, "This wallet is already linked to another account.", 409);

  await q("UPDATE users SET wallet_address = ? WHERE id = ?", [address, req.user.id]);
  res.json({ success: true, message: "Wallet linked.", wallet_address: address });
});

// ---------------------------------------------------------------------
// 7. PROJECTS
// ---------------------------------------------------------------------

// Client: own projects. Freelancer: open projects + projects assigned to them. Admin: all.
app.get("/api/projects", requireAuth(), async (req, res) => {
  const { role, id } = req.user;
  let rows;

  if (role === "client") {
    rows = await q(`${PROJECT_SELECT} WHERE p.client_id = ? ORDER BY p.created_at DESC`, [id]);
  } else if (role === "freelancer") {
    rows = await q(
      `${PROJECT_SELECT} WHERE p.status = 'open' OR p.freelancer_id = ? ORDER BY p.created_at DESC`,
      [id]
    );
  } else {
    rows = await q(`${PROJECT_SELECT} ORDER BY p.created_at DESC`);
  }

  res.json({ success: true, projects: rows });
});

app.get("/api/projects/:id", requireAuth(), async (req, res) => {
  const id = toId(req.params.id);
  if (!id) return bad(res, "Invalid project id.");
  const project = await getProject(id);
  if (!project) return bad(res, "Project not found.", 404);
  res.json({ success: true, project });
});

app.post("/api/projects", requireAuth("client"), async (req, res) => {
  const title = String(req.body?.title || "").trim();
  const description = String(req.body?.description || "").trim();
  const skills = String(req.body?.skills || "").trim();
  const budget = Number(req.body?.budget_inr);
  const deadline = String(req.body?.deadline || "").trim() || null;

  if (title.length < 3 || title.length > 120) return bad(res, "Title must be 3–120 characters.");
  if (description.length < 10) return bad(res, "Description must be at least 10 characters.");
  if (!Number.isFinite(budget) || budget <= 0) return bad(res, "Budget must be a positive number.");
  if (deadline && !/^\d{4}-\d{2}-\d{2}$/.test(deadline)) return bad(res, "Invalid deadline date.");

  const result = await q(
    `INSERT INTO projects (client_id, title, description, skills, budget_inr, deadline, status)
     VALUES (?, ?, ?, ?, ?, ?, 'open')`,
    [req.user.id, title, description, skills || null, budget, deadline]
  );

  await logEvent(result.insertId, req.user.id, "Project posted.");
  res.status(201).json({ success: true, message: "Project published.", project_id: result.insertId });
});

// Client (owner) or admin can cancel an OPEN project
app.post("/api/projects/:id/cancel", requireAuth("client", "admin"), async (req, res) => {
  const id = toId(req.params.id);
  const project = id && (await getProject(id));
  if (!project) return bad(res, "Project not found.", 404);
  if (req.user.role === "client" && project.client_id !== req.user.id) return bad(res, "Not your project.", 403);
  if (project.status !== "open") return bad(res, "Only open projects can be cancelled.");

  await q("UPDATE projects SET status = 'cancelled' WHERE id = ?", [id]);
  await q("UPDATE applications SET status = 'rejected' WHERE project_id = ? AND status = 'pending'", [id]);
  await logEvent(id, req.user.id, `Project cancelled by ${req.user.role}.`);
  res.json({ success: true, message: "Project cancelled." });
});

app.get("/api/projects/:id/events", requireAuth(), async (req, res) => {
  const id = toId(req.params.id);
  const project = id && (await getProject(id));
  if (!project) return bad(res, "Project not found.", 404);

  const { role, id: uid } = req.user;
  const involved = role === "admin" || project.client_id === uid || project.freelancer_id === uid;
  if (!involved) return bad(res, "You do not have access to this project's activity.", 403);

  const events = await q(
    `SELECT e.*, u.name AS actor_name
     FROM project_events e LEFT JOIN users u ON u.id = e.actor_id
     WHERE e.project_id = ? ORDER BY e.created_at ASC, e.id ASC`,
    [id]
  );
  res.json({ success: true, events });
});

// ---------------------------------------------------------------------
// 8. APPLICATIONS
// ---------------------------------------------------------------------

// Client: applications to their projects. Freelancer: their own. Admin: all.
// Clients and admins also get a professional summary of each applicant.
app.get("/api/applications", requireAuth(), async (req, res) => {
  const { role, id } = req.user;
  let rows;

  if (role === "client") {
    rows = await q(`${APPLICATION_SELECT} WHERE p.client_id = ? ORDER BY a.created_at DESC`, [id]);
  } else if (role === "freelancer") {
    rows = await q(`${APPLICATION_SELECT} WHERE a.freelancer_id = ? ORDER BY a.created_at DESC`, [id]);
  } else {
    rows = await q(`${APPLICATION_SELECT} ORDER BY a.created_at DESC`);
  }

  if (role !== "freelancer" && rows.length) {
    const summaries = await freelancerSummaries(rows.map((r) => r.freelancer_id));
    rows = rows.map((r) => ({ ...r, freelancer: summaries[r.freelancer_id] || null }));
  }

  res.json({ success: true, applications: rows });
});

// ---------------------------------------------------------------------
// FREELANCER PROFILES + REVIEWS
// ---------------------------------------------------------------------
const PROFILE_FIELDS = [
  "headline", "bio", "skills", "experience_years", "hourly_rate_inr",
  "location", "portfolio_url", "github_url", "linkedin_url",
];

const toNum = (v) => (v === null || v === undefined ? 0 : Number(v));

// Profile + reputation numbers for several freelancers at once (avoids N+1 queries)
async function freelancerSummaries(ids) {
  const unique = [...new Set(ids.map(Number))].filter(Boolean);
  if (!unique.length) return {};
  const ph = unique.map(() => "?").join(",");

  const [people, work, ratings, recent] = await Promise.all([
    q(
      `SELECT u.id, u.name, u.wallet_address, u.created_at AS member_since,
              fp.headline, fp.bio, fp.skills, fp.experience_years, fp.hourly_rate_inr,
              fp.location, fp.portfolio_url, fp.github_url, fp.linkedin_url
       FROM users u LEFT JOIN freelancer_profiles fp ON fp.user_id = u.id
       WHERE u.id IN (${ph})`,
      unique
    ),
    q(
      `SELECT freelancer_id,
              SUM(status = 'completed') AS completed,
              SUM(status = 'refunded') AS refunded,
              SUM(status IN ('assigned','funded','disputed')) AS active,
              SUM(disputed_by IS NOT NULL) AS disputes,
              SUM(CASE WHEN status = 'completed' THEN CAST(COALESCE(escrow_eth,'0') AS DECIMAL(30,18)) ELSE 0 END) AS earned_eth
       FROM projects WHERE freelancer_id IN (${ph}) GROUP BY freelancer_id`,
      unique
    ),
    q(
      `SELECT freelancer_id, AVG(rating) AS avg_rating, COUNT(*) AS review_count
       FROM reviews WHERE freelancer_id IN (${ph}) GROUP BY freelancer_id`,
      unique
    ),
    q(
      `SELECT r.freelancer_id, r.rating, r.comment, r.created_at,
              c.name AS client_name, p.title AS project_title
       FROM reviews r
       JOIN users c ON c.id = r.client_id
       JOIN projects p ON p.id = r.project_id
       WHERE r.freelancer_id IN (${ph})
       ORDER BY r.created_at DESC, r.id DESC`,
      unique
    ),
  ]);

  const out = {};
  for (const p of people) {
    const w = work.find((x) => Number(x.freelancer_id) === p.id) || {};
    const r = ratings.find((x) => Number(x.freelancer_id) === p.id) || {};
    const completed = toNum(w.completed);
    const refunded = toNum(w.refunded);
    const finished = completed + refunded;

    out[p.id] = {
      id: p.id,
      name: p.name,
      headline: p.headline,
      bio: p.bio,
      skills: p.skills,
      experience_years: p.experience_years,
      hourly_rate_inr: p.hourly_rate_inr,
      location: p.location,
      portfolio_url: p.portfolio_url,
      github_url: p.github_url,
      linkedin_url: p.linkedin_url,
      member_since: p.member_since,
      wallet_verified: Boolean(p.wallet_address),
      profile_complete: Boolean(p.headline && p.skills),
      stats: {
        completed,
        active: toNum(w.active),
        disputes: toNum(w.disputes),
        success_rate: finished ? Math.round((completed / finished) * 100) : null,
        earned_eth: Number(toNum(w.earned_eth).toFixed(6)),
        avg_rating: r.avg_rating ? Number(Number(r.avg_rating).toFixed(1)) : null,
        review_count: toNum(r.review_count),
      },
      recent_reviews: recent.filter((x) => Number(x.freelancer_id) === p.id).slice(0, 2),
    };
  }
  return out;
}

// Full public profile (any logged-in user)
app.get("/api/freelancers/:id", requireAuth(), async (req, res) => {
  const id = toId(req.params.id);
  if (!id) return bad(res, "Invalid freelancer id.");

  const user = await loadUser(id);
  if (!user || user.role !== "freelancer") return bad(res, "Freelancer not found.", 404);

  const summary = (await freelancerSummaries([id]))[id];
  const [reviews, completedProjects] = await Promise.all([
    q(
      `SELECT r.rating, r.comment, r.created_at, c.name AS client_name, p.title AS project_title
       FROM reviews r JOIN users c ON c.id = r.client_id JOIN projects p ON p.id = r.project_id
       WHERE r.freelancer_id = ? ORDER BY r.created_at DESC, r.id DESC`,
      [id]
    ),
    q(
      `SELECT p.id, p.title, p.skills, p.budget_inr, p.escrow_eth, p.created_at, c.name AS client_name,
              (SELECT rating FROM reviews r WHERE r.project_id = p.id LIMIT 1) AS rating
       FROM projects p JOIN users c ON c.id = p.client_id
       WHERE p.freelancer_id = ? AND p.status = 'completed'
       ORDER BY p.created_at DESC`,
      [id]
    ),
  ]);

  res.json({ success: true, freelancer: { ...summary, reviews, completed_projects: completedProjects } });
});

// Freelancer edits their own profile
app.put("/api/freelancers/me/profile", requireAuth("freelancer"), async (req, res) => {
  const b = req.body || {};
  const text = (v, max) => {
    const s = String(v ?? "").trim();
    return s ? s.slice(0, max) : null;
  };
  const url = (v) => {
    const s = text(v, 300);
    if (s && !/^https?:\/\//i.test(s)) throw new ChainError("Links must start with http:// or https://");
    return s;
  };
  const num = (v) => (v === "" || v === null || v === undefined ? null : Number(v));

  const profile = {
    headline: text(b.headline, 120),
    bio: text(b.bio, 2000),
    skills: text(b.skills, 500),
    experience_years: num(b.experience_years),
    hourly_rate_inr: num(b.hourly_rate_inr),
    location: text(b.location, 100),
    portfolio_url: url(b.portfolio_url),
    github_url: url(b.github_url),
    linkedin_url: url(b.linkedin_url),
  };

  if (!profile.headline || profile.headline.length < 5) return bad(res, "Add a professional headline (at least 5 characters).");
  if (!profile.skills) return bad(res, "Add at least one skill.");
  if (profile.experience_years !== null && (!Number.isInteger(profile.experience_years) || profile.experience_years < 0 || profile.experience_years > 60)) {
    return bad(res, "Experience must be a whole number of years.");
  }
  if (profile.hourly_rate_inr !== null && (!Number.isFinite(profile.hourly_rate_inr) || profile.hourly_rate_inr < 0)) {
    return bad(res, "Hourly rate must be a positive number.");
  }

  const cols = PROFILE_FIELDS.join(", ");
  const updates = PROFILE_FIELDS.map((f) => `${f} = VALUES(${f})`).join(", ");
  await q(
    `INSERT INTO freelancer_profiles (user_id, ${cols}) VALUES (?, ${PROFILE_FIELDS.map(() => "?").join(", ")})
     ON DUPLICATE KEY UPDATE ${updates}`,
    [req.user.id, ...PROFILE_FIELDS.map((f) => profile[f])]
  );

  res.json({ success: true, message: "Profile saved. Clients will see this when you apply." });
});

// Client rates the freelancer after a completed (paid) project
app.post("/api/projects/:id/review", requireAuth("client"), async (req, res) => {
  const id = toId(req.params.id);
  const rating = Number(req.body?.rating);
  const comment = String(req.body?.comment || "").trim().slice(0, 1000);
  const project = id && (await getProject(id));

  if (!project) return bad(res, "Project not found.", 404);
  if (project.client_id !== req.user.id) return bad(res, "Not your project.", 403);
  if (project.status !== "completed" || !project.freelancer_id) {
    return bad(res, "You can review the freelancer only after the project is completed and paid.");
  }
  if (!Number.isInteger(rating) || rating < 1 || rating > 5) return bad(res, "Rating must be 1 to 5 stars.");
  if (project.review_rating) return bad(res, "You have already reviewed this project.", 409);

  await q(
    "INSERT INTO reviews (project_id, client_id, freelancer_id, rating, comment) VALUES (?, ?, ?, ?, ?)",
    [id, req.user.id, project.freelancer_id, rating, comment || null]
  );
  await logEvent(id, req.user.id, `Client rated the freelancer ${rating}/5.`);
  res.status(201).json({ success: true, message: "Thanks! Your review is now on the freelancer's profile." });
});

// Freelancer applies to an open project using their profile (no proposal text needed)
async function applyHandler(req, res) {
  const projectId = toId(req.params.id ?? req.body?.project_id);
  const note = String(req.body?.proposal || "").trim().slice(0, 2000);
  const rawBudget = req.body?.proposed_budget;
  const proposedBudget =
    rawBudget === undefined || rawBudget === null || rawBudget === "" ? null : Number(rawBudget);

  if (!projectId) return bad(res, "Invalid project id.");
  if (proposedBudget !== null && (!Number.isFinite(proposedBudget) || proposedBudget <= 0)) {
    return bad(res, "Proposed budget must be a positive number.");
  }

  const profile = (await q("SELECT headline, skills FROM freelancer_profiles WHERE user_id = ?", [req.user.id]))[0];
  if (!profile?.headline || !profile?.skills) {
    return bad(res, "Complete your profile (headline and skills) before applying. Clients decide based on it.");
  }

  const project = await getProject(projectId);
  if (!project) return bad(res, "Project not found.", 404);
  if (project.status !== "open") return bad(res, "This project is no longer accepting applications.");

  const dup = await q("SELECT id FROM applications WHERE project_id = ? AND freelancer_id = ?", [
    projectId,
    req.user.id,
  ]);
  if (dup.length) return bad(res, "You have already applied to this project.", 409);

  await q(
    `INSERT INTO applications (project_id, freelancer_id, proposal, proposed_budget, status)
     VALUES (?, ?, ?, ?, 'pending')`,
    [projectId, req.user.id, note, proposedBudget]
  );
  await logEvent(projectId, req.user.id, `${req.user.name} applied.`);
  res.status(201).json({ success: true, message: "Applied! The client will see your profile, rating and reviews." });
}
app.post("/api/projects/:id/apply", requireAuth("freelancer"), applyHandler);
app.post("/api/projects/:id/applications", requireAuth("freelancer"), applyHandler);
app.post("/api/applications", requireAuth("freelancer"), applyHandler);

// Client accepts one application → project becomes "assigned", others rejected
app.post("/api/applications/:id/accept", requireAuth("client"), async (req, res) => {
  const appId = toId(req.params.id);
  const rows = appId ? await q(`${APPLICATION_SELECT} WHERE a.id = ?`, [appId]) : [];
  const application = rows[0];

  if (!application) return bad(res, "Application not found.", 404);
  if (application.client_id !== req.user.id) return bad(res, "Not your project.", 403);
  if (application.project_status !== "open") return bad(res, "This project is no longer open.");
  if (application.status !== "pending") return bad(res, "This application was already processed.");

  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    await conn.query("UPDATE applications SET status = 'accepted' WHERE id = ?", [appId]);
    await conn.query(
      "UPDATE applications SET status = 'rejected' WHERE project_id = ? AND id <> ? AND status = 'pending'",
      [application.project_id, appId]
    );
    await conn.query("UPDATE projects SET freelancer_id = ?, status = 'assigned' WHERE id = ?", [
      application.freelancer_id,
      application.project_id,
    ]);
    await conn.commit();
  } catch (err) {
    await conn.rollback();
    throw err;
  } finally {
    conn.release();
  }

  await logEvent(application.project_id, req.user.id, `Accepted ${application.freelancer_name}'s application.`);
  res.json({ success: true, message: "Application accepted. Fund escrow next." });
});

app.post("/api/applications/:id/reject", requireAuth("client"), async (req, res) => {
  const appId = toId(req.params.id);
  const rows = appId ? await q(`${APPLICATION_SELECT} WHERE a.id = ?`, [appId]) : [];
  const application = rows[0];

  if (!application) return bad(res, "Application not found.", 404);
  if (application.client_id !== req.user.id) return bad(res, "Not your project.", 403);
  if (application.status !== "pending") return bad(res, "This application was already processed.");

  await q("UPDATE applications SET status = 'rejected' WHERE id = ?", [appId]);
  await logEvent(application.project_id, req.user.id, `Rejected ${application.freelancer_name}'s application.`);
  res.json({ success: true, message: "Application rejected." });
});

// ---------------------------------------------------------------------
// 9. ESCROW WORKFLOW
//    The actual payment happens on Sepolia via MetaMask in the browser.
//    These routes only RECORD the confirmed transaction hash.
// ---------------------------------------------------------------------

// Client records the escrow funding transaction
app.post("/api/projects/:id/fund", requireAuth("client"), async (req, res) => {
  const id = toId(req.params.id);
  const txHash = String(req.body?.tx_hash || "");
  const project = id && (await getProject(id));

  if (!project) return bad(res, "Project not found.", 404);
  if (project.client_id !== req.user.id) return bad(res, "Not your project.", 403);
  if (project.status !== "assigned") return bad(res, "Accept a freelancer before funding escrow.");
  if (!isTxHash(txHash)) return bad(res, "Invalid transaction hash.");

  const expectedEth = ethForBudget(project.budget_inr);
  let lockedEth = expectedEth;

  const proof = await verifyEscrowTx(txHash, "Funded", id);
  if (proof) {
    const { args } = proof;
    if (!sameAddr(args.client, req.user.wallet_address)) {
      return bad(res, "Escrow was funded from a wallet that is not linked to your account.");
    }
    if (!sameAddr(args.freelancer, project.freelancer_wallet)) {
      return bad(res, "Escrow names a different freelancer wallet than the one assigned.");
    }
    if (args.amount !== ethers.parseEther(expectedEth)) {
      return bad(res, `Escrow amount ${ethers.formatEther(args.amount)} ETH does not match the required ${expectedEth} ETH.`);
    }
    lockedEth = ethers.formatEther(args.amount);
  }

  await q(
    `UPDATE projects SET status = 'funded', escrow_tx = ?, escrow_eth = ?, work_status = 'not_started'
     WHERE id = ? AND status = 'assigned'`,
    [txHash, lockedEth, id]
  );
  await logEvent(id, req.user.id, `Escrow funded: ${lockedEth} ETH locked in the VeriFlow contract.`);
  res.json({ success: true, message: `Escrow funded. ${lockedEth} ETH is locked until the work is approved.` });
});

// Re-sync the database with the escrow contract (fixes "already funded/released on-chain but not recorded")
app.post("/api/projects/:id/sync-escrow", requireAuth("client", "admin"), async (req, res) => {
  const id = toId(req.params.id);
  const project = id && (await getProject(id));
  if (!project) return bad(res, "Project not found.", 404);
  if (req.user.role === "client" && project.client_id !== req.user.id) return bad(res, "Not your project.", 403);
  if (!ESCROW_ADDRESS) return bad(res, "Escrow contract address is not configured on the server (.env).");

  const contract = new ethers.Contract(ESCROW_ADDRESS, ESCROW_ABI, chain());
  let onchain;
  try {
    onchain = await contract.getEscrow(id);
  } catch (err) {
    return bad(res, "Could not read the escrow contract: " + (err.shortMessage || err.message), 502);
  }
  const [client, freelancer, amount, statusRaw] = onchain;
  const status = Number(statusRaw); // 0 none, 1 funded, 2 released, 3 refunded

  // Find the transaction hash of an event for this project (best effort; public nodes limit log ranges)
  async function findTx(filter) {
    try {
      const latest = await chain().getBlockNumber();
      for (let to = latest; to > Math.max(0, latest - 200000); to -= 40000) {
        const logs = await contract.queryFilter(filter, Math.max(0, to - 39999), to);
        if (logs.length) return logs[logs.length - 1].transactionHash;
      }
    } catch {}
    return null;
  }

  if (status === 0) {
    return res.json({ success: true, synced: false, message: "Nothing is locked on-chain for this project yet." });
  }

  if (project.status === "assigned" && status >= 1) {
    if (!sameAddr(client, project.client_wallet)) return bad(res, "On-chain escrow was funded by a different wallet than this client's linked wallet.");
    if (!sameAddr(freelancer, project.freelancer_wallet)) return bad(res, "On-chain escrow names a different freelancer wallet.");
    if (amount !== ethers.parseEther(ethForBudget(project.budget_inr))) {
      return bad(res, `On-chain amount ${ethers.formatEther(amount)} ETH does not match the required ${ethForBudget(project.budget_inr)} ETH.`);
    }
    const txHash = await findTx(contract.filters.Funded(id));
    const eth = ethers.formatEther(amount);
    await q(
      `UPDATE projects SET status = 'funded', escrow_tx = ?, escrow_eth = ?, work_status = 'not_started'
       WHERE id = ? AND status = 'assigned'`,
      [txHash, eth, id]
    );
    await logEvent(id, req.user.id, `Escrow synced from chain: ${eth} ETH locked.`);
    project.status = "funded";
    project.work_status = "not_started";
    if (status === 1) {
      return res.json({ success: true, synced: true, message: `Synced: ${eth} ETH is locked in escrow for this project.` });
    }
  }

  if (project.status === "funded" && status === 2) {
    const txHash = await findTx(contract.filters.Released(id));
    await q(
      `UPDATE projects SET status = 'completed', work_status = 'approved', release_tx = ? WHERE id = ? AND status = 'funded'`,
      [txHash, id]
    );
    await logEvent(id, req.user.id, "Payment release synced from chain.");
    return res.json({ success: true, synced: true, message: "Synced: payment was already released to the freelancer." });
  }

  res.json({ success: true, synced: false, message: "Records already match the escrow contract." });
});

// Freelancer starts work
app.post("/api/projects/:id/start", requireAuth("freelancer"), async (req, res) => {
  const id = toId(req.params.id);
  const project = id && (await getProject(id));

  if (!project) return bad(res, "Project not found.", 404);
  if (project.freelancer_id !== req.user.id) return bad(res, "This project is not assigned to you.", 403);
  if (project.status !== "funded") return bad(res, "Work can start only after escrow is funded.");

  await q("UPDATE projects SET work_status = 'in_progress' WHERE id = ?", [id]);
  await logEvent(id, req.user.id, "Work started.");
  res.json({ success: true, message: "Work started." });
});

// Freelancer submits work
app.post("/api/projects/:id/submit", requireAuth("freelancer"), async (req, res) => {
  const id = toId(req.params.id);
  const workLink = String(req.body?.work_link || "").trim();
  const workNotes = String(req.body?.work_notes || "").trim();
  const project = id && (await getProject(id));

  if (!project) return bad(res, "Project not found.", 404);
  if (project.freelancer_id !== req.user.id) return bad(res, "This project is not assigned to you.", 403);
  if (project.status !== "funded") return bad(res, "Work can be submitted only on funded projects.");
  if (!["in_progress", "revision_requested"].includes(project.work_status)) {
    return bad(res, project.work_status === "submitted" ? "Work is already submitted and waiting for the client." : "Start the work first.");
  }
  if (!/^https?:\/\//i.test(workLink)) return bad(res, "Please provide a valid delivery link (http/https).");

  const isRevision = project.work_status === "revision_requested";
  await q("UPDATE projects SET work_status = 'submitted', work_link = ?, work_notes = ? WHERE id = ?", [
    workLink,
    workNotes || null,
    id,
  ]);
  await logEvent(id, req.user.id, isRevision ? "Revised work submitted." : "Work submitted for review.");
  await addMessage(id, req.user, "submission",
    `${isRevision ? "Revised delivery" : "Delivery"}: ${workLink}${workNotes ? "\n\n" + workNotes : ""}`);
  res.json({ success: true, message: isRevision ? "Revised work submitted. The client will review it again." : "Work submitted." });
});

// Client asks for changes instead of approving (no admin needed). Money stays locked.
const MAX_REVISIONS = 2;
app.post("/api/projects/:id/request-changes", requireAuth("client"), async (req, res) => {
  const id = toId(req.params.id);
  const notes = String(req.body?.notes || "").trim().slice(0, 2000);
  const days = Math.min(14, Math.max(1, Number(req.body?.days) || 3));
  const project = id && (await getProject(id));

  if (!project) return bad(res, "Project not found.", 404);
  if (project.client_id !== req.user.id) return bad(res, "Not your project.", 403);
  if (project.status !== "funded" || project.work_status !== "submitted") {
    return bad(res, "You can request changes only after the freelancer submits work.");
  }
  if (Number(project.revision_count) >= MAX_REVISIONS) {
    return bad(res, `You have used all ${MAX_REVISIONS} revisions. Approve the work or raise a dispute.`);
  }
  if (notes.length < 10) return bad(res, "Describe the changes you need (at least 10 characters).");

  await q(
    `UPDATE projects SET work_status = 'revision_requested', revision_count = revision_count + 1,
       revision_notes = ?, revision_due = DATE_ADD(CURDATE(), INTERVAL ? DAY)
     WHERE id = ? AND work_status = 'submitted'`,
    [notes, days, id]
  );
  await logEvent(id, req.user.id, `Client requested changes (revision ${Number(project.revision_count) + 1}/${MAX_REVISIONS}).`);
  await addMessage(id, req.user, "revision_request", `Changes requested (due in ${days} day${days > 1 ? "s" : ""}):\n${notes}`);
  res.json({ success: true, message: "Changes requested. The payment stays locked until you approve." });
});

// Client records the payment release transaction
app.post("/api/projects/:id/release", requireAuth("client"), async (req, res) => {
  const id = toId(req.params.id);
  const txHash = String(req.body?.tx_hash || "");
  const project = id && (await getProject(id));

  if (!project) return bad(res, "Project not found.", 404);
  if (project.client_id !== req.user.id) return bad(res, "Not your project.", 403);
  if (project.status !== "funded") return bad(res, "Only funded projects can be released.");
  if (project.work_status !== "submitted") return bad(res, "The freelancer has not submitted work yet.");
  if (!isTxHash(txHash)) return bad(res, "Invalid transaction hash.");

  const proof = await verifyEscrowTx(txHash, "Released", id);
  const paidEth = proof ? ethers.formatEther(proof.args.amount) : project.escrow_eth;

  await q(
    `UPDATE projects SET status = 'completed', work_status = 'approved', release_tx = ?
     WHERE id = ? AND status = 'funded'`,
    [txHash, id]
  );
  await logEvent(id, req.user.id, `Work approved. Contract released ${paidEth} ETH to the freelancer.`);
  res.json({ success: true, message: `Approved! ${paidEth} ETH was sent to the freelancer.` });
});

// Client or freelancer raises a dispute on a funded project
app.post("/api/projects/:id/dispute", requireAuth("client", "freelancer"), async (req, res) => {
  const id = toId(req.params.id);
  const reason = String(req.body?.reason || req.body?.dispute_reason || "").trim();
  const project = id && (await getProject(id));

  if (!project) return bad(res, "Project not found.", 404);
  const involved = project.client_id === req.user.id || project.freelancer_id === req.user.id;
  if (!involved) return bad(res, "You are not part of this project.", 403);
  if (project.status !== "funded") return bad(res, "Disputes can be raised only on funded projects.");
  if (reason.length < 10) return bad(res, "Please describe the dispute (at least 10 characters).");

  await q("UPDATE projects SET status = 'disputed', dispute_reason = ?, disputed_by = ?, disputed_at = NOW() WHERE id = ?", [
    reason,
    req.user.role,
    id,
  ]);
  await logEvent(id, req.user.id, `Dispute raised by ${req.user.role}: ${reason}`);
  await addMessage(id, req.user, "dispute", reason);
  res.json({ success: true, message: "Dispute raised. An admin will review it." });
});

// ---------------------------------------------------------------------
// PROJECT DISCUSSION (client ⇄ freelancer ⇄ admin)
// ---------------------------------------------------------------------
async function addMessage(projectId, user, kind, message) {
  try {
    await q(
      "INSERT INTO project_messages (project_id, sender_id, sender_role, kind, message) VALUES (?, ?, ?, ?, ?)",
      [projectId, user.id, user.role, kind, String(message).slice(0, 4000)]
    );
  } catch (err) {
    console.warn("Could not save project message:", err.message);
  }
}

async function projectForThread(req, res) {
  const id = toId(req.params.id);
  const project = id && (await getProject(id));
  if (!project) {
    bad(res, "Project not found.", 404);
    return null;
  }
  const { role, id: uid } = req.user;
  if (role !== "admin" && project.client_id !== uid && project.freelancer_id !== uid) {
    bad(res, "You are not part of this project.", 403);
    return null;
  }
  return project;
}

app.get("/api/projects/:id/messages", requireAuth(), async (req, res) => {
  const project = await projectForThread(req, res);
  if (!project) return;
  const messages = await q(
    `SELECT m.id, m.sender_id, m.sender_role, m.kind, m.message, m.created_at, u.name AS sender_name
     FROM project_messages m JOIN users u ON u.id = m.sender_id
     WHERE m.project_id = ? ORDER BY m.created_at ASC, m.id ASC`,
    [project.id]
  );
  res.json({ success: true, messages });
});

app.post("/api/projects/:id/messages", requireAuth(), async (req, res) => {
  const project = await projectForThread(req, res);
  if (!project) return;
  const text = String(req.body?.message || "").trim();
  if (!text) return bad(res, "Message cannot be empty.");
  if (["completed", "refunded", "cancelled"].includes(project.status) && req.user.role !== "admin") {
    return bad(res, "This project is closed.");
  }
  const kind = project.status === "disputed" && req.user.role !== project.disputed_by && req.user.role !== "admin"
    ? "response"
    : "message";
  await addMessage(project.id, req.user, kind, text);
  res.status(201).json({ success: true, message: "Message sent." });
});

// ---------------------------------------------------------------------
// 10. ADMIN
// ---------------------------------------------------------------------
app.get("/api/admin/health", requireAuth("admin"), healthHandler);

app.get("/api/admin/users", requireAuth("admin"), async (req, res) => {
  const users = await q(`SELECT ${USER_FIELDS} FROM users ORDER BY created_at DESC`);
  res.json({ success: true, users });
});

app.get("/api/admin/projects", requireAuth("admin"), async (req, res) => {
  const projects = await q(`${PROJECT_SELECT} ORDER BY p.created_at DESC`);
  res.json({ success: true, projects });
});

app.get("/api/admin/applications", requireAuth("admin"), async (req, res) => {
  const applications = await q(`${APPLICATION_SELECT} ORDER BY a.created_at DESC`);
  res.json({ success: true, applications });
});

// Live on-chain escrow state for one project (admin sees the real locked amount)
app.get("/api/admin/projects/:id/chain", requireAuth("admin"), async (req, res) => {
  const id = toId(req.params.id);
  if (!id) return bad(res, "Invalid project id.");
  if (!ESCROW_ADDRESS) return bad(res, "Escrow contract address is not configured on the server (.env).");

  try {
    const contract = new ethers.Contract(ESCROW_ADDRESS, ESCROW_ABI, chain());
    const [client, freelancer, amount, status] = await contract.getEscrow(id);
    const names = ["none", "locked", "released", "refunded"];
    res.json({
      success: true,
      escrow: {
        client,
        freelancer,
        amount_eth: ethers.formatEther(amount),
        status: names[Number(status)] || "unknown",
      },
    });
  } catch (err) {
    bad(res, "Could not read the escrow contract: " + (err.shortMessage || err.message), 502);
  }
});

// Admin orders rework: dispute closes, freelancer must fix and resubmit. Money stays locked.
app.post("/api/admin/projects/:id/rework", requireAuth("admin"), async (req, res) => {
  const id = toId(req.params.id);
  const fixes = String(req.body?.fixes || "").trim().slice(0, 2000);
  const days = Math.min(14, Math.max(1, Number(req.body?.days) || 3));
  const project = id && (await getProject(id));

  if (!project) return bad(res, "Project not found.", 404);
  if (project.status !== "disputed") return bad(res, "This project is not in dispute.");
  if (fixes.length < 10) return bad(res, "List the fixes the freelancer must make (at least 10 characters).");

  await q(
    `UPDATE projects SET status = 'funded', work_status = 'revision_requested',
       revision_notes = ?, revision_due = DATE_ADD(CURDATE(), INTERVAL ? DAY), resolution_note = ?
     WHERE id = ? AND status = 'disputed'`,
    [fixes, days, `Rework ordered: ${fixes}`, id]
  );
  await logEvent(id, req.user.id, `Admin ordered rework (due in ${days} days). Payment stays locked.`);
  await addMessage(id, req.user, "rework_order", `Admin decision: REWORK within ${days} day${days > 1 ? "s" : ""}.\nRequired fixes:\n${fixes}`);
  res.json({ success: true, message: "Rework ordered. The freelancer must fix and resubmit; the payment stays locked." });
});

// Admin records the on-chain dispute decision
app.post("/api/admin/projects/:id/resolve", requireAuth("admin"), async (req, res) => {
  const id = toId(req.params.id);
  const outcome = String(req.body?.outcome || "").toLowerCase();
  const note = String(req.body?.note || "").trim();
  const txHash = String(req.body?.tx_hash || "");
  const project = id && (await getProject(id));

  if (!project) return bad(res, "Project not found.", 404);
  if (project.status !== "disputed") return bad(res, "This project is not in dispute.");
  if (!["freelancer", "client"].includes(outcome)) return bad(res, "Outcome must be freelancer or client.");
  if (!isTxHash(txHash)) return bad(res, "Invalid transaction hash.");

  const proof = await verifyEscrowTx(txHash, "DisputeResolved", id);
  if (proof && proof.args.paidFreelancer !== (outcome === "freelancer")) {
    return bad(res, "The on-chain decision does not match the selected outcome.");
  }

  const newStatus = outcome === "freelancer" ? "completed" : "refunded";
  await q(
    `UPDATE projects
     SET status = ?, resolution_outcome = ?, resolution_note = ?, resolution_tx = ?
     WHERE id = ?`,
    [newStatus, outcome, note || null, txHash, id]
  );
  await logEvent(
    id,
    req.user.id,
    outcome === "freelancer" ? "Dispute resolved: freelancer paid." : "Dispute resolved: client refunded."
  );
  await addMessage(id, req.user, "decision",
    `Admin decision: ${outcome === "freelancer" ? "PAY FREELANCER" : "REFUND CLIENT"}.${note ? "\n" + note : ""}`);
  res.json({ success: true, message: "Resolution recorded." });
});

// ---------------------------------------------------------------------
// 11. 404 + ERROR HANDLER (Express 5 forwards async errors here)
// ---------------------------------------------------------------------
app.use("/api", (req, res) => {
  res.status(404).json({ success: false, message: `No route for ${req.method} ${req.originalUrl}` });
});

app.use((err, req, res, next) => {
  console.error("❌", req.method, req.originalUrl, "-", err.message);
  if (String(err.message).startsWith("CORS blocked")) {
    return res.status(403).json({ success: false, message: err.message });
  }
  if (err instanceof ChainError) {
    return res.status(400).json({ success: false, message: err.message });
  }
  const isDbColumnError = err.code === "ER_BAD_FIELD_ERROR" || err.code === "ER_NO_SUCH_TABLE";
  res.status(500).json({
    success: false,
    message: isDbColumnError ? `Database schema mismatch: ${err.sqlMessage}` : "Server error. Check the backend terminal.",
  });
});

// ---------------------------------------------------------------------
// 12. STARTUP: check DB + schema, then listen
// ---------------------------------------------------------------------
const EXPECTED_COLUMNS = {
  users: ["id", "name", "email", "role", "wallet_address", "created_at"],
  projects: [
    "id", "client_id", "freelancer_id", "title", "description", "skills", "budget_inr",
    "deadline", "status", "work_status", "work_link", "work_notes", "escrow_tx", "release_tx",
    "dispute_reason", "resolution_outcome", "resolution_note", "resolution_tx", "created_at",
    "escrow_eth", "disputed_by", "revision_count", "revision_notes", "revision_due", "disputed_at",
  ],
  project_messages: ["id", "project_id", "sender_id", "sender_role", "kind", "message", "created_at"],
  applications: ["id", "project_id", "freelancer_id", "proposal", "proposed_budget", "status", "created_at"],
  project_events: ["id", "project_id", "actor_id", "message", "created_at"],
  freelancer_profiles: ["user_id", "headline", "bio", "skills", "experience_years", "hourly_rate_inr", "location", "portfolio_url", "github_url", "linkedin_url"],
  reviews: ["id", "project_id", "client_id", "freelancer_id", "rating", "comment", "created_at"],
};

async function checkSchema() {
  const rows = await q(
    `SELECT TABLE_NAME AS t, COLUMN_NAME AS c FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE()`
  );
  const have = {};
  for (const { t, c } of rows) (have[t] ||= new Set()).add(c);

  // password column name
  if (have.users?.has("password_hash")) PASSWORD_COL = "password_hash";
  else if (have.users?.has("password")) PASSWORD_COL = "password";
  else console.warn("⚠️  users table has no password_hash or password column.");

  let allGood = true;
  for (const [table, cols] of Object.entries(EXPECTED_COLUMNS)) {
    if (!have[table]) {
      console.warn(`⚠️  Missing table: ${table}`);
      allGood = false;
      continue;
    }
    const missing = cols.filter((c) => !have[table].has(c));
    if (missing.length) {
      console.warn(`⚠️  ${table} is missing columns: ${missing.join(", ")}`);
      allGood = false;
    }
  }
  console.log(
    allGood
      ? `✅ Database schema matches (password column: ${PASSWORD_COL})`
      : "⚠️  Schema differences found above. Login works if the users table is OK; other features need those columns."
  );
}

app.listen(PORT, "127.0.0.1", async () => {
  console.log(`🚀 VeriFlow backend running at http://127.0.0.1:${PORT}`);
  console.log(`   Allowed frontend origins: ${allowedOrigins.join(", ")}`);
  console.log(
    ESCROW_ADDRESS
      ? `⛓️  Escrow contract: ${ESCROW_ADDRESS} (Sepolia) · rate ₹${INR_PER_ETH.toLocaleString("en-IN")} = 1 ETH · on-chain checks ${VERIFY_ONCHAIN ? "ON" : "OFF"}`
      : "⚠️  ESCROW_CONTRACT_ADDRESS is not set in .env — funding/approval will not work until you add it."
  );
  try {
    await q("SELECT 1");
    console.log("✅ MySQL database connected");
    await checkSchema();
  } catch (err) {
    console.error("❌ MySQL connection failed:", err.message);
  }
});
