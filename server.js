const express = require("express");
const Database = require("better-sqlite3");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

const app = express();
const databasePath = path.resolve(
  process.env.CIVIC_DB_PATH || path.join(__dirname, "database", "civic.db")
);
fs.mkdirSync(path.dirname(databasePath), { recursive: true });
const db = new Database(databasePath);
const port = process.env.PORT || 3000;
const sessionSecret = process.env.SESSION_SECRET || "";
const adminUsername = process.env.ADMIN_USERNAME || "";
const adminPassword = process.env.ADMIN_PASSWORD || "";
const sessionDurationMs = 8 * 60 * 60 * 1000;
const loginAttempts = new Map();

if (process.env.NODE_ENV === "production") {
  if (sessionSecret.length < 32 || !adminUsername || !adminPassword) {
    throw new Error(
      "Production requires SESSION_SECRET (32+ characters), ADMIN_USERNAME, and ADMIN_PASSWORD."
    );
  }
}

app.use(express.json({ limit: "16kb" }));
app.set("trust proxy", 1);
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  next();
});
app.use(express.static(path.join(__dirname, "public"), { index: "login.html" }));

app.post("/api/auth/login", (req, res) => {
  if (!adminUsername || !adminPassword || sessionSecret.length < 32) {
    return res.status(503).json({
      error: "Administrator credentials are not configured on the server."
    });
  }

  const clientIp = req.ip || req.socket.remoteAddress || "unknown";
  const now = Date.now();
  for (const [ip, attempt] of loginAttempts) {
    if (attempt.resetAt <= now) {
      loginAttempts.delete(ip);
    }
  }
  const attempt = loginAttempts.get(clientIp);
  if (attempt && attempt.count >= 8) {
    res.setHeader("Retry-After", String(Math.ceil((attempt.resetAt - now) / 1000)));
    return res.status(429).json({
      error: "Too many sign-in attempts. Please wait and try again."
    });
  }

  const body = req.body || {};
  const username = typeof body.username === "string" ? body.username : "";
  const password = typeof body.password === "string" ? body.password : "";
  if (!safeEqualText(username, adminUsername) ||
      !safeEqualText(password, adminPassword)) {
    const previous = loginAttempts.get(clientIp);
    loginAttempts.set(clientIp, {
      count: previous ? previous.count + 1 : 1,
      resetAt: previous ? previous.resetAt : now + 15 * 60 * 1000
    });
    return res.status(401).json({ error: "Invalid username or password." });
  }

  loginAttempts.delete(clientIp);
  const expiresAt = Date.now() + sessionDurationMs;
  setAdminCookie(res, expiresAt);
  res.json({ message: "Signed in", username: adminUsername });
});

app.get("/api/auth/session", requireAdmin, (req, res) => {
  res.json({ authenticated: true, username: adminUsername });
});

app.post("/api/auth/logout", requireAdmin, (req, res) => {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  res.setHeader(
    "Set-Cookie",
    `civictrack_admin=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secure}`
  );
  res.json({ message: "Signed out" });
});

// Create complaints table
db.exec(`
CREATE TABLE IF NOT EXISTS complaints (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tracking_code TEXT,
  name TEXT NOT NULL,
  title TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL,
  location TEXT NOT NULL,
  description TEXT NOT NULL,
  urgency TEXT NOT NULL DEFAULT 'Medium',
  department TEXT NOT NULL,
  status TEXT DEFAULT 'Pending',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  deadline TEXT,
  resolved_at TEXT
);

CREATE TABLE IF NOT EXISTS complaint_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  complaint_id INTEGER NOT NULL,
  action TEXT NOT NULL,
  description TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (complaint_id) REFERENCES complaints(id) ON DELETE CASCADE
);

INSERT INTO complaint_history
  (complaint_id, action, description, status, created_at)
SELECT
  complaints.id,
  'Complaint Registered',
  'Complaint received through CivicTrack.',
  complaints.status,
  complaints.created_at
FROM complaints
WHERE NOT EXISTS (
  SELECT 1
  FROM complaint_history
  WHERE complaint_history.complaint_id = complaints.id
);
`);

const complaintColumns = new Set(
  db.pragma("table_info(complaints)").map((column) => column.name)
);
if (!complaintColumns.has("title")) {
  db.exec("ALTER TABLE complaints ADD COLUMN title TEXT NOT NULL DEFAULT ''");
}
if (!complaintColumns.has("urgency")) {
  db.exec("ALTER TABLE complaints ADD COLUMN urgency TEXT NOT NULL DEFAULT 'Medium'");
}
if (!complaintColumns.has("tracking_code")) {
  db.exec("ALTER TABLE complaints ADD COLUMN tracking_code TEXT");
}
db.exec("UPDATE complaints SET title = category WHERE title = ''");
const findTrackingCode = db.prepare(
  "SELECT 1 FROM complaints WHERE tracking_code = ?"
);
const updateTrackingCode = db.prepare(
  "UPDATE complaints SET tracking_code = ? WHERE id = ?"
);
const missingTrackingCodes = db.prepare(`
  SELECT id FROM complaints WHERE tracking_code IS NULL OR tracking_code = ''
`).all();
missingTrackingCodes.forEach(({ id }) => {
  let trackingCode = generateTrackingCode();
  while (findTrackingCode.get(trackingCode)) {
    trackingCode = generateTrackingCode();
  }
  updateTrackingCode.run(trackingCode, id);
});
db.exec(`
  CREATE UNIQUE INDEX IF NOT EXISTS idx_complaints_tracking_code
  ON complaints(tracking_code)
`);

function generateTrackingCode() {
  return `CT-${crypto.randomBytes(16).toString("hex").toUpperCase()}`;
}

function safeEqualText(first, second) {
  const firstBuffer = Buffer.from(first, "utf8");
  const secondBuffer = Buffer.from(second, "utf8");
  return firstBuffer.length === secondBuffer.length &&
    crypto.timingSafeEqual(firstBuffer, secondBuffer);
}

function sessionSignature(expiresAt) {
  return crypto.createHmac("sha256", sessionSecret)
    .update(expiresAt)
    .digest("base64url");
}

function hasAdminSession(req) {
  const cookieHeader = req.headers.cookie || "";
  const sessionCookie = cookieHeader.split(";")
    .map((cookie) => cookie.trim())
    .find((cookie) => cookie.startsWith("civictrack_admin="));
  if (!sessionCookie) {
    return false;
  }

  const token = sessionCookie.slice("civictrack_admin=".length);
  const [expiresAt, signature, ...extraParts] = token.split(".");
  if (extraParts.length || !/^\d+$/.test(expiresAt) ||
      Number(expiresAt) <= Date.now() || !signature) {
    return false;
  }

  return safeEqualText(signature, sessionSignature(expiresAt));
}

function requireAdmin(req, res, next) {
  if (!hasAdminSession(req)) {
    return res.status(401).json({ error: "Administrator sign-in required" });
  }
  next();
}

function setAdminCookie(res, expiresAt) {
  const signature = sessionSignature(String(expiresAt));
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  res.setHeader(
    "Set-Cookie",
    `civictrack_admin=${expiresAt}.${signature}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${sessionDurationMs / 1000}${secure}`
  );
}

// Submit a complaint
app.post("/api/complaints", (req, res) => {
  const body = req.body || {};
  const {
    name, title, category, location, description, urgency
  } = body;

  if (![title, category, location, description].every(
    (value) => typeof value === "string" && value.trim()
  )) {
    return res.status(400).json({
      error: "Issue title, category, location, and description are required"
    });
  }

  const allowedCategories = [
    "Streetlight", "Road Damage", "Garbage", "Blocked Drain", "Other"
  ];
  if (!allowedCategories.includes(category)) {
    return res.status(400).json({ error: "Invalid issue category" });
  }

  if (name != null && typeof name !== "string") {
    return res.status(400).json({
      error: "Name must be text"
    });
  }

  const allowedUrgencies = ["Low", "Medium", "High", "Urgent"];
  if (urgency && !allowedUrgencies.includes(urgency)) {
    return res.status(400).json({
      error: "Invalid urgency level"
    });
  }

  const reporterName = typeof name === "string" && name.trim()
    ? name.trim()
    : "Anonymous";
  const departments = {
    "Streetlight": "Electrical Department",
    "Road Damage": "Road Department",
    "Garbage": "Sanitation Department",
    "Blocked Drain": "Drainage Department"
  };

  const department =
    departments[category] || "General Department";

  const deadline = new Date(
    Date.now() + 72 * 60 * 60 * 1000
  ).toISOString();
  let trackingCode = generateTrackingCode();
  while (findTrackingCode.get(trackingCode)) {
    trackingCode = generateTrackingCode();
  }

  const submitComplaint = db.transaction(() => {
    const result = db.prepare(`
      INSERT INTO complaints
      (tracking_code, name, title, category, location, description, urgency,
       department, deadline)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      trackingCode, reporterName, title.trim(), category, location.trim(),
      description.trim(), urgency || "Medium", department, deadline
    );

    db.prepare(`
      INSERT INTO complaint_history
      (complaint_id, action, description, status)
      VALUES (?, ?, ?, ?)
    `).run(
      result.lastInsertRowid,
      "Complaint Registered",
      "Complaint received through CivicTrack.",
      "Pending"
    );

    return result;
  });
  submitComplaint();

  res.json({
    message: "Complaint submitted",
    trackingCode
  });
});

// Public dashboard exposes only non-identifying summary fields.
app.get("/api/complaints", (req, res) => {
  const complaints = db.prepare(
    `SELECT category, urgency, status, created_at, deadline, resolved_at
     FROM complaints ORDER BY id DESC`
  ).all();

  res.json(complaints);
});

app.get("/api/admin/complaints", requireAdmin, (req, res) => {
  const complaints = db.prepare(
    "SELECT * FROM complaints ORDER BY id DESC"
  ).all();
  res.json(complaints);
});

// Get a complaint's public tracking details
app.get("/api/complaints/:trackingCode", (req, res) => {
  const complaint = db.prepare(`
    SELECT tracking_code, title, category, location, description,
           urgency, department, status, created_at, deadline, resolved_at
    FROM complaints
    WHERE tracking_code = ?
  `).get(req.params.trackingCode.toUpperCase());

  if (!complaint) {
    return res.status(404).json({
      error: "Complaint not found"
    });
  }

  res.json(complaint);
});

// Get a complaint's action history
app.get("/api/complaints/:trackingCode/history", (req, res) => {
  const complaint = db.prepare(
    "SELECT id FROM complaints WHERE tracking_code = ?"
  ).get(req.params.trackingCode.toUpperCase());

  if (!complaint) {
    return res.status(404).json({
      error: "Complaint not found"
    });
  }

  const history = db.prepare(`
    SELECT action, description, status, created_at
    FROM complaint_history
    WHERE complaint_id = ?
    ORDER BY id ASC
  `).all(complaint.id);

  res.json(history);
});

// Update complaint status
app.patch("/api/complaints/:id", requireAdmin, (req, res) => {
  const { status } = req.body || {};

  const allowed = [
    "Pending", "Assigned", "In Progress",
    "Resolved", "Rejected"
  ];

  if (!allowed.includes(status)) {
    return res.status(400).json({
      error: "Invalid status"
    });
  }

  const complaint = db.prepare(`
    SELECT id, status, resolved_at, department
    FROM complaints
    WHERE id = ?
  `).get(req.params.id);

  if (!complaint) {
    return res.status(404).json({
      error: "Complaint not found"
    });
  }

  const statusChanged = complaint.status !== status;
  const resolvedAt = status === "Resolved"
    ? (complaint.status === "Resolved"
      ? complaint.resolved_at
      : new Date().toISOString())
    : null;
  const actions = {
    Pending: {
      action: "Complaint Reopened",
      description: "The complaint was moved back to pending."
    },
    Assigned: {
      action: "Forwarded to Department",
      description: `The complaint was forwarded to ${complaint.department}.`
    },
    "In Progress": {
      action: "Work In Progress",
      description: "Work on the complaint was marked as in progress."
    },
    Resolved: {
      action: "Complaint Resolved",
      description: "The complaint was marked as resolved."
    },
    Rejected: {
      action: "Complaint Rejected",
      description: "The complaint was marked as rejected."
    }
  };

  const updateStatus = db.transaction(() => {
    db.prepare(`
      UPDATE complaints
      SET status = ?,
          resolved_at = ?
      WHERE id = ?
    `).run(status, resolvedAt, req.params.id);

    if (statusChanged) {
      db.prepare(`
        INSERT INTO complaint_history
        (complaint_id, action, description, status)
        VALUES (?, ?, ?, ?)
      `).run(
        complaint.id,
        actions[status].action,
        actions[status].description,
        status
      );
    }
  });
  updateStatus();

  res.json({ message: "Status updated" });
});

app.get("/healthz", (req, res) => {
  db.prepare("SELECT 1").get();
  res.json({ status: "ok" });
});

app.listen(port, () => {
  console.log(`CivicTrack running at http://localhost:${port}`);
});
