const express = require("express");
const cors = require("cors");
const Database = require("better-sqlite3");
const path = require("path");
const fs = require("fs");

const app = express();
const databasePath = path.resolve(
  process.env.CIVIC_DB_PATH || path.join(__dirname, "database", "civic.db")
);
fs.mkdirSync(path.dirname(databasePath), { recursive: true });
const db = new Database(databasePath);
const port = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, "public"), { index: "login.html" }));

// Create complaints table
db.exec(`
CREATE TABLE IF NOT EXISTS complaints (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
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
db.exec("UPDATE complaints SET title = category WHERE title = ''");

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

  const submitComplaint = db.transaction(() => {
    const result = db.prepare(`
      INSERT INTO complaints
      (name, title, category, location, description, urgency,
       department, deadline)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      reporterName, title.trim(), category, location.trim(),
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
  const result = submitComplaint();

  res.json({
    message: "Complaint submitted",
    complaintId: result.lastInsertRowid
  });
});

// Get all complaints
app.get("/api/complaints", (req, res) => {
  const complaints = db.prepare(
    "SELECT * FROM complaints ORDER BY id DESC"
  ).all();

  res.json(complaints);
});

// Get a complaint's public tracking details
app.get("/api/complaints/:id", (req, res) => {
  const complaint = db.prepare(`
    SELECT id, title, name, category, location, description,
           urgency, department, status, created_at, deadline, resolved_at
    FROM complaints
    WHERE id = ?
  `).get(req.params.id);

  if (!complaint) {
    return res.status(404).json({
      error: "Complaint not found"
    });
  }

  res.json(complaint);
});

// Get a complaint's action history
app.get("/api/complaints/:id/history", (req, res) => {
  const complaint = db.prepare(
    "SELECT id FROM complaints WHERE id = ?"
  ).get(req.params.id);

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
  `).all(req.params.id);

  res.json(history);
});

// Update complaint status
app.patch("/api/complaints/:id", (req, res) => {
  const { status } = req.body;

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

app.listen(port, () => {
  console.log(`CivicTrack running at http://localhost:${port}`);
});
