const path = require("path");
const ROOT = path.join(__dirname, "..");
require("dotenv").config({ path: path.join(ROOT, ".env") });

const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const multer = require("multer");
const crypto = require("crypto");
const fs = require("fs");

const db = require("./db");
const {
  STATUS_LABELS, SqliteSessionStore, loadLocals, attachCsrf, csrfProtection, requireAuth, requireRole
} = require("./middleware");

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const PRODUCTION = process.env.NODE_ENV === "production";
const UPLOAD_DIR = path.join(ROOT, "uploads");
const MAX_MB = Number(process.env.MAX_UPLOAD_MB) || 5;

const CATEGORIES = ["Classroom", "Wi-Fi", "Electricity", "Water & Sanitation", "Library", "Laboratory", "Other"];
const PRIORITIES = ["low", "medium", "high"];
const STATUSES = Object.keys(STATUS_LABELS);

fs.mkdirSync(UPLOAD_DIR, { recursive: true });

if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  throw new Error(".env mein SESSION_SECRET kam se kam 32 characters ka hona chahiye.");
}

if (PRODUCTION) app.set("trust proxy", 1);
app.disable("x-powered-by");
app.set("view engine", "ejs");
app.set("views", path.join(ROOT, "views"));

// Local http testing (phone se bhi) mein CSS load ho, isliye https upgrade sirf production mein
app.use(helmet({
  contentSecurityPolicy: {
    directives: { upgradeInsecureRequests: PRODUCTION ? [] : null }
  },
  hsts: PRODUCTION
}));

app.use("/css", express.static(path.join(ROOT, "public/css")));
app.use("/js", express.static(path.join(ROOT, "public/js")));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));

app.use(session({
  store: new SqliteSessionStore(),
  name: "campuspulse.sid",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: PRODUCTION, sameSite: "lax", maxAge: 8 * 60 * 60 * 1000 }
}));

app.use(loadLocals);
app.use(attachCsrf);

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: "Too many attempts. Please try again later."
});

const IMAGE_TYPES = {
  "image/jpeg": [".jpg", ".jpeg"],
  "image/png": [".png"],
  "image/webp": [".webp"]
};

const upload = multer({
  storage: multer.diskStorage({
    destination: UPLOAD_DIR,
    filename: (req, file, cb) =>
      cb(null, crypto.randomUUID() + path.extname(file.originalname).toLowerCase())
  }),
  limits: { fileSize: MAX_MB * 1024 * 1024, files: 1, fields: 10 },
  fileFilter: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    if (!IMAGE_TYPES[file.mimetype]?.includes(ext)) {
      return cb(new Error("Only JPG, PNG and WEBP images are allowed."));
    }
    cb(null, true);
  }
});

/* ---------- Helpers ---------- */

function flash(req, type, message) {
  req.session.flash = { type, message };
}

function clean(value, max) {
  return String(value || "").trim().slice(0, max);
}

function removeUpload(file) {
  if (file) fs.unlink(file.path, () => {});
}

// File ka naam aur type fake ho sakta hai, isliye andar ke shuruaati bytes bhi check karte hain
function looksLikeImage(filePath) {
  const buf = Buffer.alloc(12);
  const fd = fs.openSync(filePath, "r");
  fs.readSync(fd, buf, 0, 12, 0);
  fs.closeSync(fd);

  const jpg = buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
  const png = buf.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
  const webp = buf.toString("ascii", 0, 4) === "RIFF" && buf.toString("ascii", 8, 12) === "WEBP";
  return jpg || png || webp;
}

const ISSUE_SELECT = `
  SELECT issues.*,
    creator.name AS creator_name,
    assignee.name AS assignee_name,
    (SELECT COUNT(*) FROM supports WHERE issue_id = issues.id) AS support_count,
    (SELECT COUNT(*) FROM volunteers WHERE issue_id = issues.id) AS volunteer_count
  FROM issues
  JOIN users creator ON creator.id = issues.created_by
  LEFT JOIN users assignee ON assignee.id = issues.assigned_to
`;

function listIssues(where = "", params = [], limit = 100) {
  return db.prepare(`${ISSUE_SELECT} ${where} ORDER BY issues.created_at DESC, issues.id DESC LIMIT ${Number(limit)}`)
    .all(...params);
}

function countStats(where = "", params = []) {
  return db.prepare(`
    SELECT COUNT(*) AS total,
      COALESCE(SUM(status = 'resolved'), 0) AS resolved,
      COALESCE(SUM(status = 'reported'), 0) AS pending,
      COALESCE(SUM(status IN ('assigned','in_progress')), 0) AS active
    FROM issues ${where}
  `).get(...params);
}

function addHistory(issueId, userId, oldStatus, newStatus, note) {
  db.prepare(`
    INSERT INTO issue_history (issue_id, user_id, old_status, new_status, note)
    VALUES (?, ?, ?, ?, ?)
  `).run(issueId, userId, oldStatus, newStatus, note || null);
}

function canUpdate(user, issue) {
  return user.role === "admin" || (user.role === "staff" && issue.assigned_to === user.id);
}

function notFound(res) {
  return res.status(404).render("error", { title: "Not found", message: "This page does not exist." });
}

// /issues/:id wale sabhi routes ke liye issue pehle hi load kar lo
app.param("id", (req, res, next, id) => {
  if (!req.path.startsWith("/issues/")) return next();
  if (!req.user) return requireAuth(req, res, next);
  req.issue = db.prepare(`${ISSUE_SELECT} WHERE issues.id = ?`).get(Number(id) || 0);
  if (!req.issue) return notFound(res);
  next();
});

function startSession(req, res, next, userId) {
  req.session.regenerate((err) => {
    if (err) return next(err);
    req.session.userId = userId;
    res.redirect("/dashboard");
  });
}

/* ---------- Home and auth ---------- */

app.get("/", (req, res) => {
  res.render("home", { title: "Home", stats: countStats(), latestIssues: listIssues("", [], 6) });
});

app.get("/register", (req, res) => {
  if (req.user) return res.redirect("/dashboard");
  res.render("register", { title: "Create account" });
});

app.post("/register", authLimiter, csrfProtection, async (req, res, next) => {
  try {
    const name = clean(req.body.name, 80);
    const email = clean(req.body.email, 150).toLowerCase();
    const password = String(req.body.password || "");

    if (name.length < 2 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      flash(req, "error", "Please enter a valid name and email.");
      return res.redirect("/register");
    }
    if (password.length < 10 || Buffer.byteLength(password) > 72) {
      flash(req, "error", "Password must be between 10 and 72 characters.");
      return res.redirect("/register");
    }

    const hash = await bcrypt.hash(password, 12);
    const reserved = email === process.env.ADMIN_EMAIL?.trim().toLowerCase();
    const result = reserved ? { changes: 0 } : db.prepare(
      "INSERT OR IGNORE INTO users (name, email, password_hash) VALUES (?, ?, ?)"
    ).run(name, email, hash);

    if (!result.changes) {
      flash(req, "error", "This email cannot be used. Try logging in.");
      return res.redirect("/register");
    }
    startSession(req, res, next, Number(result.lastInsertRowid));
  } catch (err) {
    next(err);
  }
});

app.get("/login", (req, res) => {
  if (req.user) return res.redirect("/dashboard");
  res.render("login", { title: "Login" });
});

app.post("/login", authLimiter, csrfProtection, async (req, res, next) => {
  try {
    const email = clean(req.body.email, 150).toLowerCase();
    const user = db.prepare("SELECT id, password_hash FROM users WHERE email = ?").get(email);

    if (!user || !(await bcrypt.compare(String(req.body.password || ""), user.password_hash))) {
      flash(req, "error", "Incorrect email or password.");
      return res.redirect("/login");
    }
    startSession(req, res, next, user.id);
  } catch (err) {
    next(err);
  }
});

app.post("/logout", csrfProtection, requireAuth, (req, res, next) => {
  req.session.destroy((err) => {
    if (err) return next(err);
    res.clearCookie("campuspulse.sid");
    res.redirect("/");
  });
});

/* ---------- Dashboard and issues ---------- */

app.get("/dashboard", requireAuth, (req, res) => {
  const { id, role } = req.user;
  const where = role === "admin" ? "" : role === "staff" ? "WHERE assigned_to = ?" : "WHERE created_by = ?";
  const params = role === "admin" ? [] : [id];

  const activities = db.prepare(`
    SELECT issue_id, title, what, at FROM (
      SELECT c.issue_id, i.title, 'You commented' AS what, c.created_at AS at
      FROM comments c JOIN issues i ON i.id = c.issue_id WHERE c.user_id = @id
      UNION ALL
      SELECT h.issue_id, i.title, 'Status: ' || h.new_status, h.created_at
      FROM issue_history h JOIN issues i ON i.id = h.issue_id
      WHERE h.user_id = @id OR i.created_by = @id
    ) ORDER BY at DESC LIMIT 8
  `).all({ id });

  res.render("dashboard", {
    title: "Dashboard",
    stats: countStats(where, params),
    issues: listIssues(where, params, 10),
    recent: listIssues("", [], 4),
    activities
  });
});

app.get("/issues", requireAuth, (req, res) => {
  const filters = {
    search: clean(req.query.search, 100),
    status: clean(req.query.status, 30),
    category: clean(req.query.category, 50)
  };
  const conditions = [];
  const params = [];

  if (filters.search) {
    conditions.push("(issues.title LIKE ? OR issues.description LIKE ? OR issues.location LIKE ?)");
    params.push(...Array(3).fill(`%${filters.search}%`));
  }
  if (STATUSES.includes(filters.status)) {
    conditions.push("issues.status = ?");
    params.push(filters.status);
  }
  if (CATEGORIES.includes(filters.category)) {
    conditions.push("issues.category = ?");
    params.push(filters.category);
  }

  const where = conditions.length ? `WHERE ${conditions.join(" AND ")}` : "";
  res.render("issues", {
    title: "Campus issues",
    issues: listIssues(where, params),
    filters,
    categories: CATEGORIES
  });
});

app.get("/issues/new", requireAuth, (req, res) => {
  res.render("new-issue", {
    title: "Report an issue",
    categories: CATEGORIES,
    priorities: PRIORITIES,
    maxMb: MAX_MB
  });
});

// multipart form mein _csrf tabhi milta hai jab multer pehle chale
app.post("/issues", requireAuth, upload.single("image"), csrfProtection, (req, res, next) => {
  try {
    const title = clean(req.body.title, 120);
    const description = clean(req.body.description, 2000);
    const location = clean(req.body.location, 120);
    const { category, priority } = req.body;

    if (title.length < 5 || description.length < 10 || location.length < 2 ||
        !CATEGORIES.includes(category) || !PRIORITIES.includes(priority)) {
      removeUpload(req.file);
      flash(req, "error", "Title (5+), description (10+), location, category and priority are required.");
      return res.redirect("/issues/new");
    }
    if (req.file && !looksLikeImage(req.file.path)) {
      removeUpload(req.file);
      flash(req, "error", "The selected file is not a real image.");
      return res.redirect("/issues/new");
    }

    const id = db.transaction(() => {
      const result = db.prepare(`
        INSERT INTO issues (title, description, category, location, priority, image_name, created_by)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `).run(title, description, category, location, priority, req.file?.filename || null, req.user.id);
      addHistory(result.lastInsertRowid, req.user.id, null, "reported", "Issue reported");
      return result.lastInsertRowid;
    })();

    flash(req, "success", "Issue reported successfully.");
    res.redirect(`/issues/${id}`);
  } catch (err) {
    removeUpload(req.file);
    next(err);
  }
});

app.get("/issues/:id", requireAuth, (req, res) => {
  const { issue, user } = req;

  res.render("issue-detail", {
    title: issue.title,
    issue,
    comments: db.prepare(`
      SELECT comments.*, users.name, users.role FROM comments
      JOIN users ON users.id = comments.user_id
      WHERE issue_id = ? ORDER BY comments.id
    `).all(issue.id),
    history: db.prepare(`
      SELECT issue_history.*, users.name FROM issue_history
      JOIN users ON users.id = issue_history.user_id
      WHERE issue_id = ? ORDER BY issue_history.id
    `).all(issue.id),
    volunteers: db.prepare(`
      SELECT users.name FROM volunteers JOIN users ON users.id = volunteers.user_id
      WHERE issue_id = ?
    `).all(issue.id),
    supported: !!db.prepare("SELECT 1 FROM supports WHERE issue_id = ? AND user_id = ?").get(issue.id, user.id),
    volunteered: !!db.prepare("SELECT 1 FROM volunteers WHERE issue_id = ? AND user_id = ?").get(issue.id, user.id),
    canUpdate: canUpdate(user, issue),
    staff: user.role === "admin"
      ? db.prepare("SELECT id, name FROM users WHERE role = 'staff' ORDER BY name").all()
      : []
  });
});

app.get("/issues/:id/image", requireAuth, (req, res) => {
  if (!req.issue.image_name) return notFound(res);
  res.sendFile(path.basename(req.issue.image_name), { root: UPLOAD_DIR });
});

app.post("/issues/:id/comments", requireAuth, csrfProtection, (req, res) => {
  const message = clean(req.body.message, 1000);
  if (message) {
    db.prepare("INSERT INTO comments (issue_id, user_id, message) VALUES (?, ?, ?)")
      .run(req.issue.id, req.user.id, message);
  } else {
    flash(req, "error", "Comment cannot be empty.");
  }
  res.redirect(`/issues/${req.issue.id}`);
});

// Support aur volunteer dono on/off button hain. Table ka naam fixed list se aata hai.
for (const [action, table] of [["support", "supports"], ["volunteer", "volunteers"]]) {
  app.post(`/issues/:id/${action}`, requireAuth, csrfProtection, (req, res) => {
    const args = [req.issue.id, req.user.id];
    const removed = db.prepare(`DELETE FROM ${table} WHERE issue_id = ? AND user_id = ?`).run(...args);
    if (!removed.changes) {
      db.prepare(`INSERT INTO ${table} (issue_id, user_id) VALUES (?, ?)`).run(...args);
    }
    res.redirect(`/issues/${req.issue.id}`);
  });
}

app.post("/issues/:id/status", requireRole("staff", "admin"), csrfProtection, (req, res) => {
  const { issue, user } = req;
  if (!canUpdate(user, issue)) {
    return res.status(403).render("error", {
      title: "Access denied",
      message: "This issue is not assigned to you."
    });
  }

  const status = req.body.status;
  const note = clean(req.body.note, 500);
  if (!STATUSES.includes(status) || status === issue.status) {
    flash(req, "error", "Choose a new status.");
  } else if (status === "assigned" && !issue.assigned_to) {
    flash(req, "error", "Assign a staff member first.");
  } else {
    db.transaction(() => {
      db.prepare("UPDATE issues SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
        .run(status, issue.id);
      addHistory(issue.id, user.id, issue.status, status, note);
    })();
    flash(req, "success", "Status updated.");
  }
  res.redirect(`/issues/${issue.id}`);
});

app.post("/issues/:id/assign", requireRole("admin"), csrfProtection, (req, res) => {
  const { issue, user } = req;
  const staffId = Number(req.body.staff_id) || null;
  const staff = staffId
    ? db.prepare("SELECT id, name FROM users WHERE id = ? AND role = 'staff'").get(staffId)
    : null;

  if (staffId && !staff) {
    flash(req, "error", "Staff member not found.");
    return res.redirect(`/issues/${issue.id}`);
  }

  let status = issue.status;
  if (staff && status === "reported") status = "assigned";
  if (!staff && ["assigned", "in_progress"].includes(status)) status = "reported";

  db.transaction(() => {
    db.prepare("UPDATE issues SET assigned_to = ?, status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
      .run(staff?.id || null, status, issue.id);
    addHistory(issue.id, user.id, issue.status, status, staff ? `Assigned to ${staff.name}` : "Unassigned");
  })();

  flash(req, "success", "Assignment saved.");
  res.redirect(`/issues/${issue.id}`);
});

/* ---------- Admin ---------- */

app.get("/admin", requireRole("admin"), (req, res) => {
  res.render("admin", {
    title: "Admin dashboard",
    stats: countStats(),
    issues: listIssues("WHERE issues.status NOT IN ('resolved','rejected')"),
    users: db.prepare(`
      SELECT id, name, email, role,
        (SELECT COUNT(*) FROM issues WHERE assigned_to = users.id
          AND status IN ('assigned','in_progress')) AS workload
      FROM users ORDER BY role, name
    `).all()
  });
});

app.post("/admin/users/:id/role", requireRole("admin"), csrfProtection, (req, res) => {
  const role = req.body.role;
  const target = db.prepare("SELECT id, role FROM users WHERE id = ?").get(Number(req.params.id) || 0);

  if (!target || target.role === "admin" || !["student", "staff"].includes(role)) {
    flash(req, "error", "This role cannot be changed.");
    return res.redirect("/admin");
  }

  db.transaction(() => {
    db.prepare("UPDATE users SET role = ? WHERE id = ?").run(role, target.id);
    if (role === "student") {
      const open = db.prepare(`
        SELECT id, status FROM issues
        WHERE assigned_to = ? AND status NOT IN ('resolved','rejected')
      `).all(target.id);
      for (const issue of open) {
        db.prepare("UPDATE issues SET assigned_to = NULL, status = 'reported', updated_at = CURRENT_TIMESTAMP WHERE id = ?")
          .run(issue.id);
        addHistory(issue.id, req.user.id, issue.status, "reported", "Staff member removed");
      }
    }
  })();

  flash(req, "success", "Role updated.");
  res.redirect("/admin");
});

/* ---------- Errors ---------- */

app.use((req, res) => notFound(res));

app.use((err, req, res, next) => {
  removeUpload(req.file);
  if (res.headersSent) return next(err);

  let status = err.status || 500;
  let message = "Something went wrong. Please try again.";

  if (err.code === "EBADCSRFTOKEN") {
    status = 403;
    message = "Your form expired. Go back, refresh and try again.";
  } else if (err instanceof multer.MulterError) {
    status = 400;
    message = err.code === "LIMIT_FILE_SIZE" ? `Image must be under ${MAX_MB} MB.` : "Upload failed.";
  } else if (err.message?.startsWith("Only JPG")) {
    status = 400;
    message = err.message;
  } else {
    console.error(err);
  }

  res.status(status).render("error", { title: "Error", message });
});

app.listen(PORT, () => console.log(`CampusPulse running: http://localhost:${PORT}`));
