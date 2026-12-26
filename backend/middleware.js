const { csrfSync } = require("csrf-sync");
const session = require("express-session");
const db = require("./db");

const { generateToken, csrfSynchronisedProtection } = csrfSync({
  getTokenFromRequest: (req) => req.body?._csrf
});

const STATUS_LABELS = {
  reported: "Reported",
  assigned: "Assigned",
  in_progress: "In Progress",
  resolved: "Resolved",
  rejected: "Rejected"
};

db.exec(`
  CREATE TABLE IF NOT EXISTS sessions (
    sid TEXT PRIMARY KEY,
    data TEXT NOT NULL,
    expires INTEGER NOT NULL
  )
`);

// Login sessions usi database mein save hote hain, taaki restart par logout na ho
class SqliteSessionStore extends session.Store {
  run(callback, work) {
    let result;
    try {
      result = work();
    } catch (err) {
      return callback?.(err);
    }
    callback?.(null, result);
  }

  get(sid, callback) {
    this.run(callback, () => {
      const row = db.prepare("SELECT data FROM sessions WHERE sid = ? AND expires > ?")
        .get(sid, Date.now());
      return row ? JSON.parse(row.data) : null;
    });
  }

  set(sid, data, callback) {
    this.run(callback, () => {
      const expires = new Date(data.cookie.expires || Date.now() + 86400000).getTime();
      db.prepare("DELETE FROM sessions WHERE expires <= ?").run(Date.now());
      db.prepare("INSERT OR REPLACE INTO sessions (sid, data, expires) VALUES (?, ?, ?)")
        .run(sid, JSON.stringify(data), expires);
    });
  }

  destroy(sid, callback) {
    this.run(callback, () => {
      db.prepare("DELETE FROM sessions WHERE sid = ?").run(sid);
    });
  }
}

// SQLite UTC time store karta hai; screen par India time dikhate hain
function formatDate(value) {
  return new Date(value.replace(" ", "T") + "Z").toLocaleString("en-IN", {
    timeZone: "Asia/Kolkata",
    dateStyle: "medium",
    timeStyle: "short"
  });
}

// Har request par user database se padhte hain, taaki role change turant lagu ho
function loadLocals(req, res, next) {
  req.user = null;
  if (req.session.userId) {
    req.user = db.prepare("SELECT id, name, email, role FROM users WHERE id = ?")
      .get(req.session.userId) || null;
  }

  res.locals.currentUser = req.user;
  res.locals.currentPath = req.path;
  res.locals.statusLabels = STATUS_LABELS;
  res.locals.formatDate = formatDate;
  res.locals.csrfToken = "";
  res.locals.flash = req.session.flash || null;
  delete req.session.flash;
  next();
}

function attachCsrf(req, res, next) {
  res.locals.csrfToken = generateToken(req);
  next();
}

function requireAuth(req, res, next) {
  if (!req.user) {
    req.session.flash = { type: "error", message: "Please login to continue." };
    return res.redirect("/login");
  }
  next();
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user) return res.redirect("/login");
    if (!roles.includes(req.user.role)) {
      return res.status(403).render("error", {
        title: "Access denied",
        message: "You do not have permission to access this page."
      });
    }
    next();
  };
}

module.exports = {
  STATUS_LABELS,
  SqliteSessionStore,
  loadLocals,
  attachCsrf,
  csrfProtection: csrfSynchronisedProtection,
  requireAuth,
  requireRole
};
