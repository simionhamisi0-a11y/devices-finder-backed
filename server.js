const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const app = express();
app.use(cors());
app.use(express.json({ limit: "15mb" }));

const DATABASE_URL = process.env.DATABASE_URL;
const JWT_SECRET = process.env.JWT_SECRET;
const RESET_KEY = process.env.RESET_KEY || "";

if (!DATABASE_URL || !JWT_SECRET) {
    console.error("Missing required environment variables: DATABASE_URL and JWT_SECRET.");
    process.exit(1);
}

const PORT = process.env.PORT || 3000;
const ALLOWED_ROLES = new Set(["user", "admin"]);

const pool = new Pool({
    connectionString: DATABASE_URL,
    ssl: { rejectUnauthorized: false }
});

async function seedAdmin() {
    const adminEmail = (process.env.ADMIN_EMAIL || "").toLowerCase().trim();
    const adminPassword = process.env.ADMIN_PASSWORD || "";
    const adminName = (process.env.ADMIN_NAME || "System Admin").trim();

    if (!adminEmail || !adminPassword) return;

    const hash = await bcrypt.hash(adminPassword, 10);
    await pool.query(
        `INSERT INTO users (full_name, email, password_hash, role)
         VALUES ($1, $2, $3, 'admin')
         ON CONFLICT (email) DO UPDATE
         SET role = 'admin',
             full_name = COALESCE(NULLIF($4, ''), users.full_name)`,
        [adminName, adminEmail, hash, adminName]
    );
    console.log(`Admin account ensured for ${adminEmail}`);
}

async function initDatabase() {
    await pool.query(`
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            full_name VARCHAR(120) NOT NULL,
            email VARCHAR(160) UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role VARCHAR(20) NOT NULL DEFAULT 'user',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS devices (
            id VARCHAR(120) PRIMARY KEY,
            owner_user_id INT REFERENCES users(id) ON DELETE SET NULL,
            device_name VARCHAR(160),
            latitude DOUBLE PRECISION,
            longitude DOUBLE PRECISION,
            accuracy DOUBLE PRECISION,
            last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS location_history (
            id SERIAL PRIMARY KEY,
            device_id VARCHAR(120) REFERENCES devices(id) ON DELETE CASCADE,
            latitude DOUBLE PRECISION NOT NULL,
            longitude DOUBLE PRECISION NOT NULL,
            accuracy DOUBLE PRECISION,
            recorded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS intruder_photos (
            id SERIAL PRIMARY KEY,
            device_id VARCHAR(120) REFERENCES devices(id) ON DELETE CASCADE,
            reason VARCHAR(200),
            image_base64 TEXT NOT NULL,
            captured_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS password_events (
            id SERIAL PRIMARY KEY,
            device_id VARCHAR(120) REFERENCES devices(id) ON DELETE CASCADE,
            source VARCHAR(50),
            failed_attempts INT NOT NULL,
            recorded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    `);

    await seedAdmin();
    console.log("PostgreSQL tables ready.");
}

async function authMiddleware(req, res, next) {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ") ? header.slice(7).trim() : null;
    if (!token) {
        return res.status(401).json({ error: "Token inahitajika" });
    }

    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        const result = await pool.query(
            "SELECT id, full_name, email, role FROM users WHERE id = $1",
            [decoded.id]
        );
        if (!result.rows.length) {
            return res.status(401).json({ error: "Akaunti haipo" });
        }
        req.user = result.rows[0];
        next();
    } catch {
        return res.status(401).json({ error: "Token si sahihi au imeisha" });
    }
}

function adminOnly(req, res, next) {
    if (req.user.role !== "admin") {
        return res.status(403).json({ error: "Ruhusa ya Admin inahitajika" });
    }
    next();
}

function canAccessDevice(req, ownerUserId) {
    return req.user.role === "admin" || ownerUserId === req.user.id;
}

// Health check
app.get("/", async (_req, res) => {
    try {
        await pool.query("SELECT 1");
        res.json({ status: "ok", database: "connected" });
    } catch (err) {
        res.status(500).json({ status: "error", error: err.message });
    }
});

// Auth: Sajili mtumiaji (role ya kuanzia ni 'user')
app.post("/api/auth/register", async (req, res) => {
    const full_name = String((req.body || {}).full_name || "Mtumiaji").trim();
    const email = String((req.body || {}).email || "").toLowerCase().trim();
    const password = String((req.body || {}).password || "");

    if (!email || !password) {
        return res.status(400).json({ error: "Email na password zinahitajika" });
    }
    if (password.length < 6) {
        return res.status(400).json({ error: "Password iwe angalau herufi 6" });
    }

    try {
        const hash = await bcrypt.hash(password, 10);
        const result = await pool.query(
            `INSERT INTO users (full_name, email, password_hash, role)
             VALUES ($1, $2, $3, 'user')
             RETURNING id, full_name, email, role, created_at`,
            [full_name || "Mtumiaji", email, hash]
        );
        res.status(201).json({ user: result.rows[0] });
    } catch (err) {
        if (err.code === "23505") {
            return res.status(409).json({ error: "Akaunti hii tayari ipo" });
        }
        res.status(500).json({ error: "Imeshindwa kusajili mtumiaji" });
    }
});

// Auth: Ingia (User au Admin)
app.post("/api/auth/login", async (req, res) => {
    const email = String((req.body || {}).email || "").toLowerCase().trim();
    const password = String((req.body || {}).password || "");

    if (!email || !password) {
        return res.status(400).json({ error: "Email na password zinahitajika" });
    }

    try {
        const result = await pool.query("SELECT * FROM users WHERE email = $1", [email]);
        const user = result.rows[0];
        if (!user || !(await bcrypt.compare(password, user.password_hash))) {
            return res.status(401).json({ error: "Taarifa za kuingia si sahihi" });
        }

        const token = jwt.sign(
            { id: user.id, role: user.role, email: user.email },
            JWT_SECRET,
            { expiresIn: "7d" }
        );

        res.json({
            token,
            user: {
                id: user.id,
                full_name: user.full_name,
                email: user.email,
                role: user.role
            }
        });
    } catch {
        res.status(500).json({ error: "Hitilafu wakati wa kuingia" });
    }
});

// Auth: Taarifa za mtumiaji wa sasa
app.get("/api/auth/me", authMiddleware, (req, res) => {
    res.json({ user: req.user });
});

// Auth: Badili password ukiwa tayari umeingia (User & Admin)
app.post("/api/auth/change-password", authMiddleware, async (req, res) => {
    const current_password = String((req.body || {}).current_password || "");
    const new_password = String((req.body || {}).new_password || "");

    if (!current_password || new_password.length < 6) {
        return res.status(400).json({ error: "Weka current_password na new_password (angalau herufi 6)" });
    }

    try {
        const found = await pool.query("SELECT password_hash FROM users WHERE id = $1", [req.user.id]);
        if (!found.rows.length || !(await bcrypt.compare(current_password, found.rows[0].password_hash))) {
            return res.status(401).json({ error: "Password ya sasa si sahihi" });
        }
        const hash = await bcrypt.hash(new_password, 10);
        await pool.query("UPDATE users SET password_hash = $1 WHERE id = $2", [hash, req.user.id]);
        res.json({ ok: true, message: "Password imebadilishwa" });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Auth: Reset password ukiwa nje kwa kutumia RESET_KEY ya Render
app.post("/api/auth/reset-password", async (req, res) => {
    const email = String((req.body || {}).email || "").toLowerCase().trim();
    const new_password = String((req.body || {}).new_password || "");
    const reset_key = String((req.body || {}).reset_key || "").trim();

    if (!RESET_KEY || reset_key !== RESET_KEY) {
        return res.status(403).json({ error: "Reset key si sahihi au haijawekwa kwenye server" });
    }
    if (!email || new_password.length < 6) {
        return res.status(400).json({ error: "Email na new_password (angalau herufi 6) zinahitajika" });
    }

    try {
        const hash = await bcrypt.hash(new_password, 10);
        const updated = await pool.query(
            `UPDATE users SET password_hash = $1 WHERE email = $2
             RETURNING id, email, role`,
            [hash, email]
        );
        if (!updated.rows.length) {
            return res.status(404).json({ error: "Akaunti haikupatikana" });
        }
        res.json({ ok: true, message: "Password ime-resetiwa", user: updated.rows[0] });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// APK: Sasisha location na hifadhi historia
app.post("/api/update-location", async (req, res) => {
    const id = String((req.body || {}).id || "").trim();
    const jina_la_kifaa = String((req.body || {}).jina_la_kifaa || "").trim();
    const { latitude, longitude, accuracy } = req.body || {};

    if (!id || latitude == null || longitude == null) {
        return res.status(400).json({ error: "id, latitude na longitude zinahitajika" });
    }

    try {
        await pool.query(
            `INSERT INTO devices (id, device_name, latitude, longitude, accuracy, last_seen)
             VALUES ($1, $2, $3, $4, $5, NOW())
             ON CONFLICT (id) DO UPDATE SET
               device_name = COALESCE(NULLIF(EXCLUDED.device_name, ''), devices.device_name),
               latitude = EXCLUDED.latitude,
               longitude = EXCLUDED.longitude,
               accuracy = EXCLUDED.accuracy,
               last_seen = NOW()`,
            [id, jina_la_kifaa || id, Number(latitude), Number(longitude), Number(accuracy || 0)]
        );
        await pool.query(
            `INSERT INTO location_history (device_id, latitude, longitude, accuracy)
             VALUES ($1, $2, $3, $4)`,
            [id, Number(latitude), Number(longitude), Number(accuracy || 0)]
        );
        res.json({ ok: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// APK: Pakia picha ya intruder
app.post("/api/upload-intruder-photo", async (req, res) => {
    const id = String((req.body || {}).id || "").trim();
    const reason = String((req.body || {}).reason || "Kukosea nenosiri mara 3").trim();
    const image_base64 = (req.body || {}).image_base64;

    if (!id || !image_base64) {
        return res.status(400).json({ error: "id na image_base64 zinahitajika" });
    }

    try {
        await pool.query(
            `INSERT INTO devices (id, device_name, last_seen)
             VALUES ($1, $1, NOW())
             ON CONFLICT (id) DO NOTHING`,
            [id]
        );
        await pool.query(
            `INSERT INTO intruder_photos (device_id, reason, image_base64)
             VALUES ($1, $2, $3)`,
            [id, reason, image_base64]
        );
        res.json({ ok: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// APK: Logi ya makosa ya nenosiri
app.post("/api/password-failed", async (req, res) => {
    const id = String((req.body || {}).id || "").trim();
    const source = String((req.body || {}).source || "app").trim();
    const failed_attempts = Number((req.body || {}).failed_attempts || 1);

    if (!id) {
        return res.status(400).json({ error: "id inahitajika" });
    }

    try {
        await pool.query(
            `INSERT INTO devices (id, device_name, last_seen)
             VALUES ($1, $1, NOW())
             ON CONFLICT (id) DO NOTHING`,
            [id]
        );
        await pool.query(
            `INSERT INTO password_events (device_id, source, failed_attempts)
             VALUES ($1, $2, $3)`,
            [id, source, failed_attempts]
        );
        res.json({ ok: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// User/Admin: Oanisha kifaa na akaunti (Admin anaweza ku-claim/kuhamisha kifaa chochote)
app.post("/api/devices/claim", authMiddleware, async (req, res) => {
    const device_id = String((req.body || {}).device_id || "").trim();
    const device_name = String((req.body || {}).device_name || "").trim();

    if (!device_id) {
        return res.status(400).json({ error: "device_id inahitajika" });
    }

    try {
        const existing = await pool.query(
            "SELECT id, owner_user_id FROM devices WHERE id = $1",
            [device_id]
        );

        if (existing.rows.length === 0) {
            await pool.query(
                `INSERT INTO devices (id, owner_user_id, device_name, last_seen)
                 VALUES ($1, $2, $3, NOW())`,
                [device_id, req.user.id, device_name || device_id]
            );
            return res.json({ ok: true, id: device_id });
        }

        const ownerId = existing.rows[0].owner_user_id;
        if (ownerId && ownerId !== req.user.id && req.user.role !== "admin") {
            return res.status(403).json({ error: "Kifaa hiki tayari kimesajiliwa na mtumiaji mwingine" });
        }

        await pool.query(
            `UPDATE devices
             SET owner_user_id = $1, device_name = COALESCE(NULLIF($2, ''), device_name)
             WHERE id = $3`,
            [req.user.id, device_name, device_id]
        );
        res.json({ ok: true, id: device_id });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// User/Admin: Orodha ya vifaa
app.get("/api/devices", authMiddleware, async (req, res) => {
    try {
        const result =
            req.user.role === "admin"
                ? await pool.query(
                      `SELECT d.*, u.email AS owner_email
                       FROM devices d
                       LEFT JOIN users u ON u.id = d.owner_user_id
                       ORDER BY d.last_seen DESC`
                  )
                : await pool.query(
                      `SELECT *
                       FROM devices
                       WHERE owner_user_id = $1
                       ORDER BY last_seen DESC`,
                      [req.user.id]
                  );
        res.json({ devices: result.rows });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// User/Admin: Futa kifaa
app.delete("/api/devices/:id", authMiddleware, async (req, res) => {
    try {
        const dev = await pool.query(
            "SELECT owner_user_id FROM devices WHERE id = $1",
            [req.params.id]
        );
        if (!dev.rows.length) {
            return res.status(404).json({ error: "Kifaa hakijapatikana" });
        }
        if (!canAccessDevice(req, dev.rows[0].owner_user_id)) {
            return res.status(403).json({ error: "Hairuhusiwi kufuta kifaa hiki" });
        }

        await pool.query("DELETE FROM devices WHERE id = $1", [req.params.id]);
        res.json({ ok: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// User/Admin: Historia ya location
app.get("/api/devices/:id/history", authMiddleware, async (req, res) => {
    try {
        const dev = await pool.query(
            "SELECT owner_user_id FROM devices WHERE id = $1",
            [req.params.id]
        );
        if (!dev.rows.length) {
            return res.status(404).json({ error: "Kifaa hakijapatikana" });
        }
        if (!canAccessDevice(req, dev.rows[0].owner_user_id)) {
            return res.status(403).json({ error: "Hairuhusiwi kuona historia ya kifaa hiki" });
        }

        const history = await pool.query(
            `SELECT latitude, longitude, accuracy, recorded_at
             FROM location_history
             WHERE device_id = $1
             ORDER BY recorded_at ASC
             LIMIT 200`,
            [req.params.id]
        );
        res.json({ history: history.rows });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// User/Admin: Picha za makosa za kifaa
app.get("/api/get-intruder-photos/:id", authMiddleware, async (req, res) => {
    try {
        const dev = await pool.query(
            "SELECT owner_user_id FROM devices WHERE id = $1",
            [req.params.id]
        );
        if (!dev.rows.length) {
            return res.json({ photos: [] });
        }
        if (!canAccessDevice(req, dev.rows[0].owner_user_id)) {
            return res.status(403).json({ error: "Hairuhusiwi kuona picha hizi" });
        }

        const photos = await pool.query(
            `SELECT id, device_id, reason, image_base64, captured_at
             FROM intruder_photos
             WHERE device_id = $1
             ORDER BY captured_at DESC
             LIMIT 30`,
            [req.params.id]
        );
        res.json({ photos: photos.rows });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Admin: Orodha ya watumiaji wote
app.get("/api/admin/users", authMiddleware, adminOnly, async (_req, res) => {
    try {
        const users = await pool.query(
            "SELECT id, full_name, email, role, created_at FROM users ORDER BY created_at DESC"
        );
        res.json({ users: users.rows });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Admin: Badilisha role ya mtumiaji
app.patch("/api/admin/users/:id/role", authMiddleware, adminOnly, async (req, res) => {
    const role = String((req.body || {}).role || "").toLowerCase().trim();
    if (!ALLOWED_ROLES.has(role)) {
        return res.status(400).json({ error: "Role iwe 'user' au 'admin'" });
    }

    try {
        const result = await pool.query(
            `UPDATE users
             SET role = $1
             WHERE id = $2
             RETURNING id, full_name, email, role, created_at`,
            [role, req.params.id]
        );
        if (!result.rows.length) {
            return res.status(404).json({ error: "Mtumiaji hajapatikana" });
        }
        res.json({ user: result.rows[0] });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Admin: Reset password ya mtumiaji yeyote
app.post("/api/admin/users/:id/reset-password", authMiddleware, adminOnly, async (req, res) => {
    const new_password = String((req.body || {}).new_password || "");
    if (new_password.length < 6) {
        return res.status(400).json({ error: "new_password iwe angalau herufi 6" });
    }

    try {
        const hash = await bcrypt.hash(new_password, 10);
        const updated = await pool.query(
            `UPDATE users SET password_hash = $1 WHERE id = $2
             RETURNING id, email, role`,
            [hash, req.params.id]
        );
        if (!updated.rows.length) {
            return res.status(404).json({ error: "Mtumiaji hajapatikana" });
        }
        res.json({ ok: true, user: updated.rows[0] });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Admin: Muhtasari kamili wa usalama
app.get("/api/admin/security-summary", authMiddleware, adminOnly, async (_req, res) => {
    try {
        const [photos, events, users] = await Promise.all([
            pool.query(
                `SELECT id, device_id, reason, image_base64, captured_at
                 FROM intruder_photos
                 ORDER BY captured_at DESC
                 LIMIT 50`
            ),
            pool.query(
                `SELECT *
                 FROM password_events
                 ORDER BY recorded_at DESC
                 LIMIT 100`
            ),
            pool.query(
                `SELECT id, full_name, email, role, created_at
                 FROM users
                 ORDER BY created_at DESC`
            )
        ]);

        res.json({
            photos: photos.rows,
            events: events.rows,
            users: users.rows
        });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

initDatabase()
    .then(() => {
        app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
    })
    .catch((err) => {
        console.error("Failed to initialize database:", err);
        process.exit(1);
    });