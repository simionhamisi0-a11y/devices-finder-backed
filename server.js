const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const app = express();
app.use(cors());
app.use(express.json({ limit: "15mb" }));

const DATABASE_URL =
    process.env.DATABASE_URL ||
    "postgresql://devices_finder_db_user:eaSbv94oApCdbLl0t1IQcUcdw9rOm7gW@dpg-dcklg5btqb8s73f10vh0-a/devices_finder_db";

const JWT_SECRET = process.env.JWT_SECRET || "devices-finder-secret-change-me";
const PORT = process.env.PORT || 3000;

const pool = new Pool({
    connectionString: DATABASE_URL,
    ssl: { rejectUnauthorized: false }
});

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
    console.log("PostgreSQL tables ready.");
}

function authMiddleware(req, res, next) {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ") ? header.slice(7) : null;
    if (!token) return res.status(401).json({ error: "Token inahitajika" });
    try {
        req.user = jwt.verify(token, JWT_SECRET);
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

// Health check
app.get("/", async (_req, res) => {
    try {
        await pool.query("SELECT 1");
        res.json({ status: "ok", database: "connected" });
    } catch (err) {
        res.status(500).json({ status: "error", error: err.message });
    }
});

// Auth: Register
app.post("/api/auth/register", async (req, res) => {
    const { full_name, email, password } = req.body || {};
    if (!email || !password) {
        return res.status(400).json({ error: "Email na password zinahitajika" });
    }
    try {
        const hash = await bcrypt.hash(password, 10);
        const result = await pool.query(
            `INSERT INTO users (full_name, email, password_hash, role)
             VALUES ($1, $2, $3, 'user')
             RETURNING id, full_name, email, role, created_at`,
            [full_name || "Mtumiaji", String(email).toLowerCase().trim(), hash]
        );
        res.status(201).json({ user: result.rows[0] });
    } catch (err) {
        if (err.code === "23505") {
            return res.status(409).json({ error: "Akaunti hii tayari ipo" });
        }
        res.status(500).json({ error: "Imeshindwa kusajili mtumiaji" });
    }
});

// Auth: Login
app.post("/api/auth/login", async (req, res) => {
    const { email, password } = req.body || {};
    if (!email || !password) {
        return res.status(400).json({ error: "Email na password zinahitajika" });
    }
    try {
        const result = await pool.query(
            "SELECT * FROM users WHERE email = $1",
            [String(email).toLowerCase().trim()]
        );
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

// APK: Sasisha location na hifadhi historia
app.post("/api/update-location", async (req, res) => {
    const { id, jina_la_kifaa, latitude, longitude, accuracy } = req.body || {};
    if (!id || latitude == null || longitude == null) {
        return res.status(400).json({ error: "id, latitude na longitude zinahitajika" });
    }
    try {
        await pool.query(
            `INSERT INTO devices (id, device_name, latitude, longitude, accuracy, last_seen)
             VALUES ($1, $2, $3, $4, $5, NOW())
             ON CONFLICT (id) DO UPDATE SET
               device_name = COALESCE(EXCLUDED.device_name, devices.device_name),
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

// APK: Upload intruder photo
app.post("/api/upload-intruder-photo", async (req, res) => {
    const { id, reason, image_base64 } = req.body || {};
    if (!id || !image_base64) {
        return res.status(400).json({ error: "id na image_base64 zinahitajika" });
    }
    try {
        await pool.query(
            `INSERT INTO intruder_photos (device_id, reason, image_base64)
             VALUES ($1, $2, $3)`,
            [id, reason || "Kukosea nenosiri mara 3", image_base64]
        );
        res.json({ ok: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// APK: Logi ya makosa ya nenosiri
app.post("/api/password-failed", async (req, res) => {
    const { id, source, failed_attempts } = req.body || {};
    if (!id) {
        return res.status(400).json({ error: "id inahitajika" });
    }
    try {
        await pool.query(
            `INSERT INTO password_events (device_id, source, failed_attempts)
             VALUES ($1, $2, $3)`,
            [id, source || "app", Number(failed_attempts || 1)]
        );
        res.json({ ok: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// User/Admin: Oanisha kifaa na mmiliki
app.post("/api/devices/claim", authMiddleware, async (req, res) => {
    const { device_id, device_name } = req.body || {};
    if (!device_id) return res.status(400).json({ error: "device_id inahitajika" });
    try {
        const existing = await pool.query("SELECT id, owner_user_id FROM devices WHERE id = $1", [device_id]);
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
             SET owner_user_id = $1, device_name = COALESCE($2, device_name)
             WHERE id = $3`,
            [req.user.id, device_name || null, device_id]
        );
        res.json({ ok: true, id: device_id });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Dashboard: Orodha ya vifaa
app.get("/api/devices", authMiddleware, async (req, res) => {
    try {
        const result =
            req.user.role === "admin"
                ? await pool.query("SELECT * FROM devices ORDER BY last_seen DESC")
                : await pool.query(
                      "SELECT * FROM devices WHERE owner_user_id = $1 ORDER BY last_seen DESC",
                      [req.user.id]
                  );
        res.json({ devices: result.rows });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Dashboard: Historia ya location (polyline)
app.get("/api/devices/:id/history", authMiddleware, async (req, res) => {
    try {
        const dev = await pool.query("SELECT owner_user_id FROM devices WHERE id = $1", [req.params.id]);
        if (!dev.rows.length) return res.status(404).json({ error: "Kifaa hakijapatikana" });
        if (req.user.role !== "admin" && dev.rows[0].owner_user_id !== req.user.id) {
            return res.status(403).json({ error: "Hairuhusiwi kuona kifaa hiki" });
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

// Dashboard: Picha za makosa za kifaa
app.get("/api/get-intruder-photos/:id", authMiddleware, async (req, res) => {
    try {
        const dev = await pool.query("SELECT owner_user_id FROM devices WHERE id = $1", [req.params.id]);
        if (!dev.rows.length) return res.json({ photos: [] });
        if (req.user.role !== "admin" && dev.rows[0].owner_user_id !== req.user.id) {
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

// Admin: Muhtasari kamili wa usalama
app.get("/api/admin/security-summary", authMiddleware, adminOnly, async (_req, res) => {
    try {
        const [photos, events, users] = await Promise.all([
            pool.query(
                `SELECT id, device_id, reason, image_base64, captured_at
                 FROM intruder_photos ORDER BY captured_at DESC LIMIT 50`
            ),
            pool.query("SELECT * FROM password_events ORDER BY recorded_at DESC LIMIT 100"),
            pool.query("SELECT id, full_name, email, role, created_at FROM users ORDER BY created_at DESC")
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