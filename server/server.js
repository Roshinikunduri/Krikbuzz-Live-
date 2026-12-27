const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const Database = require("better-sqlite3");
const WebSocket = require("ws");
const http = require("http");
const path = require("path");
require("dotenv").config();

const app = express();
const server = http.createServer(app);
const wss = new WebSocket.Server({ noServer: true });

app.use(cors());
app.use(express.json());
app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "..", "index.html"));
});

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "change-this-secret-before-deployment";
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "").toLowerCase();

const db = new Database("krikbuzz.db");
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

// DATABASE TABLES

db.exec(`
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'fan'
);

CREATE TABLE IF NOT EXISTS matches (
    id TEXT PRIMARY KEY,
    team1 TEXT NOT NULL,
    team2 TEXT NOT NULL,
    status TEXT DEFAULT 'live'
);

CREATE TABLE IF NOT EXISTS balls (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    match_id TEXT NOT NULL,
    innings INTEGER NOT NULL,
    over_number INTEGER NOT NULL,
    ball_number INTEGER NOT NULL,
    batter TEXT NOT NULL,
    runs INTEGER NOT NULL,
    total_runs INTEGER NOT NULL,
    wicket INTEGER DEFAULT 0,
    legal INTEGER DEFAULT 1,
    commentary TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS predictions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    match_id TEXT NOT NULL,
    innings INTEGER NOT NULL,
    over_number INTEGER NOT NULL,
    bucket TEXT NOT NULL,
    points INTEGER DEFAULT 0,
    UNIQUE(user_id, match_id, innings, over_number)
);

CREATE TABLE IF NOT EXISTS chat (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    match_id TEXT NOT NULL,
    name TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);

db.prepare(`
INSERT OR IGNORE INTO matches (id, team1, team2, status)
VALUES ('demo', 'India', 'Australia', 'live')
`).run();

// AUTHENTICATION

function authenticate(req, res, next) {
    const header = req.headers.authorization;

    if (!header || !header.startsWith("Bearer ")) {
        return res.status(401).json({ error: "Login required" });
    }

    try {
        const token = header.split(" ")[1];
        req.user = jwt.verify(token, JWT_SECRET);
        next();
    } catch {
        return res.status(401).json({ error: "Invalid or expired token" });
    }
}

function adminOnly(req, res, next) {
    if (req.user.role !== "admin") {
        return res.status(403).json({ error: "Admin access required" });
    }
    next();
}

// HEALTH CHECK

app.get("/api/health", (req, res) => {
    res.json({ status: "ok" });
});

// SIGNUP

app.post("/api/auth/signup", async (req, res) => {
    try {
        const { email, password, name } = req.body;

        if (!email || !password || !name) {
            return res.status(400).json({ error: "All fields are required" });
        }

        if (password.length < 8) {
            return res.status(400).json({
                error: "Password must contain at least 8 characters"
            });
        }

        const normalizedEmail = email.toLowerCase().trim();
        const hashedPassword = await bcrypt.hash(password, 12);

        const role =
            normalizedEmail === ADMIN_EMAIL && ADMIN_EMAIL
                ? "admin"
                : "fan";

        const result = db.prepare(`
            INSERT INTO users (name, email, password, role)
            VALUES (?, ?, ?, ?)
        `).run(name.trim(), normalizedEmail, hashedPassword, role);

        const user = {
            id: result.lastInsertRowid,
            name: name.trim(),
            email: normalizedEmail,
            role
        };

        const token = jwt.sign(user, JWT_SECRET, {
            expiresIn: "7d"
        });

        res.status(201).json({ token, user });

    } catch (error) {
        if (error.code === "SQLITE_CONSTRAINT_UNIQUE") {
            return res.status(409).json({ error: "Email already registered" });
        }

        res.status(500).json({ error: "Signup failed" });
    }
});

// LOGIN

app.post("/api/auth/login", async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({ error: "Email and password required" });
        }

        const user = db.prepare(`
            SELECT * FROM users WHERE email = ?
        `).get(email.toLowerCase().trim());

        if (!user || !(await bcrypt.compare(password, user.password))) {
            return res.status(401).json({ error: "Invalid email or password" });
        }

        const publicUser = {
            id: user.id,
            name: user.name,
            email: user.email,
            role: user.role
        };

        const token = jwt.sign(publicUser, JWT_SECRET, {
            expiresIn: "7d"
        });

        res.json({ token, user: publicUser });

    } catch {
        res.status(500).json({ error: "Login failed" });
    }
});

// GET MATCHES

app.get("/api/matches", (req, res) => {
    const matches = db.prepare(`
        SELECT * FROM matches
    `).all();

    res.json({ matches });
});

// GET BALLS AFTER A SEQUENCE NUMBER

app.get("/api/matches/:id/balls", (req, res) => {
    const since = Math.max(0, Number(req.query.since) || 0);

    const balls = db.prepare(`
        SELECT * FROM balls
        WHERE match_id = ? AND seq > ?
        ORDER BY seq ASC
    `).all(req.params.id, since);

    res.json({ balls });
});

// BROADCAST TO MATCH FANS

function broadcast(matchId, message) {
    const payload = JSON.stringify(message);

    for (const client of wss.clients) {
        if (
            client.readyState === WebSocket.OPEN &&
            client.matchId === matchId &&
            !client.replaying
        ) {
            client.send(payload);
        } else if (
            client.readyState === WebSocket.OPEN &&
            client.matchId === matchId &&
            client.replaying
        ) {
            client.pendingMessages.push(message);
        }
    }
}

// WEBSOCKET CONNECTION AND REPLAY

server.on("upgrade", (request, socket, head) => {
    const url = new URL(request.url, "http://localhost");

    if (url.pathname !== "/ws") {
        socket.destroy();
        return;
    }

    wss.handleUpgrade(request, socket, head, (ws) => {
        wss.emit("connection", ws, request);
    });
});

wss.on("connection", (ws, request) => {
    const url = new URL(request.url, "http://localhost");

    const matchId = url.searchParams.get("matchId") || "demo";
    const since = Math.max(0, Number(url.searchParams.get("since")) || 0);

    ws.matchId = matchId;
    ws.replaying = true;
    ws.pendingMessages = [];

    const missedBalls = db.prepare(`
        SELECT * FROM balls
        WHERE match_id = ? AND seq > ?
        ORDER BY seq ASC
    `).all(matchId, since);

    missedBalls.forEach(ball => {
        ws.send(JSON.stringify({
            type: "ball",
            ...ball
        }));
    });

    ws.pendingMessages
        .sort((a, b) => a.seq - b.seq)
        .forEach(message => {
            if (message.seq > since) {
                ws.send(JSON.stringify(message));
            }
        });

    ws.pendingMessages = [];
    ws.replaying = false;

    ws.on("error", () => {});
});

// BALL COMMENTARY

function makeCommentary(ball) {
    if (ball.wicket) {
        return `${ball.batter} is out! A wicket for the bowling side.`;
    }

    if (ball.runs === 6) {
        return `SIX! ${ball.batter} sends it over the boundary!`;
    }

    if (ball.runs === 4) {
        return `FOUR! ${ball.batter} finds the boundary!`;
    }

    if (ball.total_runs === 0) {
        return `A dot ball. Good bowling!`;
    }

    return `${ball.batter} collects ${ball.total_runs} run(s).`;
}

// PREDICTION SCORING

const bucketOrder = ["0-5", "6-10", "11+"];

function getBucket(runs) {
    if (runs <= 5) return "0-5";
    if (runs <= 10) return "6-10";
    return "11+";
}

function scoreOver(matchId, innings, overNumber) {
    const deliveries = db.prepare(`
        SELECT total_runs FROM balls
        WHERE match_id = ? AND innings = ? AND over_number = ?
    `).all(matchId, innings, overNumber);

    if (deliveries.length < 6) return;

    const total = deliveries.reduce(
        (sum, ball) => sum + ball.total_runs,
        0
    );

    const actual = getBucket(total);
    const predictions = db.prepare(`
        SELECT id, bucket FROM predictions
        WHERE match_id = ? AND innings = ? AND over_number = ?
    `).all(matchId, innings, overNumber);

    const update = db.prepare(`
        UPDATE predictions SET points = ? WHERE id = ?
    `);

    predictions.forEach(prediction => {
        const distance = Math.abs(
            bucketOrder.indexOf(prediction.bucket) -
            bucketOrder.indexOf(actual)
        );

        update.run(
            distance === 0 ? 10 : distance === 1 ? 3 : 0,
            prediction.id
        );
    });
}

// SIMULATOR

let simulatorStarted = false;

function startSimulator() {
    if (simulatorStarted) return;
    simulatorStarted = true;

    let innings = 1;
    let overNumber = 1;
    let ballNumber = 0;
    let totalBalls = 0;

    const batters = [
        "Rohit Sharma",
        "Virat Kohli",
        "Shubman Gill",
        "KL Rahul",
        "Hardik Pandya"
    ];

    let batterIndex = 0;

    const outcomes = [
        { runs: 0, wicket: 0 },
        { runs: 1, wicket: 0 },
        { runs: 2, wicket: 0 },
        { runs: 3, wicket: 0 },
        { runs: 4, wicket: 0 },
        { runs: 6, wicket: 0 },
        { runs: 0, wicket: 1 }
    ];

    setInterval(() => {
        if (totalBalls >= 120) {
            innings = innings === 1 ? 2 : 1;
            overNumber = 1;
            ballNumber = 0;
            totalBalls = 0;
            batterIndex = 0;
        }

        const outcome =
            outcomes[Math.floor(Math.random() * outcomes.length)];

        const batter = batters[batterIndex];

        const legal = 1;
        const runs = outcome.runs;
        const totalRuns = runs;

        const ball = {
            innings,
            over_number: overNumber,
            ball_number: ballNumber + 1,
            batter,
            runs,
            total_runs: totalRuns,
            wicket: outcome.wicket,
            legal
        };

        ball.commentary = makeCommentary(ball);

        const result = db.prepare(`
            INSERT INTO balls (
                match_id, innings, over_number, ball_number,
                batter, runs, total_runs, wicket, legal, commentary
            )
            VALUES ('demo', ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(
            ball.innings,
            ball.over_number,
            ball.ball_number,
            ball.batter,
            ball.runs,
            ball.total_runs,
            ball.wicket,
            ball.legal,
            ball.commentary
        );

        ball.seq = Number(result.lastInsertRowid);
        ball.match_id = "demo";

        broadcast("demo", {
            type: "ball",
            ...ball
        });

        if (ball.wicket) {
            batterIndex = (batterIndex + 1) % batters.length;
        }

        ballNumber++;
        totalBalls++;

        if (ballNumber === 6) {
            scoreOver("demo", innings, overNumber);
            overNumber++;
            ballNumber = 0;
        }

    }, 2000);
}

// PREDICTIONS

app.post(
    "/api/matches/:id/predictions",
    authenticate,
    (req, res) => {
        const { innings, over, bucket } = req.body;

        if (
            !Number.isInteger(innings) ||
            !Number.isInteger(over) ||
            innings < 1 ||
            over < 1 ||
            !bucketOrder.includes(bucket)
        ) {
            return res.status(400).json({ error: "Invalid prediction" });
        }

        const currentBalls = db.prepare(`
            SELECT COUNT(*) AS count FROM balls
            WHERE match_id = ? AND innings = ? AND over_number = ?
        `).get(req.params.id, innings, over).count;

        if (currentBalls > 0) {
            return res.status(409).json({ error: "This over has already started" });
        }

        try {
            db.prepare(`
                INSERT INTO predictions
                (user_id, match_id, innings, over_number, bucket)
                VALUES (?, ?, ?, ?, ?)
            `).run(req.user.id, req.params.id, innings, over, bucket);

            res.status(201).json({
                message: "Prediction submitted successfully"
            });

        } catch {
            res.status(409).json({
                error: "You already predicted for this over"
            });
        }
    }
);

// LEADERBOARD

app.get("/api/matches/:id/leaderboard", (req, res) => {
    const leaderboard = db.prepare(`
        SELECT users.name, SUM(predictions.points) AS points
        FROM predictions
        JOIN users ON users.id = predictions.user_id
        WHERE predictions.match_id = ?
        GROUP BY users.id
        ORDER BY points DESC, users.name ASC
    `).all(req.params.id);

    res.json({ leaderboard });
});

// BASIC CHAT MODERATION

function isAbusive(text) {
    const blockedWords = [
        "fuck",
        "shit",
        "bitch",
        "idiot"
    ];

    const words = text.toLowerCase().split(/\W+/);

    return words.some(word => blockedWords.includes(word));
}

const chatLimits = new Map();

app.post(
    "/api/matches/:id/chat",
    authenticate,
    (req, res) => {
        const text = String(req.body.text || "").trim();

        if (!text || text.length > 500) {
            return res.status(400).json({ error: "Message must be 1-500 characters" });
        }

        if (isAbusive(text)) {
            return res.status(422).json({ error: "Message blocked by moderation" });
        }

        const now = Date.now();
        const history = (chatLimits.get(req.user.id) || [])
            .filter(time => now - time < 10000);

        if (history.length >= 5) {
            return res.status(429).json({ error: "Chat rate limit exceeded" });
        }

        history.push(now);
        chatLimits.set(req.user.id, history);

        const result = db.prepare(`
            INSERT INTO chat (user_id, match_id, name, message)
            VALUES (?, ?, ?, ?)
        `).run(req.user.id, req.params.id, req.user.name, text);

        const message = {
            id: Number(result.lastInsertRowid),
            name: req.user.name,
            text
        };

        broadcast(req.params.id, {
            type: "chat",
            message
        });

        res.status(201).json({ message });
    }
);

// CHAT HISTORY

app.get("/api/matches/:id/chat", (req, res) => {
    const messages = db.prepare(`
        SELECT id, name, message AS text, created_at
        FROM chat
        WHERE match_id = ?
        ORDER BY id DESC
        LIMIT 50
    `).all(req.params.id).reverse();

    res.json({ messages });
});

// ASK THE MATCH - GROUNDED ANSWERS

app.post(
    "/api/matches/:id/ask",
    authenticate,
    (req, res) => {
        const question = String(req.body.question || "").toLowerCase();

        if (!question.trim()) {
            return res.status(400).json({ error: "Question required" });
        }

        const matchId = req.params.id;

        const topScorer = db.prepare(`
            SELECT batter, SUM(runs) AS runs
            FROM balls
            WHERE match_id = ?
            GROUP BY batter
            ORDER BY runs DESC
            LIMIT 1
        `).get(matchId);

        const score = db.prepare(`
            SELECT
                COALESCE(SUM(total_runs), 0) AS runs,
                COALESCE(SUM(wicket), 0) AS wickets,
                COALESCE(SUM(legal), 0) AS legal_balls
            FROM balls
            WHERE match_id = ?
        `).get(matchId);

        let answer;

        if (
            question.includes("top scorer") ||
            question.includes("most runs")
        ) {
            answer = topScorer
                ? `${topScorer.batter} is the top scorer with ${topScorer.runs} runs.`
                : "The stored match data does not contain a scorer yet.";

        } else if (
            question.includes("score") ||
            question.includes("runs")
        ) {
            answer =
                `The stored match score is ${score.runs}/${score.wickets}.`;

        } else if (question.includes("wicket")) {
            answer = `The stored match data shows ${score.wickets} wickets.`;

        } else if (question.includes("over")) {
            const overs = Math.floor(score.legal_balls / 6);
            const remaining = score.legal_balls % 6;

            answer = `The recorded overs are ${overs}.${remaining}.`;

        } else {
            answer =
                "Sorry, the stored match data cannot answer that question.";
        }

        res.json({ answer });
    }
);

// ADMIN SIMULATE ENDPOINT

app.post(
    "/api/matches/:id/simulate",
    authenticate,
    adminOnly,
    (req, res) => {
        if (req.params.id !== "demo") {
            return res.status(404).json({ error: "Match not found" });
        }

        const outcome = Math.floor(Math.random() * 7);

        res.json({
            message: "Simulator is running automatically",
            generatedOutcome: outcome
        });
    }
);

// START SERVER

server.listen(PORT, () => {
    console.log(`Krikbuzz Live server running on port ${PORT}`);
    startSimulator();
});
