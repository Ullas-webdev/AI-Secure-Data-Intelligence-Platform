/**
 * AI Secure Data Intelligence Platform
 * Main Express Server
 */

require("dotenv").config();
const express = require("express");
const cors = require("cors");
const multer = require("multer");
const path = require("path");
const { v4: uuidv4 } = require("uuid");
const mongoose = require("mongoose");
const rateLimit = require("express-rate-limit");

const { analyzeLog } = require("./modules/logAnalyzer");
const { applyPolicy, classifyText } = require("./modules/riskEngine");
const { getAIInsights, analyzeText } = require("./modules/aiInsights");
const { detectInputType, extractTextFromFile, cleanupFile, validateInput } = require("./modules/inputParser");
const nodemailer = require("nodemailer");
const User = require("./models/User");
const Analysis = require("./models/Analysis");
const AuditLog = require("./models/AuditLog");
const Invite = require("./models/Invite");
const { login, registerUser, verifyToken, checkRole } = require("./modules/auth");

const app = express();
const PORT = process.env.PORT || 3000;
const MONGODB_URI = process.env.MONGODB_URI || "mongodb://localhost:27017/log_analyzer";

// ─── Database Connection ──────────────────────────────────────────────────────

mongoose
  .connect(MONGODB_URI)
  .then(() => console.log("Connected to MongoDB established"))
  .catch((err) => console.error("MongoDB connection error:", err));

// ─── Middleware ───────────────────────────────────────────────────────────────

app.use(cors());
app.use(express.json({ limit: "10mb" }));
app.use(express.urlencoded({ extended: true, limit: "10mb" }));
app.use(express.static(path.join(__dirname, "../frontend")));

// ─── Rate Limiting ────────────────────────────────────────────────────────────

// General API limiter: 100 requests per 15 mins
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  message: { error: "Too many requests from this IP, please try again after 15 minutes" },
  standardHeaders: true,
  legacyHeaders: false,
});

// Stricter limiter for Auth/Invites: 5 requests per 15 mins
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  message: { error: "Too many login/register attempts, please try again after 15 minutes" },
  standardHeaders: true,
  legacyHeaders: false,
});

// Invite creation limiter: 10 requests per 15 mins
const inviteLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: { error: "Too many invitation attempts, please try again after 15 minutes" },
  standardHeaders: true,
  legacyHeaders: false,
});

// Apply global limiter to all /api routes
app.use("/api/", apiLimiter);
app.use("/analyze", apiLimiter);

// File upload config
const upload = multer({
  dest: "uploads/",
  limits: { fileSize: 10 * 1024 * 1024 }, // 10MB
  fileFilter: (req, file, cb) => {
    const allowed = [".txt", ".log", ".pdf", ".doc", ".docx", ".csv"];
    const ext = path.extname(file.originalname).toLowerCase();
    if (allowed.includes(ext)) cb(null, true);
    else cb(new Error(`File type ${ext} not supported`));
  },
});

// ─── Request Logger ───────────────────────────────────────────────────────────

app.use((req, res, next) => {
  console.log(`[${new Date().toISOString()}] ${req.method} ${req.path}`);
  next();
});

// ─── Auth Routes ─────────────────────────────────────────────────────────────

/**
 * Login route
 * POST /api/login
 */
app.post("/api/login", authLimiter, async (req, res) => {
  const { username, password } = req.body;
  
  if (!username || !password) {
    return res.status(400).json({ error: "Username and password are required." });
  }

  const result = await login(username, password, {
    ip: req.ip,
    userAgent: req.headers["user-agent"],
  });
  if (!result) {
    return res.status(401).json({ error: "Invalid credentials." });
  }

  res.json(result);
});

// ─── Protected Routes ────────────────────────────────────────────────────────

/**
 * Health check (Public or Protected, let's keep it public but show user context)
 */
app.get("/health", (req, res) => {
  res.json({
    status: "ok",
    service: "AI Secure Data Intelligence Platform",
    version: "1.0.0",
    timestamp: new Date().toISOString(),
    aiEnabled: !!(process.env.ANTHROPIC_API_KEY && process.env.ANTHROPIC_API_KEY !== "your_anthropic_api_key_here"),
  });
});

/**
 * Main analysis endpoint (Protected - ADMIN only can run analyses)
 * POST /analyze
 */
app.post("/analyze", verifyToken, checkRole(["ADMIN"]), upload.single("file"), async (req, res) => {
  const requestId = uuidv4();
  const startTime = Date.now();
  let filePath = null;

  try {
    // ── 1. Extract and Validate ──────────────────────────────────────────────
    let content = "";
    let inputType = "text";
    let analysisResult;

    if (req.file) {
      filePath = req.file.path;
      inputType = detectInputType(req.body, req.file);
      
      // Validate file size (handles both streaming and non-streaming limits)
      validateInput(req.file, inputType);

      if (inputType === "log" || inputType === "text") {
        // STREAMING: Efficiently process large log files
        analysisResult = await analyzeLogStream(filePath, {
          mask: req.body.mask !== "false",
        });
        content = analysisResult.previewContent; // Sample for AI insights
      } else {
        // BUFFERING: Extract text for PDF/DOCX (max 10MB)
        content = await extractTextFromFile(req.file);
        content = validateInput(content, inputType);
      }
    } else if (req.body.content) {
      content = req.body.content;
      inputType = detectInputType(req.body, null);
      content = validateInput(content, inputType);
    } else {
      return res.status(400).json({
        error: "No input provided. Send 'content' field or upload a file.",
      });
    }

    const options = {
      mask: req.body.mask !== "false",
      block_high_risk: req.body.block_high_risk === "true",
      log_analysis: req.body.log_analysis !== "false",
    };

    // ── 2. Run Analysis (if not already done via stream) ─────────────────────
    let aiInsights = null;

    if (!analysisResult) {
      if (inputType === "log" || inputType === "text" || inputType === "file") {
        analysisResult = analyzeLog(content, options);
      } else if (inputType === "sql") {
        // SQL-specific analysis
        const { classifyText } = require("./modules/riskEngine");
        const textFindings = classifyText(content);
        analysisResult = {
          findings: textFindings.map((f, i) => ({ ...f, line: i + 1 })),
          riskScore: textFindings.length * 3,
          riskLevel: textFindings.length > 2 ? "high" : "low",
          riskBreakdown: { critical: 0, high: 0, medium: 0, low: textFindings.length },
          lineStats: { errors: 0, warnings: 0, info: 0, debug: 0 },
          totalLines: content.split("\n").length,
          insights: ["SQL query analyzed for sensitive data patterns"],
          scannedAt: new Date().toISOString(),
        };
        aiInsights = await analyzeText(content);
      } else {
        // Generic text/chat/doc
        const { classifyText } = require("./modules/riskEngine");
        const textFindings = classifyText(content);
        analysisResult = {
          findings: textFindings.map((f, i) => ({ ...f, line: i + 1, score: 3 })),
          riskScore: textFindings.length * 2,
          riskLevel: textFindings.some((f) => f.risk === "high") ? "high" : "low",
          riskBreakdown: { critical: 0, high: 0, medium: 0, low: textFindings.length },
          lineStats: {},
          totalLines: content.split("\n").length,
          insights: ["Content scanned for sensitive data"],
          scannedAt: new Date().toISOString(),
        };
        aiInsights = await analyzeText(content);
      }
    }

    // ── 3. AI Insights (enrich results) ─────────────────────────────────────
    if (!aiInsights) {
      aiInsights = await getAIInsights(content, analysisResult.findings);
    }

    // ── 4. Apply Policy ─────────────────────────────────────────────────────
    const policy = applyPolicy(analysisResult, options);

    // ── 5. Build Response ───────────────────────────────────────────────────
    const processingTime = Date.now() - startTime;

    const response = {
      requestId,
      contentType: inputType,
      summary: aiInsights?.summary || analysisResult.insights[0] || "Analysis complete",
      findings: analysisResult.findings,
      riskScore: analysisResult.riskScore,
      riskLevel: analysisResult.riskLevel,
      riskBreakdown: analysisResult.riskBreakdown,
      action: policy.action,
      blocked: policy.blocked,
      complianceFlags: policy.complianceFlags,
      requiresReview: policy.requiresReview,
      insights: [
        ...(aiInsights?.anomalies || []),
        ...analysisResult.insights,
      ].filter(Boolean).slice(0, 8),
      recommendations: aiInsights?.recommendations || [],
      logStats: {
        totalLines: analysisResult.totalLines,
        ...(analysisResult.lineStats || {}),
      },
      aiAnalysis: aiInsights
        ? {
            source: aiInsights.source,
            threatLevel: aiInsights.threatLevel,
            logActivity: aiInsights.logActivity,
            additionalInsights: aiInsights.additionalInsights || [],
          }
        : null,
      meta: {
        processingTimeMs: processingTime,
        scannedAt: analysisResult.scannedAt,
        aiEnabled: aiInsights?.source === "claude-ai",
      },
    };

    // ─── PERSISTENCE ───
    try {
      const savedAnalysis = await Analysis.create({
        userId: req.user.id,
        username: req.user.username,
        contentType: response.contentType,
        summary: response.summary,
        riskScore: response.riskScore,
        riskLevel: response.riskLevel,
        findingsCount: response.findings.length,
        findings: response.findings,
        logStats: response.logStats,
        action: response.action,
        blocked: response.blocked,
        meta: response.meta,
      });

      // Log the event
      await AuditLog.create({
        userId: req.user.id,
        username: req.user.username,
        action: "RUN_ANALYSIS",
        resourceId: savedAnalysis._id,
        details: `Analyzed ${response.contentType} input. Score: ${response.riskScore}`,
        ip: req.ip,
        userAgent: req.headers["user-agent"],
      });

      // Add ID to response
      response.id = savedAnalysis._id;
    } catch (dbErr) {
      console.error("Database persistence error:", dbErr);
      // We don't fail the request if DB fails, but we log it
    }

    res.json(response);
  } catch (err) {
    console.error(`[${requestId}] Error:`, err.message);
    res.status(err.message.includes("not supported") ? 400 : 500).json({
      requestId,
      error: err.message,
    });
  } finally {
    if (filePath) cleanupFile(filePath);
  }
});

/**
 * Get supported input types and capabilities
 */
app.get("/capabilities", (req, res) => {
  res.json({
    supportedInputTypes: ["text", "file", "sql", "chat", "log"],
    supportedFileFormats: [".txt", ".log", ".pdf", ".doc", ".docx", ".csv"],
    detectionCategories: [
      "passwords", "api_keys", "aws_secrets", "private_keys",
      "connection_strings", "jwt_tokens", "emails", "phone_numbers",
      "credit_cards", "ip_addresses", "stack_traces", "brute_force_attempts",
    ],
    riskLevels: ["safe", "low", "medium", "high", "critical"],
    complianceStandards: ["GDPR", "PCI-DSS", "SOC2", "ISO-27001"],
    aiPowered: !!(process.env.ANTHROPIC_API_KEY && process.env.ANTHROPIC_API_KEY !== "your_anthropic_api_key_here"),
  });
});

// ─── Auditor API Endpoints ───────────────────────────────────────────────────

/**
 * Get all past analyses with filters
 * GET /api/analyses
 */
app.get("/api/analyses", verifyToken, checkRole(["ADMIN", "AUDITOR"]), async (req, res) => {
  const { contentType, riskLevel, username, startDate, endDate, search } = req.query;
  const filter = {};

  if (contentType) filter.contentType = contentType;
  if (riskLevel) filter.riskLevel = riskLevel;
  if (username) filter.username = new RegExp(username, "i");
  if (startDate || endDate) {
    filter.timestamp = {};
    if (startDate) filter.timestamp.$gte = new Date(startDate);
    if (endDate) filter.timestamp.$lte = new Date(endDate);
  }
  if (search) {
    filter.$or = [
      { summary: { $regex: search, $options: "i" } },
      { username: { $regex: search, $options: "i" } },
    ];
  }

  try {
    const reports = await Analysis.find(filter).sort({ timestamp: -1 }).limit(100);
    res.json(reports);
  } catch (err) {
    res.status(500).json({ error: "Failed to fetch reports" });
  }
});

/**
 * Get audit trail
 * GET /api/audit-trail
 */
app.get("/api/audit-trail", verifyToken, checkRole(["ADMIN", "AUDITOR"]), async (req, res) => {
  try {
    const logs = await AuditLog.find().sort({ timestamp: -1 }).limit(100);
    res.json(logs);
  } catch (err) {
    res.status(500).json({ error: "Failed to fetch audit trail" });
  }
});

/**
 * Get aggregated stats for the dashboard
 * GET /api/stats
 */
app.get("/api/stats", verifyToken, checkRole(["ADMIN", "AUDITOR"]), async (req, res) => {
  try {
    const totalAnalyses = await Analysis.countDocuments();
    const blockedAnalyses = await Analysis.countDocuments({ blocked: true });
    const criticalRisks = await Analysis.countDocuments({ riskLevel: "critical" });
    const uniqueUsers = (await Analysis.distinct("userId")).length;

    // Last 7 days trend
    const sevenDaysAgo = new Date();
    sevenDaysAgo.setDate(sevenDaysAgo.getDate() - 7);

    const trend = await Analysis.aggregate([
      { $match: { timestamp: { $gte: sevenDaysAgo } } },
      {
        $group: {
          _id: { $dateToString: { format: "%Y-%m-%d", date: "$timestamp" } },
          count: { $sum: 1 },
          risks: { $sum: { $cond: [{ $in: ["$riskLevel", ["high", "critical"]] }, 1, 0] } }
        }
      },
      { $sort: { _id: 1 } }
    ]);

    res.json({
      totalAnalyses,
      blockedAnalyses,
      criticalRisks,
      uniqueUsers,
      trend,
    });
  } catch (err) {
    console.error("Stats error:", err);
    res.status(500).json({ error: "Failed to fetch stats" });
  }
});

// ─── Invite API Endpoints ───────────────────────────────────────────────────

// Setup Email Transporter
const transporter = nodemailer.createTransport({
  host: process.env.EMAIL_HOST || "smtp.gmail.com",
  port: parseInt(process.env.EMAIL_PORT) || 587,
  secure: false, // true for 465, false for other ports
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS ? process.env.EMAIL_PASS.replace(/\s+/g, "") : "",
  },
  tls: {
    rejectUnauthorized: false
  }
});

/**
 * Send Invite Link
 * POST /api/invites
 */
app.post("/api/invites", verifyToken, checkRole(["ADMIN"]), inviteLimiter, async (req, res) => {
  const { email, role } = req.body;
  const baseUrl = process.env.BASE_URL || `http://localhost:${PORT}`;

  if (!email) return res.status(400).json({ error: "Email is required" });

  try {
    // Check if invite already exists
    let invite = await Invite.findOne({ email });
    if (invite && invite.status === "PENDING") {
      invite.token = require("crypto").randomBytes(32).toString("hex");
      invite.expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);
      await invite.save();
    } else {
      invite = await Invite.create({
        email,
        role: role || "AUDITOR",
        invitedBy: req.user.id,
      });
    }

    const inviteLink = `${baseUrl}?invite=${invite.token}`;
    console.log(`[INVITE] New invitation link created for ${email}: ${inviteLink}`);

    // Send Email (Catch errors and proceed)
    let emailSent = false;
    try {
      const mailOptions = {
        from: `"AI Secure Platform" <${process.env.EMAIL_USER}>`,
        to: email,
        subject: "Invitation to join AI Secure Data Intelligence Platform",
        html: `
          <div style="font-family: sans-serif; max-width: 600px; margin: 0 auto; padding: 20px; border: 1px solid #eee; border-radius: 10px;">
            <h2 style="color: #0080ff;">Security Platform Invitation</h2>
            <p>Hello,</p>
            <p>You have been invited to join the <strong>AI Secure Data Intelligence Platform</strong> as a <strong>${invite.role}</strong>.</p>
            <p>Please click the button below to set up your account and password:</p>
            <div style="text-align: center; margin: 30px 0;">
              <a href="${inviteLink}" style="background-color: #0080ff; color: white; padding: 12px 24px; text-decoration: none; border-radius: 5px; font-weight: bold;">Set Up Account</a>
            </div>
            <p style="font-size: 12px; color: #666;">This link will expire in 24 hours.</p>
            <hr style="border: none; border-top: 1px solid #eee; margin: 20px 0;" />
            <p style="font-size: 10px; color: #999;">If you did not expect this invitation, please ignore this email.</p>
          </div>
        `,
      };
      await transporter.sendMail(mailOptions);
      emailSent = true;
    } catch (err) {
      console.warn("Email delivery failed:", err.message);
    }

    // Log the action
    await AuditLog.create({
      userId: req.user.id,
      username: req.user.username,
      action: "SEND_INVITE",
      details: `Sent ${invite.role} invite to ${email} (Email Sent: ${emailSent})`,
      ip: req.ip,
    });

    res.json({ 
      message: emailSent ? "Invite sent successfully" : "Invite created but email delivery failed (Check .env configuration)", 
      emailSent,
      inviteLink 
    });
  } catch (err) {
    console.error("Invite error:", err);
    res.status(500).json({ error: "Could not create invitation." });
  }
});

/**
 * Get invite details
 * GET /api/invites/:token
 */
app.get("/api/invites/:token", async (req, res) => {
  try {
    const invite = await Invite.findOne({ token: req.params.token, status: "PENDING" });
    if (!invite || invite.expiresAt < new Date()) {
      return res.status(404).json({ error: "Invalid or expired invitation token." });
    }
    res.json({ email: invite.email, role: invite.role });
  } catch (err) {
    res.status(500).json({ error: "Server error" });
  }
});

/**
 * Accept invite and create user
 * POST /api/invites/accept
 */
app.post("/api/invites/accept", authLimiter, async (req, res) => {
  const { token, username, password } = req.body;

  if (!token || !username || !password) {
    return res.status(400).json({ error: "All fields are required" });
  }

  try {
    const invite = await Invite.findOne({ token, status: "PENDING" });
    if (!invite || invite.expiresAt < new Date()) {
      return res.status(400).json({ error: "Invalid or expired token" });
    }

    // Register User
    const user = await registerUser(username, password, invite.role);

    // Update Invite
    invite.status = "ACCEPTED";
    await invite.save();

    // Log the event
    await AuditLog.create({
      userId: user._id,
      username: user.username,
      action: "ACCEPT_INVITE",
      details: `User ${username} joined via invitation`,
      ip: req.ip,
    });

    // Auto-login (optional, let's just return success so frontend can redirect to login)
    res.json({ message: "Account created successfully. You can now log in." });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// ─── 404 Handler ──────────────────────────────────────────────────────────────

app.use((req, res) => {
  res.status(404).json({ error: "Route not found" });
});

// ─── Error Handler ────────────────────────────────────────────────────────────

app.use((err, req, res, next) => {
  if (err instanceof multer.MulterError) {
    return res.status(400).json({ error: `Upload error: ${err.message}` });
  }
  console.error("Unhandled error:", err);
  res.status(500).json({ error: "Internal server error" });
});

// ─── Start Server ─────────────────────────────────────────────────────────────

app.listen(PORT, () => {
  console.log(`
╔══════════════════════════════════════════════════════╗
║   AI Secure Data Intelligence Platform               ║
║   Running on http://localhost:${PORT}                   ║
║   AI Mode: ${process.env.ANTHROPIC_API_KEY ? "ENABLED ✓" : "DISABLED (set ANTHROPIC_API_KEY)"}                ║
╚══════════════════════════════════════════════════════╝
  `);
});

module.exports = app;
