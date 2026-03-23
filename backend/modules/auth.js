/**
 * Authentication & Authorization Module
 * Handles JWT generation, verification, and RBAC
 */

const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const User = require("../models/User");
const AuditLog = require("../models/AuditLog");
require("dotenv").config();

const JWT_SECRET = process.env.JWT_SECRET || "fallback_secret_key";

// ─── Auth Functions ───────────────────────────────────────────────────────────

/**
 * Login user and return JWT
 */
async function login(username, password, reqInfo = {}) {
  try {
    const user = await User.findOne({ username });
    if (!user) return null;

    const valid = await bcrypt.compare(password, user.passwordHash);
    if (!valid) return null;

    // Log the action
    await AuditLog.create({
      userId: user._id,
      username: user.username,
      action: "LOGIN",
      details: "User successfully logged in",
      ip: reqInfo.ip,
      userAgent: reqInfo.userAgent,
    });

    // Sign token
    const token = jwt.sign(
      { id: user._id, username: user.username, role: user.role },
      JWT_SECRET,
      { expiresIn: "1h" }
    );

    return { token, user: { id: user._id, username: user.username, role: user.role } };
  } catch (err) {
    console.error("Login error:", err);
    return null;
  }
}

/**
 * Seed initial users if none exist
 */
async function seedUsers() {
  try {
    // 1. Ensure SISA admin exists
    const sisa = await User.findOne({ username: "SISA" });
    if (!sisa) {
      console.log("Creating SISA admin user...");
      const sisaHash = await bcrypt.hash("sisa123", 10);
      await User.create({ username: "SISA", passwordHash: sisaHash, role: "ADMIN" });
    }

    // 2. Remove legacy demo users
    const legacyUsers = ["admin", "auditor"];
    const removed = await User.deleteMany({ username: { $in: legacyUsers } });
    if (removed.deletedCount > 0) {
      console.log(`Removed ${removed.deletedCount} legacy demo users.`);
    }
  } catch (err) {
    console.error("Seeding error:", err);
  }
}

// Run seed on import (or you can call it from server.js)
seedUsers();

/**
 * Middleware: Verify JWT
 */
function verifyToken(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  const token = authHeader.split(" ")[1];

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    res.status(401).json({ error: "Invalid or expired token." });
  }
}

/**
 * Middleware: Check Role
 */
function checkRole(roles) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: "Unauthorized" });
    }

    if (!roles.includes(req.user.role)) {
      return res.status(403).json({
        error: `Requires ${roles.join(" or ")} role. Your role: ${req.user.role}`,
      });
    }
    next();
  };
}

/**
 * Register a new user (usually via invite)
 */
async function registerUser(username, password, role) {
  try {
    const existing = await User.findOne({ username });
    if (existing) throw new Error("Username already exists");

    const passwordHash = await bcrypt.hash(password, 10);
    const user = await User.create({
      username,
      passwordHash,
      role: role || "AUDITOR",
    });

    return user;
  } catch (err) {
    console.error("Registration error:", err);
    throw err;
  }
}

module.exports = {
  login,
  registerUser,
  verifyToken,
  checkRole,
};
