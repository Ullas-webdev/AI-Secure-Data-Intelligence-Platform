/**
 * Log Analyzer Module
 * Performs regex-based pattern detection + AI-powered insights on log content
 */

const fs = require("fs");
const readline = require("readline");

// ─── Risk Pattern Definitions ────────────────────────────────────────────────

const RISK_PATTERNS = [
  // CRITICAL
  {
    type: "password",
    risk: "critical",
    score: 10,
    patterns: [
      /password\s*[=:]\s*\S+/gi,
      /passwd\s*[=:]\s*\S+/gi,
      /pwd\s*[=:]\s*\S+/gi,
      /"password"\s*:\s*"[^"]+"/gi,
    ],
    description: "Plaintext password detected in logs",
  },
  {
    type: "private_key",
    risk: "critical",
    score: 10,
    patterns: [
      /-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g,
      /private[_\s]key\s*[=:]\s*\S+/gi,
    ],
    description: "Private cryptographic key found in logs",
  },

  // HIGH
  {
    type: "api_key",
    risk: "high",
    score: 8,
    patterns: [
      /api[_-]?key\s*[=:]\s*[A-Za-z0-9\-_]{16,}/gi,
      /sk-[A-Za-z0-9]{20,}/g,
      /Bearer\s+[A-Za-z0-9\-._~+/]{20,}/g,
      /token\s*[=:]\s*[A-Za-z0-9\-._~+/]{16,}/gi,
      /access[_-]?token\s*[=:]\s*[A-Za-z0-9\-._~+/]{16,}/gi,
    ],
    description: "API key or access token exposed in logs",
  },
  {
    type: "aws_secret",
    risk: "high",
    score: 9,
    patterns: [
      /AKIA[0-9A-Z]{16}/g,
      /aws[_-]?secret[_-]?access[_-]?key\s*[=:]\s*\S+/gi,
    ],
    description: "AWS credentials exposed",
  },
  {
    type: "gcp_key",
    risk: "high",
    score: 9,
    patterns: [
      /"project_id"\s*:\s*"[^"]+"/gi,
      /"private_key"\s*:\s*"[^"]+"/gi,
      /AIza[0-9A-Za-z\\-_]{35}/g,
    ],
    description: "GCP service account key or API key exposed",
  },
  {
    type: "azure_secret",
    risk: "high",
    score: 9,
    patterns: [
      /AccountKey=[a-zA-Z0-9+/=]{88}/g,
      /[a-z0-9-]{36}\.Azure\s+Secret/gi,
    ],
    description: "Azure Storage account key or secret exposed",
  },
  {
    type: "github_token",
    risk: "high",
    score: 8,
    patterns: [
      /ghp_[a-zA-Z0-9]{36,255}/g,
      /github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{50,}/g,
    ],
    description: "GitHub Personal Access Token exposed",
  },
  {
    type: "stripe_key",
    risk: "high",
    score: 8,
    patterns: [
      /sk_live_[0-9a-zA-Z]{24}/g,
      /rk_live_[0-9a-zA-Z]{24}/g,
    ],
    description: "Stripe live secret or restricted key exposed",
  },
  {
    type: "slack_webhook",
    risk: "medium",
    score: 6,
    patterns: [
      /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8}\/B[A-Z0-9]{8}\/[A-Z0-9]{24}/g,
    ],
    description: "Slack incoming webhook URL exposed",
  },
  {
    type: "connection_string",
    risk: "high",
    score: 8,
    patterns: [
      /mongodb(\+srv)?:\/\/[^@\s]+@[^\s]+/gi,
      /postgres(?:ql)?:\/\/[^@\s]+@[^\s]+/gi,
      /mysql:\/\/[^@\s]+@[^\s]+/gi,
      /redis:\/\/[^@\s]*:[^@\s]+@[^\s]+/gi,
    ],
    description: "Database connection string with credentials",
  },

  // MEDIUM
  {
    type: "stack_trace",
    risk: "medium",
    score: 5,
    patterns: [
      /at\s+[\w$.]+\s*\([\w/\\:.]+:\d+:\d+\)/g,
      /Caused by:\s+.+Exception/g,
      /NullPointerException/g,
      /Traceback \(most recent call last\)/g,
      /\.java:\d+\)/g,
      /at\s+\w+\.[\w.]+\([\w.]+\.java:\d+\)/g,
    ],
    description: "Stack trace reveals internal system structure",
  },
  {
    type: "jwt_token",
    risk: "medium",
    score: 6,
    patterns: [/eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_.+/]*/g],
    description: "JWT token found - may contain sensitive claims",
  },
  {
    type: "ip_address",
    risk: "medium",
    score: 3,
    patterns: [
      /\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/g,
    ],
    description: "Internal IP addresses exposed",
    isInternal: true, // only flag private ranges
  },
  {
    type: "credit_card",
    risk: "medium",
    score: 7,
    patterns: [/\b(?:\d[ -]?){13,16}\b/g],
    description: "Potential credit card number in logs",
  },

  // LOW
  {
    type: "email",
    risk: "low",
    score: 2,
    patterns: [/[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/g],
    description: "Email address found in logs",
  },
  {
    type: "phone_number",
    risk: "low",
    score: 2,
    patterns: [
      /(\+\d{1,3}[\s\-]?)?\(?\d{3}\)?[\s\-]?\d{3}[\s\-]?\d{4}/g,
    ],
    description: "Phone number detected in logs",
  },
  {
    type: "url_with_params",
    risk: "low",
    score: 2,
    patterns: [/https?:\/\/[^\s]+\?[^\s]+/g],
    description: "URL with query parameters may contain sensitive data",
  },
];

// Brute-force detection pattern
const BRUTE_FORCE_KEYWORDS = [
  "failed login",
  "authentication failed",
  "invalid password",
  "login attempt",
  "unauthorized",
  "access denied",
  "403",
  "401",
];

// Private IP ranges
function isPrivateIP(ip) {
  return (
    ip.startsWith("10.") ||
    ip.startsWith("192.168.") ||
    ip.startsWith("172.") ||
    ip === "127.0.0.1" ||
    ip === "::1"
  );
}

// ─── Masking Helpers ─────────────────────────────────────────────────────────

function maskValue(value, type) {
  if (!value) return "[MASKED]";
  if (type === "email") {
    const [user, domain] = value.split("@");
    return `${user.slice(0, 2)}***@${domain}`;
  }
  if (value.length <= 6) return "***";
  return value.slice(0, 3) + "*".repeat(value.length - 6) + value.slice(-3);
}

// ─── Core Analysis Functions ─────────────────────────────────────────────────

function analyzeLines(lines) {
  const findings = [];
  const lineStats = {
    errors: 0,
    warnings: 0,
    info: 0,
    debug: 0,
  };

  const failedLoginLines = [];

  lines.forEach((line, idx) => {
    const lineNum = idx + 1;
    const lineLower = line.toLowerCase();

    // Count log levels
    if (lineLower.includes(" error") || lineLower.includes("[error]")) lineStats.errors++;
    else if (lineLower.includes(" warn") || lineLower.includes("[warn]")) lineStats.warnings++;
    else if (lineLower.includes(" info") || lineLower.includes("[info]")) lineStats.info++;
    else if (lineLower.includes(" debug") || lineLower.includes("[debug]")) lineStats.debug++;

    // Track failed login lines for brute-force detection
    if (BRUTE_FORCE_KEYWORDS.some((k) => lineLower.includes(k))) {
      failedLoginLines.push(lineNum);
    }

    // Run all regex patterns against this line
    RISK_PATTERNS.forEach((patternDef) => {
      patternDef.patterns.forEach((regex) => {
        regex.lastIndex = 0; // reset stateful regex
        let match;
        while ((match = regex.exec(line)) !== null) {
          const rawValue = match[0];

          // Skip public IPs for ip_address type
          if (patternDef.type === "ip_address") {
            if (!isPrivateIP(rawValue)) continue;
          }

          // Avoid duplicate findings on same line + type
          const isDupe = findings.some(
            (f) => f.line === lineNum && f.type === patternDef.type && f.value === rawValue
          );
          if (isDupe) continue;

          findings.push({
            type: patternDef.type,
            risk: patternDef.risk,
            score: patternDef.score,
            line: lineNum,
            value: maskValue(rawValue, patternDef.type),
            rawValue, // kept internally for reporting, not returned to client unmasked
            description: patternDef.description,
          });
        }
      });
    });
  });

  // Brute-force detection
  if (failedLoginLines.length >= 3) {
    findings.push({
      type: "brute_force_attempt",
      risk: "high",
      score: 8,
      line: failedLoginLines[0],
      value: `${failedLoginLines.length} failed auth events`,
      description: `Possible brute-force attack: ${failedLoginLines.length} failed authentication events detected`,
    });
  }

  return { findings, lineStats };
}

function calculateRiskScore(findings) {
  if (findings.length === 0) return { score: 0, level: "safe" };

  // Sum scores, cap at 20
  let score = findings.reduce((acc, f) => acc + (f.score || 0), 0);
  score = Math.min(score, 20);

  let level;
  if (score >= 15) level = "critical";
  else if (score >= 10) level = "high";
  else if (score >= 5) level = "medium";
  else if (score >= 1) level = "low";
  else level = "safe";

  return { score, level };
}

function generateLocalInsights(findings, lineStats, lines) {
  const insights = [];
  const types = findings.map((f) => f.type);

  if (types.includes("password")) insights.push("⚠️ Plaintext passwords are exposed in logs — rotate credentials immediately");
  if (types.includes("api_key")) insights.push("🔑 API keys found in logs — revoke and regenerate affected keys");
  if (types.includes("aws_secret")) insights.push("☁️ AWS credentials leaked — rotate IAM keys immediately and check CloudTrail");
  if (types.includes("private_key")) insights.push("🔐 Private cryptographic key exposed — this is a critical security breach");
  if (types.includes("connection_string")) insights.push("🗄️ Database connection strings with credentials are visible — restrict log output");
  if (types.includes("stack_trace")) insights.push("📋 Stack traces reveal internal code structure and file paths to potential attackers");
  if (types.includes("jwt_token")) insights.push("🎫 JWT tokens in logs may still be valid — consider token invalidation");
  if (types.includes("brute_force_attempt")) insights.push("🚨 Brute-force attack pattern detected — implement rate limiting and account lockout");
  if (lineStats.errors > 10) insights.push(`🔴 High error rate detected: ${lineStats.errors} errors logged`);
  if (types.includes("email")) insights.push("📧 User email addresses in logs may violate GDPR/privacy regulations");
  if (types.includes("credit_card")) insights.push("💳 Potential credit card data in logs — this may violate PCI-DSS compliance");

  if (insights.length === 0) insights.push("✅ No critical security issues detected in this log sample");

  return insights;
}

// ─── Main Export ─────────────────────────────────────────────────────────────

function analyzeLog(content, options = {}) {
  const lines = content.split("\n").filter((l) => l.trim());
  const { findings, lineStats } = analyzeLines(lines);
  const { score, level } = calculateRiskScore(findings);
  const insights = generateLocalInsights(findings, lineStats, lines);

  // Apply masking: remove rawValue from output
  const safefindings = findings.map(({ rawValue, ...rest }) => rest);

  // Group findings by risk level
  const riskBreakdown = {
    critical: findings.filter((f) => f.risk === "critical").length,
    high: findings.filter((f) => f.risk === "high").length,
    medium: findings.filter((f) => f.risk === "medium").length,
    low: findings.filter((f) => f.risk === "low").length,
  };

  return {
    findings: options.mask !== false ? safefindings : findings,
    riskScore: score,
    riskLevel: level,
    riskBreakdown,
    lineStats,
    totalLines: lines.length,
    insights,
    scannedAt: new Date().toISOString(),
  };
}

/**
 * Stream-based log analysis for large files
 */
async function analyzeLogStream(filePath, options = {}) {
  const fileStream = fs.createReadStream(filePath);
  const rl = readline.createInterface({
    input: fileStream,
    crlfDelay: Infinity,
  });

  const findings = [];
  const lineStats = { errors: 0, warnings: 0, info: 0, debug: 0 };
  const failedLoginLines = [];
  let totalLines = 0;
  let previewContent = "";

  for await (const line of rl) {
    totalLines++;
    const lineNum = totalLines;
    const lineLower = line.toLowerCase();

    // Capture first 3000 chars for AI preview
    if (previewContent.length < 3000) {
      previewContent += line + "\n";
    }

    // Count log levels
    if (lineLower.includes(" error") || lineLower.includes("[error]")) lineStats.errors++;
    else if (lineLower.includes(" warn") || lineLower.includes("[warn]")) lineStats.warnings++;
    else if (lineLower.includes(" info") || lineLower.includes("[info]")) lineStats.info++;
    else if (lineLower.includes(" debug") || lineLower.includes("[debug]")) lineStats.debug++;

    // Track failed login lines
    if (BRUTE_FORCE_KEYWORDS.some((k) => lineLower.includes(k))) {
      failedLoginLines.push(lineNum);
    }

    // Run regex patterns
    RISK_PATTERNS.forEach((patternDef) => {
      patternDef.patterns.forEach((regex) => {
        regex.lastIndex = 0;
        let match;
        while ((match = regex.exec(line)) !== null) {
          const rawValue = match[0];
          if (patternDef.type === "ip_address" && !isPrivateIP(rawValue)) continue;

          // Simple de-duplication within the same line
          const isDupe = findings.some(
            (f) => f.line === lineNum && f.type === patternDef.type && f.value === maskValue(rawValue, patternDef.type)
          );
          if (isDupe) continue;

          findings.push({
            type: patternDef.type,
            risk: patternDef.risk,
            score: patternDef.score,
            line: lineNum,
            value: maskValue(rawValue, patternDef.type),
            description: patternDef.description,
          });
        }
      });
    });
    
    // Cap findings to prevent memory ballooning if file is insane (e.g. 10k findings)
    if (findings.length > 5000) break; 
  }

  // Brute-force detection
  if (failedLoginLines.length >= 3) {
    findings.push({
      type: "brute_force_attempt",
      risk: "high",
      score: 8,
      line: failedLoginLines[0],
      value: `${failedLoginLines.length} failed auth events`,
      description: `Possible brute-force attack: ${failedLoginLines.length} failed authentication events detected`,
    });
  }

  const { score, level } = calculateRiskScore(findings);
  const insights = generateLocalInsights(findings, lineStats, []); // lines array not needed for basic insights

  const riskBreakdown = {
    critical: findings.filter((f) => f.risk === "critical").length,
    high: findings.filter((f) => f.risk === "high").length,
    medium: findings.filter((f) => f.risk === "medium").length,
    low: findings.filter((f) => f.risk === "low").length,
  };

  return {
    findings,
    riskScore: score,
    riskLevel: level,
    riskBreakdown,
    lineStats,
    totalLines,
    insights,
    previewContent: previewContent.trim(),
    scannedAt: new Date().toISOString(),
  };
}

module.exports = { analyzeLog, analyzeLogStream, RISK_PATTERNS };
