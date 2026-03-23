/**
 * AI Insights Module
 * Calls Anthropic Claude API for intelligent, context-aware analysis
 */

const axios = require("axios");

const ANTHROPIC_API_URL = "https://api.anthropic.com/v1/messages";

/**
 * Get AI-powered insights from log content
 * @param {string} logContent - Raw or truncated log content
 * @param {object} regexFindings - Findings from regex analysis
 * @returns {Promise<object>} AI-generated summary, insights, and recommendations
 */
async function getAIInsights(logContent, regexFindings = []) {
  const apiKey = process.env.ANTHROPIC_API_KEY;

  if (!apiKey || apiKey === "your_anthropic_api_key_here") {
    return getFallbackInsights(regexFindings);
  }

  // Truncate log to avoid token overflow (keep first 3000 chars)
  const truncatedLog = logContent.length > 3000
    ? logContent.slice(0, 3000) + "\n...[truncated]"
    : logContent;

  const findingsSummary = regexFindings
    .slice(0, 10)
    .map((f) => `- Line ${f.line}: [${f.risk.toUpperCase()}] ${f.type} — ${f.description}`)
    .join("\n");

  const prompt = `You are a cybersecurity analyst reviewing application log files.

LOG CONTENT (may be truncated):
\`\`\`
${truncatedLog}
\`\`\`

REGEX PRE-SCAN FINDINGS:
${findingsSummary || "No regex findings"}

Analyze this log and respond ONLY with a JSON object (no markdown, no explanation):
{
  "summary": "1-2 sentence executive summary of what this log contains and its security posture",
  "anomalies": ["list of specific anomalies detected, be precise"],
  "recommendations": ["concrete, actionable security recommendations"],
  "logActivity": "brief description of what the application was doing",
  "threatLevel": "none|low|medium|high|critical",
  "additionalInsights": ["any other meaningful observations about patterns, timing, or behavior"]
}`;

  try {
    const response = await axios.post(
      ANTHROPIC_API_URL,
      {
        model: "claude-sonnet-4-20250514",
        max_tokens: 1000,
        messages: [{ role: "user", content: prompt }],
      },
      {
        headers: {
          "Content-Type": "application/json",
          "x-api-key": apiKey,
          "anthropic-version": "2023-06-01",
        },
        timeout: 30000,
      }
    );

    const rawText = response.data.content[0]?.text || "";

    // Clean and parse JSON
    const cleaned = rawText.replace(/```json|```/g, "").trim();
    const parsed = JSON.parse(cleaned);

    return {
      source: "claude-ai",
      ...parsed,
    };
  } catch (err) {
    console.error("AI insights error:", err.message);
    return getFallbackInsights(regexFindings);
  }
}

/**
 * Fallback insights when API key is not configured
 */
function getFallbackInsights(findings) {
  const types = findings.map((f) => f.type);
  const criticalCount = findings.filter((f) => f.risk === "critical").length;
  const highCount = findings.filter((f) => f.risk === "high").length;

  const anomalies = [];
  const recommendations = [];

  if (types.includes("password")) {
    anomalies.push("Plaintext password credentials found in log output");
    recommendations.push("Redact passwords from all log statements immediately");
  }
  if (types.includes("api_key")) {
    anomalies.push("API key / token exposed in log file");
    recommendations.push("Rotate all exposed API keys and audit access logs");
  }
  if (types.includes("stack_trace")) {
    anomalies.push("Unhandled exception with stack trace detected");
    recommendations.push("Implement global exception handler to sanitize error output");
  }
  if (types.includes("brute_force_attempt")) {
    anomalies.push("Multiple authentication failures suggesting brute-force attack");
    recommendations.push("Enable rate limiting and account lockout policies");
  }
  if (recommendations.length === 0) {
    recommendations.push("Continue monitoring logs for anomalies");
  }

  const threatLevel =
    criticalCount > 0 ? "critical" : highCount > 0 ? "high" : findings.length > 3 ? "medium" : "low";

  return {
    source: "rule-based",
    summary: `Log analysis detected ${findings.length} security findings across ${[...new Set(types)].length} categories.`,
    anomalies,
    recommendations,
    logActivity: "Application runtime log with security-relevant events",
    threatLevel,
    additionalInsights: [
      "Configure ANTHROPIC_API_KEY for deeper AI-powered analysis",
    ],
  };
}

/**
 * Analyze plain text / chat input
 */
async function analyzeText(text) {
  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey || apiKey === "your_anthropic_api_key_here") {
    return { summary: "Text scanned for sensitive data patterns.", source: "rule-based" };
  }

  const prompt = `Analyze the following text for sensitive data, security risks, and PII. 
Respond ONLY with JSON:
{
  "summary": "brief summary",
  "sensitiveDataFound": ["list of sensitive data types detected"],
  "riskLevel": "none|low|medium|high|critical",
  "recommendations": ["actionable steps"]
}

TEXT:
${text.slice(0, 2000)}`;

  try {
    const response = await axios.post(
      ANTHROPIC_API_URL,
      { model: "claude-sonnet-4-20250514", max_tokens: 500, messages: [{ role: "user", content: prompt }] },
      { headers: { "Content-Type": "application/json", "x-api-key": apiKey, "anthropic-version": "2023-06-01" }, timeout: 20000 }
    );
    const raw = response.data.content[0]?.text || "{}";
    return { source: "claude-ai", ...JSON.parse(raw.replace(/```json|```/g, "").trim()) };
  } catch {
    return { source: "rule-based", summary: "Text analyzed for sensitive data patterns." };
  }
}

module.exports = { getAIInsights, analyzeText };
