/**
 * Risk Engine Module
 * Handles risk classification, scoring, and policy decisions
 */

const RISK_ACTIONS = {
  critical: "block",
  high: "mask_and_warn",
  medium: "mask",
  low: "flag",
  safe: "allow",
};

const RISK_COLORS = {
  critical: "#FF2D55",
  high: "#FF6B35",
  medium: "#FFB800",
  low: "#4CD964",
  safe: "#34C759",
};

/**
 * Determine action based on risk level and policy options
 */
function determineAction(riskLevel, options = {}) {
  const defaultAction = RISK_ACTIONS[riskLevel] || "allow";

  if (options.block_high_risk && (riskLevel === "critical" || riskLevel === "high")) {
    return "blocked";
  }

  if (options.mask && riskLevel !== "safe") {
    return "masked";
  }

  return defaultAction;
}

/**
 * Build a policy decision object
 */
function applyPolicy(analysisResult, options = {}) {
  const { riskLevel, riskScore, findings } = analysisResult;
  const action = determineAction(riskLevel, options);

  const policyDecision = {
    action,
    riskLevel,
    riskScore,
    blocked: action === "blocked",
    masked: action === "masked" || action === "mask_and_warn",
    requiresReview: riskScore >= 5,
    complianceFlags: [],
  };

  // Compliance checks
  const types = findings.map((f) => f.type);
  if (types.includes("email") || types.includes("phone_number")) {
    policyDecision.complianceFlags.push("GDPR");
  }
  if (types.includes("credit_card")) {
    policyDecision.complianceFlags.push("PCI-DSS");
  }
  if (
    types.includes("password") ||
    types.includes("api_key") ||
    types.includes("aws_secret")
  ) {
    policyDecision.complianceFlags.push("SOC2");
  }
  if (types.includes("private_key") || types.includes("connection_string")) {
    policyDecision.complianceFlags.push("ISO-27001");
  }

  return policyDecision;
}

/**
 * Classify plain text (non-log) input for sensitive data
 */
function classifyText(text) {
  const sensitivePatterns = [
    { type: "email", regex: /[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/g, risk: "low" },
    { type: "phone", regex: /(\+\d{1,3}[\s\-]?)?\(?\d{3}\)?[\s\-]?\d{3}[\s\-]?\d{4}/g, risk: "low" },
    { type: "api_key", regex: /[A-Za-z0-9]{32,}/g, risk: "high" },
    { type: "ssn", regex: /\b\d{3}-\d{2}-\d{4}\b/g, risk: "critical" },
    { type: "credit_card", regex: /\b(?:\d[ -]?){13,16}\b/g, risk: "medium" },
  ];

  const found = [];
  sensitivePatterns.forEach(({ type, regex, risk }) => {
    regex.lastIndex = 0;
    if (regex.test(text)) {
      found.push({ type, risk });
    }
  });

  return found;
}

module.exports = { applyPolicy, determineAction, classifyText, RISK_COLORS, RISK_ACTIONS };
