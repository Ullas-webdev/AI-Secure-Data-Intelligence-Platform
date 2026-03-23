/**
 * Input Parser Module
 * Extracts text content from various file types and input formats
 */

const fs = require("fs");
const path = require("path");

/**
 * Detect input type from request body / file
 */
function detectInputType(body, file) {
  if (body.input_type) return body.input_type;
  if (file) {
    const ext = path.extname(file.originalname).toLowerCase();
    if (ext === ".log" || (ext === ".txt" && body.isLog)) return "log";
    if (ext === ".txt") return "text";
    if (ext === ".pdf") return "pdf";
    if (ext === ".doc" || ext === ".docx") return "doc";
    return "file";
  }
  if (body.content && body.content.includes("SELECT ")) return "sql";
  return "text";
}

/**
 * Extract text from uploaded file based on type
 */
async function extractTextFromFile(file) {
  const ext = path.extname(file.originalname).toLowerCase();

  // Plain text / log files — read directly
  if (ext === ".txt" || ext === ".log" || ext === ".csv") {
    return fs.readFileSync(file.path, "utf8");
  }

  // PDF extraction
  if (ext === ".pdf") {
    try {
      const pdfParse = require("pdf-parse");
      const buffer = fs.readFileSync(file.path);
      const data = await pdfParse(buffer);
      return data.text;
    } catch (err) {
      throw new Error("Failed to parse PDF: " + err.message);
    }
  }

  // DOCX extraction
  if (ext === ".docx") {
    try {
      const mammoth = require("mammoth");
      const result = await mammoth.extractRawText({ path: file.path });
      return result.value;
    } catch (err) {
      throw new Error("Failed to parse DOCX: " + err.message);
    }
  }

  // Fallback: try reading as text
  try {
    return fs.readFileSync(file.path, "utf8");
  } catch {
    throw new Error(`Unsupported file type: ${ext}`);
  }
}

/**
 * Clean up temp uploaded files
 */
function cleanupFile(filePath) {
  try {
    if (filePath && fs.existsSync(filePath)) {
      fs.unlinkSync(filePath);
    }
  } catch (err) {
    console.error("Cleanup error:", err.message);
  }
}

/**
 * Validate and sanitize input content
 */
function validateInput(contentOrFile, inputType) {
  // If it's a file object (from multer)
  if (contentOrFile.path) {
    const stats = fs.statSync(contentOrFile.path);
    const sizeMB = stats.size / (1024 * 1024);

    // Logs can be up to 100MB because we stream them
    if (inputType === "log" || inputType === "text") {
      if (sizeMB > 100) {
        throw new Error("Log file too large. Maximum 100MB allowed.");
      }
    } else {
      // PDF/DOCX have a 10MB limit
      if (sizeMB > 10) {
        throw new Error(`File too large for ${inputType.toUpperCase()}. Maximum 10MB allowed.`);
      }
    }
    return true;
  }

  // If it's raw text content
  const content = contentOrFile;
  if (!content || content.trim().length === 0) {
    throw new Error("Input content is empty");
  }

  // Size limit for raw text: 5MB
  if (content.length > 5 * 1024 * 1024) {
    throw new Error("Input too large. Maximum 5MB of raw text allowed.");
  }

  return content.trim();
}

module.exports = { detectInputType, extractTextFromFile, cleanupFile, validateInput };
