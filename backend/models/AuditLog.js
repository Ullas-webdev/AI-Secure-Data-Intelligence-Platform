const mongoose = require("mongoose");

const auditLogSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  username: { type: String, required: true },
  action: { type: String, required: true },
  resourceId: { type: String }, // e.g. Analysis ID
  details: { type: String },
  timestamp: { type: Date, default: Date.now },
  ip: { type: String },
  userAgent: { type: String },
});

module.exports = mongoose.model("AuditLog", auditLogSchema);
