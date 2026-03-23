const mongoose = require("mongoose");

const analysisSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  username: { type: String, required: true },
  timestamp: { type: Date, default: Date.now },
  contentType: { type: String, required: true },
  summary: { type: String },
  riskScore: { type: Number, required: true },
  riskLevel: { type: String, required: true },
  findingsCount: { type: Number, default: 0 },
  findings: { type: Array, default: [] },
  logStats: { type: Object },
  action: { type: String },
  blocked: { type: Boolean, default: false },
  status: { type: String, enum: ["SUCCESS", "FAILED"], default: "SUCCESS" },
  meta: { type: Object },
});

module.exports = mongoose.model("Analysis", analysisSchema);
