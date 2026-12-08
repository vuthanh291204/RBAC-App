const AuditLog = require("../models/AuditLog");

/**
 * Ghi nhật ký thao tác vào MongoDB (không làm gián đoạn luồng chính nếu có lỗi).
 */
async function logAudit({ req, actor, action, targetType, targetId = null, targetLabel = null, details = null }) {
  try {
    const user = actor || req?.user || null;
    await AuditLog.create({
      actorId: user?._id || null,
      actorEmail: user?.email || null,
      actorName: user?.fullName || null,
      action,
      targetType,
      targetId: targetId ? String(targetId) : null,
      targetLabel,
      details,
      ip: req?.ip || req?.socket?.remoteAddress || null,
    });
  } catch (err) {
    console.error("AuditLog error:", err.message);
  }
}

function auditView(entry) {
  return {
    id: String(entry._id),
    actorId: entry.actorId ? String(entry.actorId) : null,
    actorEmail: entry.actorEmail,
    actorName: entry.actorName,
    action: entry.action,
    targetType: entry.targetType,
    targetId: entry.targetId,
    targetLabel: entry.targetLabel,
    details: entry.details,
    ip: entry.ip,
    createdAt: entry.createdAt,
  };
}

module.exports = { logAudit, auditView };
