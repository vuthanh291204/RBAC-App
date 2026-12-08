const crypto = require("crypto");
const express = require("express");
const Permission = require("../models/Permission");
const { authenticate, requirePermission } = require("../middleware/auth");

const router = express.Router();
router.use(authenticate);

// GET /permissions — Danh mục quyền (hỗ trợ ETag / 304 Not Modified)
router.get("/", requirePermission("permissions:read"), async (req, res) => {
  const filter = {};
  if (req.query.resource && String(req.query.resource).trim()) {
    filter.resource = String(req.query.resource).trim();
  }

  const items = await Permission.find(filter).sort({ resource: 1, code: 1 });
  const data = items.map((p) => ({
    code: p.code,
    resource: p.resource,
    action: p.action,
    description: p.description,
  }));
  const body = { data, meta: { totalItems: data.length } };

  const etag = `"${crypto.createHash("sha256").update(JSON.stringify(body)).digest("hex").slice(0, 16)}"`;
  res.set("ETag", etag);
  res.set("Cache-Control", "private, max-age=0, must-revalidate");

  const ifNoneMatch = (req.get("If-None-Match") || "")
    .split(",")
    .map((s) => s.trim().replace(/^W\//, ""))
    .filter(Boolean);

  if (ifNoneMatch.includes("*") || ifNoneMatch.includes(etag)) {
    return res.status(304).end();
  }

  res.json(body);
});

module.exports = router;
