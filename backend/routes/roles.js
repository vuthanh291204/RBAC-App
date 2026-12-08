const express = require("express");
const Role = require("../models/Role");
const User = require("../models/User");
const Permission = require("../models/Permission");
const { authenticate, requirePermission } = require("../middleware/auth");
const { missingPermissions } = require("../utils/rbac");
const {
  fail,
  detail,
  notAllowedFields,
  isObjectId,
  parsePaging,
  parseSort,
  escapeRegex,
  pageMeta,
  roleView,
  userView,
} = require("../utils/http");
const { logAudit } = require("../utils/audit");

const router = express.Router();
router.use(authenticate);

// Số người dùng (chưa bị xóa) đang mang role
const countUsers = (roleId) => User.countDocuments({ roles: roleId, status: { $ne: "deleted" } });

async function loadRole(req, res, next) {
  const { roleId } = req.params;
  const role = isObjectId(roleId) ? await Role.findById(roleId) : null;
  if (!role) return fail(res, 404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
  req.role = role;
  next();
}

// Kiểm tra mảng mã quyền: đúng kiểu và tồn tại trong danh mục
async function checkPermissionList(perms) {
  if (!Array.isArray(perms) || !perms.every((p) => typeof p === "string")) {
    return {
      status: 400,
      code: "VALIDATION_ERROR",
      message: "Dữ liệu đầu vào không hợp lệ.",
      details: [detail("permissions", "INVALID_TYPE", "permissions phải là mảng mã quyền.")],
    };
  }
  const known = new Set((await Permission.find({ code: { $in: perms } })).map((p) => p.code));
  const unknown = perms.filter((p) => !known.has(p));
  if (unknown.length) {
    return {
      status: 400,
      code: "PERMISSION_NOT_FOUND",
      message: "Danh sách quyền chứa mã không tồn tại.",
      details: unknown.map((p) => detail("permissions", "NOT_FOUND", `Quyền '${p}' không tồn tại.`)),
    };
  }
  return null;
}

// GET /roles — Danh sách vai trò
router.get("/", requirePermission("roles:read"), async (req, res) => {
  const q = req.query;
  const details = [];
  const { page, limit } = parsePaging(q, details);
  const sort = parseSort(q.sort || "name", ["name", "code", "createdAt"], details);
  if (details.length) {
    return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);
  }

  const filter = {};
  if (q.q && String(q.q).trim()) {
    const re = { $regex: escapeRegex(String(q.q).trim()), $options: "i" };
    filter.$or = [{ name: re }, { code: re }];
  }

  const [roles, totalItems] = await Promise.all([
    Role.find(filter)
      .sort({ ...sort, _id: 1 })
      .skip((page - 1) * limit)
      .limit(limit),
    Role.countDocuments(filter),
  ]);
  const counts = await Promise.all(roles.map((r) => countUsers(r._id)));

  res.json({
    data: roles.map((r, i) => roleView(r, counts[i])),
    meta: pageMeta(page, limit, totalItems),
  });
});

// POST /roles — Tạo vai trò
router.post("/", requirePermission("roles:create"), async (req, res) => {
  const body = req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : null;
  if (!body) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.");
  }

  const details = notAllowedFields(body, ["code", "name", "description", "permissions"]);
  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  const rawPerms = body.permissions === undefined ? [] : body.permissions;
  const permErr = await checkPermissionList(rawPerms);
  if (permErr) {
    return fail(res, permErr.status, permErr.code, permErr.message, permErr.details);
  }

  const perms = [...new Set(rawPerms)];
  const role = new Role({
    code: body.code,
    name: body.name,
    description: body.description ?? null,
    permissions: perms,
  });
  await role.validate();

  const missing = missingPermissions(perms, req.permissions);
  if (missing.length) {
    return fail(
      res,
      403,
      "PRIVILEGE_ESCALATION",
      `Không thể cấp quyền bạn không có: ${missing.join(", ")}.`
    );
  }

  if (await Role.exists({ code: role.code })) {
    return fail(res, 409, "ROLE_CODE_EXISTS", "Mã vai trò đã tồn tại.");
  }

  await role.save();

  await logAudit({
    req,
    action: "ROLE_CREATE",
    targetType: "role",
    targetId: role._id,
    targetLabel: role.code,
    details: { name: role.name, permissions: role.permissions },
  });

  res.status(201).location(`${req.baseUrl}/${role._id}`).json(roleView(role, 0));
});

// GET /roles/:roleId — Chi tiết vai trò
router.get("/:roleId", requirePermission("roles:read"), loadRole, async (req, res) => {
  const userCount = await countUsers(req.role._id);
  res.json(roleView(req.role, userCount));
});

// PATCH /roles/:roleId — Sửa tên, mô tả
router.patch("/:roleId", requirePermission("roles:update"), loadRole, async (req, res) => {
  const body = req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : null;
  if (!body) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.");
  }

  const allowed = ["name", "description"];
  const details = notAllowedFields(body, allowed);
  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  for (const k of allowed) {
    if (k in body) req.role[k] = body[k];
  }
  await req.role.save();

  const userCount = await countUsers(req.role._id);

  await logAudit({
    req,
    action: "ROLE_UPDATE",
    targetType: "role",
    targetId: req.role._id,
    targetLabel: req.role.code,
    details: { fields: Object.keys(body) },
  });

  res.json(roleView(req.role, userCount));
});

// DELETE /roles/:roleId — Xóa vai trò
router.delete("/:roleId", requirePermission("roles:delete"), loadRole, async (req, res) => {
  if (req.role.isSystem) {
    return fail(res, 409, "SYSTEM_ROLE_PROTECTED", "Không thể xóa vai trò hệ thống.");
  }

  const inUse = await countUsers(req.role._id);
  if (inUse > 0) {
    return fail(res, 409, "ROLE_IN_USE", `Vai trò đang được gán cho ${inUse} người dùng.`);
  }

  await req.role.deleteOne();

  await logAudit({
    req,
    action: "ROLE_DELETE",
    targetType: "role",
    targetId: req.role._id,
    targetLabel: req.role.code,
  });

  res.status(204).end();
});

// GET /roles/:roleId/permissions — Quyền của vai trò
router.get("/:roleId/permissions", requirePermission("roles:read"), loadRole, async (req, res) => {
  const perms = await Permission.find({ code: { $in: req.role.permissions } }).sort({
    resource: 1,
    code: 1,
  });
  const data = perms.map((p) => ({
    code: p.code,
    resource: p.resource,
    action: p.action,
    description: p.description,
  }));
  res.json({ data, meta: { totalItems: data.length } });
});

// PUT /roles/:roleId/permissions — Thay toàn bộ bộ quyền
router.put("/:roleId/permissions", requirePermission("roles:update"), loadRole, async (req, res) => {
  const body = req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : null;
  if (!body) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.");
  }

  const details = notAllowedFields(body, ["permissions"]);
  if (body.permissions === undefined) {
    details.push(detail("permissions", "REQUIRED", "Thiếu danh sách permissions."));
  }
  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  const permErr = await checkPermissionList(body.permissions);
  if (permErr) {
    return fail(res, permErr.status, permErr.code, permErr.message, permErr.details);
  }

  if (req.role.isSystem) {
    return fail(res, 409, "SYSTEM_ROLE_PROTECTED", "Không thể thay đổi bộ quyền của vai trò hệ thống.");
  }

  // Chống leo thang trên phần thay đổi (quyền thêm vào và quyền bị bớt đi)
  const nextPerms = [...new Set(body.permissions)];
  const prevSet = new Set(req.role.permissions);
  const nextSet = new Set(nextPerms);
  const added = nextPerms.filter((p) => !prevSet.has(p));
  const removed = req.role.permissions.filter((p) => !nextSet.has(p));
  const missing = missingPermissions([...added, ...removed], req.permissions);

  if (missing.length) {
    return fail(
      res,
      403,
      "PRIVILEGE_ESCALATION",
      `Bạn không thể thêm hoặc bớt quyền mà mình không có: ${missing.join(", ")}.`
    );
  }

  req.role.permissions = nextPerms;
  await req.role.save();

  const userCount = await countUsers(req.role._id);

  await logAudit({
    req,
    action: "ROLE_PERMISSIONS_UPDATE",
    targetType: "role",
    targetId: req.role._id,
    targetLabel: req.role.code,
    details: { added, removed },
  });

  res.json(roleView(req.role, userCount));
});

// Mở rộng: GET /roles/:roleId/users — Danh sách người dùng đang mang vai trò này
router.get("/:roleId/users", requirePermission("roles:read"), loadRole, async (req, res) => {
  const q = req.query;
  const details = [];
  const { page, limit } = parsePaging(q, details);
  const sort = parseSort(q.sort || "-createdAt", ["fullName", "email", "createdAt", "lastLoginAt"], details);
  if (q.status !== undefined && !["active", "locked"].includes(q.status)) {
    details.push(detail("status", "INVALID_VALUE", "status phải là active hoặc locked."));
  }
  if (details.length) {
    return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);
  }

  const filter = { roles: req.role._id, status: q.status || { $ne: "deleted" } };
  if (q.q && String(q.q).trim()) {
    const re = { $regex: escapeRegex(String(q.q).trim()), $options: "i" };
    filter.$or = [{ fullName: re }, { email: re }];
  }

  const [items, totalItems] = await Promise.all([
    User.find(filter)
      .sort({ ...sort, _id: 1 })
      .skip((page - 1) * limit)
      .limit(limit)
      .populate("roles"),
    User.countDocuments(filter),
  ]);

  res.json({ data: items.map(userView), meta: pageMeta(page, limit, totalItems) });
});

module.exports = router;
