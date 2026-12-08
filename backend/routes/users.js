const express = require("express");
const bcrypt = require("bcryptjs");
const User = require("../models/User");
const Role = require("../models/Role");
const RefreshToken = require("../models/RefreshToken");
const { authenticate, requirePermission } = require("../middleware/auth");
const { missingPermissions, isLastSuperAdmin } = require("../utils/rbac");
const {
  fail,
  detail,
  notAllowedFields,
  isObjectId,
  parsePaging,
  parseSort,
  escapeRegex,
  pageMeta,
  userView,
  roleSummary,
} = require("../utils/http");
const { logAudit } = require("../utils/audit");

const router = express.Router();
router.use(authenticate); // mọi endpoint dưới đây đều cần đăng nhập

const PASSWORD_RE = /^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/;

// Middleware nạp user theo :userId (bỏ qua user đã xóa mềm)
async function loadUser(req, res, next) {
  const { userId } = req.params;
  const user = isObjectId(userId)
    ? await User.findOne({ _id: userId, status: { $ne: "deleted" } }).populate("roles")
    : null;
  if (!user) return fail(res, 404, "USER_NOT_FOUND", "Không tìm thấy người dùng.");
  req.target = user;
  next();
}

// Middleware nạp role theo :roleId
async function loadRole(req, res, next) {
  const { roleId } = req.params;
  const role = isObjectId(roleId) ? await Role.findById(roleId) : null;
  if (!role) return fail(res, 404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
  req.role = role;
  next();
}

// 2.3 GET /users — Danh sách người dùng (tìm kiếm, lọc, phân trang)
router.get("/", requirePermission("users:read"), async (req, res) => {
  const q = req.query;
  const details = [];
  const { page, limit } = parsePaging(q, details);
  const sort = parseSort(q.sort || "-createdAt", ["fullName", "email", "createdAt", "lastLoginAt"], details);

  if (q.status !== undefined && !["active", "locked"].includes(q.status)) {
    details.push(detail("status", "INVALID_VALUE", "status phải là active hoặc locked."));
  }
  if (q.roleId !== undefined && !isObjectId(q.roleId)) {
    details.push(detail("roleId", "INVALID_VALUE", "roleId phải là ObjectId hợp lệ."));
  }
  if (q.q !== undefined && String(q.q).trim().length < 2) {
    details.push(detail("q", "MIN_LENGTH", "Từ khóa tìm kiếm q phải có ít nhất 2 ký tự."));
  }

  if (details.length) {
    return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);
  }

  const filter = { status: q.status || { $ne: "deleted" } };
  if (q.roleId) filter.roles = q.roleId; // mảng chứa phần tử roleId
  if (q.q) {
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

// 2.4 POST /users — Tạo người dùng
router.post("/", requirePermission("users:create"), async (req, res) => {
  const body = req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : null;
  if (!body) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.");
  }

  // 1. Allow-list: chỉ nhận các trường này
  const details = notAllowedFields(body, ["email", "fullName", "phone", "password", "roleIds"]);
  if (!body.password || typeof body.password !== "string") {
    details.push(detail("password", "REQUIRED", "Mật khẩu không được để trống."));
  } else if (!PASSWORD_RE.test(body.password)) {
    details.push(
      detail(
        "password",
        "WEAK_PASSWORD",
        "Mật khẩu tối thiểu 8 ký tự, có chữ hoa, chữ số và ký tự đặc biệt."
      )
    );
  }

  if (body.roleIds !== undefined) {
    if (!Array.isArray(body.roleIds)) {
      details.push(detail("roleIds", "INVALID_TYPE", "roleIds phải là mảng ObjectId."));
    } else if (!body.roleIds.every((id) => isObjectId(id))) {
      details.push(detail("roleIds", "INVALID_VALUE", "roleIds chứa ObjectId không hợp lệ."));
    }
  }

  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  // 2. Vai trò: có roleIds -> cần roles:assign, mọi role phải tồn tại, không vượt quyền người gọi
  let roles = [];
  const roleIds = [...new Set((body.roleIds || []).map(String))];
  if (roleIds.length) {
    if (!req.permissions.has("roles:assign")) {
      return fail(res, 403, "FORBIDDEN", "Gán role khi tạo người dùng cần quyền roles:assign.");
    }
    roles = await Role.find({ _id: { $in: roleIds } });
    if (roles.length !== roleIds.length) {
      return fail(res, 400, "ROLE_NOT_FOUND", "Có role không tồn tại trong roleIds.");
    }
    const missing = missingPermissions(
      roles.flatMap((r) => r.permissions),
      req.permissions
    );
    if (missing.length) {
      return fail(
        res,
        403,
        "PRIVILEGE_ESCALATION",
        `Không thể gán vai trò có quyền bạn không có: ${missing.join(", ")}.`
      );
    }
  } else {
    roles = await Role.find({ code: "member" }); // mặc định
  }

  // 3. Email trùng -> 409 (kiểm tra trước để trả lỗi rõ ràng; unique index là lưới an toàn)
  if (typeof body.email === "string" && body.email.trim()) {
    const exists = await User.exists({ email: body.email.trim().toLowerCase() });
    if (exists) {
      return fail(res, 409, "EMAIL_ALREADY_EXISTS", "Email đã được sử dụng.");
    }
  }

  // 4. Tạo – lỗi validation của schema được error handler chuyển thành 400
  const user = await User.create({
    email: body.email,
    fullName: body.fullName,
    phone: body.phone ?? null,
    passwordHash: await bcrypt.hash(body.password, 10),
    roles: roles.map((r) => r._id),
  });
  await user.populate("roles");

  await logAudit({
    req,
    action: "USER_CREATE",
    targetType: "user",
    targetId: user._id,
    targetLabel: user.email,
    details: { roles: roles.map((r) => r.code) },
  });

  res.status(201).location(`${req.baseUrl}/${user._id}`).json(userView(user));
});

// GET /users/:userId — Chi tiết người dùng
router.get("/:userId", requirePermission("users:read"), loadUser, (req, res) => {
  res.json(userView(req.target));
});

// 2.5 PATCH /users/:userId — Cập nhật một phần, khóa/mở khóa
router.patch("/:userId", requirePermission("users:update"), loadUser, async (req, res) => {
  const body = req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : null;
  if (!body) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.");
  }

  const allowed = ["fullName", "phone", "email", "status"];
  const details = notAllowedFields(body, allowed);
  if ("status" in body && !["active", "locked"].includes(body.status)) {
    details.push(detail("status", "INVALID_VALUE", "status chỉ nhận active hoặc locked."));
  }
  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  if (body.status === "locked") {
    if (String(req.target._id) === String(req.user._id)) {
      return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Không thể tự khóa tài khoản của chính mình.");
    }
    if (req.target.status === "active" && (await isLastSuperAdmin(req.target))) {
      return fail(res, 409, "LAST_SUPER_ADMIN", "Không thể khóa super-admin hoạt động cuối cùng.");
    }
  }

  if (typeof body.email === "string" && body.email.trim()) {
    const nextEmail = body.email.trim().toLowerCase();
    if (nextEmail !== req.target.email) {
      const exists = await User.exists({ email: nextEmail, _id: { $ne: req.target._id } });
      if (exists) {
        return fail(res, 409, "EMAIL_ALREADY_EXISTS", "Email đã được sử dụng.");
      }
    }
  }

  const prevStatus = req.target.status;
  for (const k of allowed) {
    if (k in body) req.target[k] = body[k];
  }
  await req.target.save();

  if (req.target.status === "locked" && prevStatus !== "locked") {
    await RefreshToken.updateMany(
      { userId: req.target._id, revokedAt: null },
      { $set: { revokedAt: new Date() } }
    );
  }

  const action =
    body.status && body.status !== prevStatus
      ? body.status === "locked"
        ? "USER_LOCK"
        : "USER_UNLOCK"
      : "USER_UPDATE";

  await logAudit({
    req,
    action,
    targetType: "user",
    targetId: req.target._id,
    targetLabel: req.target.email,
    details: { fields: Object.keys(body) },
  });

  res.json(userView(req.target));
});

// 2.6 DELETE /users/:userId — Xóa mềm
router.delete("/:userId", requirePermission("users:delete"), loadUser, async (req, res) => {
  if (String(req.target._id) === String(req.user._id)) {
    return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Không thể tự xóa tài khoản của chính mình.");
  }
  if (req.target.status === "active" && (await isLastSuperAdmin(req.target))) {
    return fail(res, 409, "LAST_SUPER_ADMIN", "Không thể xóa super-admin hoạt động cuối cùng.");
  }

  req.target.status = "deleted";
  await req.target.save();

  await RefreshToken.updateMany(
    { userId: req.target._id, revokedAt: null },
    { $set: { revokedAt: new Date() } }
  );

  await logAudit({
    req,
    action: "USER_DELETE",
    targetType: "user",
    targetId: req.target._id,
    targetLabel: req.target.email,
  });

  res.status(204).end();
});

// GET /users/:userId/roles — Vai trò của người dùng
router.get("/:userId/roles", requirePermission("users:read"), loadUser, (req, res) => {
  const roles = (req.target.roles || []).filter((r) => r && r.code).map(roleSummary);
  res.json({ data: roles, meta: { totalItems: roles.length } });
});

// Mở rộng: GET /users/:userId/permissions — Quyền hiệu lực và nguồn gốc vai trò
router.get("/:userId/permissions", requirePermission("users:read"), loadUser, (req, res) => {
  const roleList = (req.target.roles || []).filter((r) => r && r.code);
  const permSources = new Map();

  for (const role of roleList) {
    for (const code of role.permissions) {
      if (!permSources.has(code)) permSources.set(code, []);
      permSources.get(code).push(roleSummary(role));
    }
  }

  const permissions = [...permSources.keys()].sort();
  const sources = permissions.map((code) => ({
    code,
    grantedBy: permSources.get(code),
  }));

  res.json({
    userId: String(req.target._id),
    permissions,
    sources,
    meta: { totalItems: permissions.length },
  });
});

// 2.7 PUT /users/:userId/roles/:roleId — Gán vai trò (idempotent)
router.put("/:userId/roles/:roleId", requirePermission("roles:assign"), loadUser, loadRole, async (req, res) => {
  const missing = missingPermissions(req.role.permissions, req.permissions);
  if (missing.length) {
    return fail(
      res,
      403,
      "PRIVILEGE_ESCALATION",
      `Không thể gán role '${req.role.code}' vì bạn không có quyền: ${missing.join(", ")}.`
    );
  }

  await User.updateOne({ _id: req.target._id }, { $addToSet: { roles: req.role._id } }); // không tạo bản trùng

  await logAudit({
    req,
    action: "USER_ROLE_ASSIGN",
    targetType: "user",
    targetId: req.target._id,
    targetLabel: req.target.email,
    details: { roleCode: req.role.code, roleName: req.role.name },
  });

  res.status(204).end();
});

// 2.7 DELETE /users/:userId/roles/:roleId — Gỡ vai trò (idempotent)
router.delete("/:userId/roles/:roleId", requirePermission("roles:assign"), loadUser, loadRole, async (req, res) => {
  if (String(req.target._id) === String(req.user._id)) {
    return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Không thể tự gỡ vai trò của chính mình.");
  }

  const missing = missingPermissions(req.role.permissions, req.permissions);
  if (missing.length) {
    return fail(
      res,
      403,
      "PRIVILEGE_ESCALATION",
      `Không thể gỡ role '${req.role.code}' vì bạn không có quyền: ${missing.join(", ")}.`
    );
  }

  if (req.role.code === "super-admin" && req.target.status === "active" && (await isLastSuperAdmin(req.target))) {
    return fail(res, 409, "LAST_SUPER_ADMIN", "Không thể gỡ vai trò super-admin khỏi super-admin cuối cùng.");
  }

  await User.updateOne({ _id: req.target._id }, { $pull: { roles: req.role._id } });

  await logAudit({
    req,
    action: "USER_ROLE_UNASSIGN",
    targetType: "user",
    targetId: req.target._id,
    targetLabel: req.target.email,
    details: { roleCode: req.role.code, roleName: req.role.name },
  });

  res.status(204).end();
});

module.exports = router;
