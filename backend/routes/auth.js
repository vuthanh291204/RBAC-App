const crypto = require("crypto");
const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const User = require("../models/User");
const RefreshToken = require("../models/RefreshToken");
const RevokedToken = require("../models/RevokedToken");
const LoginAttempt = require("../models/LoginAttempt");
const { authenticate } = require("../middleware/auth");
const { fail, detail, notAllowedFields, isObjectId, userView } = require("../utils/http");
const { logAudit } = require("../utils/audit");

const router = express.Router();

const ACCESS_TTL = Number(process.env.ACCESS_TOKEN_TTL || 3600);
const REFRESH_TTL = Number(process.env.REFRESH_TOKEN_TTL || 604800);
const PASSWORD_RE = /^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/;

const MAX_FAILED_ATTEMPTS = 5;
const ATTEMPT_WINDOW_MS = 15 * 60 * 1000;
const LOCK_DURATION_MS = 5 * 60 * 1000;

const hashToken = (token) => crypto.createHash("sha256").update(token).digest("hex");

async function issueTokenPair(user) {
  const accessToken = jwt.sign(
    { sub: String(user._id) },
    process.env.JWT_SECRET,
    { expiresIn: ACCESS_TTL, jwtid: crypto.randomUUID() }
  );

  const refreshToken = jwt.sign(
    { sub: String(user._id), type: "refresh" },
    process.env.JWT_SECRET,
    { expiresIn: REFRESH_TTL, jwtid: crypto.randomUUID() }
  );

  await RefreshToken.create({
    tokenHash: hashToken(refreshToken),
    userId: user._id,
    expiresAt: new Date(Date.now() + REFRESH_TTL * 1000),
  });

  return {
    tokenType: "Bearer",
    accessToken,
    expiresIn: ACCESS_TTL,
    refreshToken,
    refreshExpiresIn: REFRESH_TTL,
  };
}

async function recordFailedLogin(key) {
  const now = new Date();
  let attempt = await LoginAttempt.findOne({ key });

  if (!attempt || now.getTime() - attempt.firstAttemptAt.getTime() > ATTEMPT_WINDOW_MS) {
    attempt = new LoginAttempt({
      key,
      count: 1,
      firstAttemptAt: now,
      lockedUntil: null,
      expiresAt: new Date(now.getTime() + ATTEMPT_WINDOW_MS),
    });
    await attempt.save();
    return attempt;
  }

  attempt.count += 1;
  if (attempt.count >= MAX_FAILED_ATTEMPTS) {
    attempt.lockedUntil = new Date(now.getTime() + LOCK_DURATION_MS);
    attempt.expiresAt = new Date(Math.max(attempt.expiresAt.getTime(), attempt.lockedUntil.getTime()));
  }
  await attempt.save();
  return attempt;
}

// POST /auth/tokens — Đăng nhập (password) hoặc cấp lại token (refresh_token)
router.post("/auth/tokens", async (req, res) => {
  const body = req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : {};
  const { grantType, email, password, refreshToken } = body;

  // Mở rộng: Refresh token
  if (grantType === "refresh_token") {
    if (!refreshToken || typeof refreshToken !== "string") {
      return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", [
        detail("refreshToken", "REQUIRED", "Thiếu refreshToken."),
      ]);
    }

    let payload;
    try {
      payload = jwt.verify(refreshToken, process.env.JWT_SECRET);
    } catch (err) {
      return err.name === "TokenExpiredError"
        ? fail(res, 401, "TOKEN_EXPIRED", "Refresh token đã hết hạn. Vui lòng đăng nhập lại.")
        : fail(res, 401, "INVALID_TOKEN", "Refresh token không hợp lệ.");
    }

    if (payload.type !== "refresh" || !isObjectId(payload.sub)) {
      return fail(res, 401, "INVALID_TOKEN", "Refresh token không hợp lệ.");
    }

    const tokenHash = hashToken(refreshToken);
    const stored = await RefreshToken.findOne({ tokenHash });
    if (!stored || stored.revokedAt || stored.expiresAt <= new Date()) {
      if (stored && stored.revokedAt) {
        // Phát hiện tái sử dụng refresh token đã thu hồi -> thu hồi toàn bộ chuỗi của user
        await RefreshToken.updateMany(
          { userId: stored.userId, revokedAt: null },
          { $set: { revokedAt: new Date() } }
        );
      }
      return fail(res, 401, "INVALID_TOKEN", "Refresh token không còn hiệu lực.");
    }

    const user = await User.findById(payload.sub);
    if (!user || user.status !== "active") {
      return fail(res, 401, "INVALID_TOKEN", "Phiên đăng nhập không còn hiệu lực.");
    }

    const nextTokens = await issueTokenPair(user);
    stored.revokedAt = new Date();
    stored.replacedByTokenHash = hashToken(nextTokens.refreshToken);
    await stored.save();

    await logAudit({
      req,
      actor: user,
      action: "AUTH_REFRESH",
      targetType: "auth",
      targetId: user._id,
      targetLabel: user.email,
    });

    res.set("Cache-Control", "no-store");
    return res.json(nextTokens);
  }

  const details = [];
  if (grantType !== "password") {
    details.push(detail("grantType", "UNSUPPORTED", "grantType phải là 'password' hoặc 'refresh_token'."));
  }
  if (!email || typeof email !== "string" || !email.trim()) {
    details.push(detail("email", "REQUIRED", "Thiếu email."));
  }
  if (!password || typeof password !== "string") {
    details.push(detail("password", "REQUIRED", "Thiếu mật khẩu."));
  }
  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  const normalizedEmail = email.trim().toLowerCase();
  const attemptKey = `${req.ip || "unknown"}:${normalizedEmail}`;

  // Mở rộng: Giới hạn số lần đăng nhập sai (429)
  const attempt = await LoginAttempt.findOne({ key: attemptKey });
  if (attempt && attempt.lockedUntil && attempt.lockedUntil > new Date()) {
    const retryAfter = Math.max(1, Math.ceil((attempt.lockedUntil.getTime() - Date.now()) / 1000));
    res.set("Retry-After", String(retryAfter));
    return fail(
      res,
      429,
      "TOO_MANY_REQUESTS",
      `Đăng nhập sai quá nhiều lần. Vui lòng thử lại sau ${retryAfter} giây.`
    );
  }

  const user = await User.findOne({ email: normalizedEmail, status: { $ne: "deleted" } }).select("+passwordHash");
  const ok = user && (await bcrypt.compare(password, user.passwordHash));
  if (!ok) {
    await recordFailedLogin(attemptKey);
    return fail(res, 401, "INVALID_CREDENTIALS", "Email hoặc mật khẩu không đúng.");
  }

  if (user.status === "locked") {
    return fail(res, 403, "ACCOUNT_LOCKED", "Tài khoản đã bị khóa.");
  }

  if (attempt) {
    await LoginAttempt.deleteOne({ key: attemptKey });
  }

  user.lastLoginAt = new Date();
  await user.save();

  const tokens = await issueTokenPair(user);

  await logAudit({
    req,
    actor: user,
    action: "AUTH_LOGIN",
    targetType: "auth",
    targetId: user._id,
    targetLabel: user.email,
  });

  res.set("Cache-Control", "no-store");
  res.json(tokens);
});

// Mở rộng: Đăng xuất phía server (thu hồi access token hiện tại và refresh token)
router.delete("/auth/tokens", authenticate, async (req, res) => {
  const body = req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : {};

  if (req.tokenPayload?.jti && req.tokenPayload?.exp) {
    await RevokedToken.updateOne(
      { jti: req.tokenPayload.jti },
      {
        $setOnInsert: {
          jti: req.tokenPayload.jti,
          userId: req.user._id,
          expiresAt: new Date(req.tokenPayload.exp * 1000),
        },
      },
      { upsert: true }
    );
  }

  if (body.all === true) {
    await RefreshToken.updateMany(
      { userId: req.user._id, revokedAt: null },
      { $set: { revokedAt: new Date() } }
    );
  } else if (typeof body.refreshToken === "string" && body.refreshToken.trim()) {
    await RefreshToken.updateOne(
      { tokenHash: hashToken(body.refreshToken.trim()), userId: req.user._id, revokedAt: null },
      { $set: { revokedAt: new Date() } }
    );
  }

  await logAudit({
    req,
    action: "AUTH_LOGOUT",
    targetType: "auth",
    targetId: req.user._id,
    targetLabel: req.user.email,
    details: { allSessions: body.all === true },
  });

  res.status(204).end();
});

// GET /me — Hồ sơ + vai trò + quyền hiệu lực của tôi
router.get("/me", authenticate, (req, res) => {
  res.json({ ...userView(req.user), permissions: [...req.permissions].sort() });
});

// Mở rộng: PATCH /me — Tự cập nhật thông tin cá nhân (fullName, phone)
router.patch("/me", authenticate, async (req, res) => {
  const body = req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : null;
  if (!body) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.");
  }

  const details = notAllowedFields(body, ["fullName", "phone"]);
  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  for (const k of ["fullName", "phone"]) {
    if (k in body) req.user[k] = body[k];
  }
  await req.user.save();

  await logAudit({
    req,
    action: "ME_UPDATE",
    targetType: "me",
    targetId: req.user._id,
    targetLabel: req.user.email,
    details: { fields: Object.keys(body) },
  });

  res.json({ ...userView(req.user), permissions: [...req.permissions].sort() });
});

// Mở rộng: PUT /me/password — Đổi mật khẩu của chính mình
router.put("/me/password", authenticate, async (req, res) => {
  const body = req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : null;
  if (!body) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.");
  }

  const details = notAllowedFields(body, ["currentPassword", "newPassword"]);
  if (!body.currentPassword || typeof body.currentPassword !== "string") {
    details.push(detail("currentPassword", "REQUIRED", "Mật khẩu hiện tại không được để trống."));
  }
  if (!body.newPassword || typeof body.newPassword !== "string") {
    details.push(detail("newPassword", "REQUIRED", "Mật khẩu mới không được để trống."));
  } else if (!PASSWORD_RE.test(body.newPassword)) {
    details.push(
      detail(
        "newPassword",
        "WEAK_PASSWORD",
        "Mật khẩu tối thiểu 8 ký tự, có chữ hoa, chữ số và ký tự đặc biệt."
      )
    );
  }
  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  const user = await User.findById(req.user._id).select("+passwordHash");
  const matched = user && (await bcrypt.compare(body.currentPassword, user.passwordHash));
  if (!matched) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", [
      detail("currentPassword", "INVALID_VALUE", "Mật khẩu hiện tại không đúng."),
    ]);
  }

  user.passwordHash = await bcrypt.hash(body.newPassword, 10);
  await user.save();

  await RefreshToken.updateMany(
    { userId: user._id, revokedAt: null },
    { $set: { revokedAt: new Date() } }
  );

  await logAudit({
    req,
    action: "ME_PASSWORD_CHANGE",
    targetType: "me",
    targetId: user._id,
    targetLabel: user.email,
  });

  res.status(204).end();
});

module.exports = router;
