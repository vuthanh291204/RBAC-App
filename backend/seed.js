require("dotenv").config();
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const Permission = require("./models/Permission");
const Role = require("./models/Role");
const User = require("./models/User");
const RefreshToken = require("./models/RefreshToken");
const RevokedToken = require("./models/RevokedToken");
const LoginAttempt = require("./models/LoginAttempt");
const AuditLog = require("./models/AuditLog");

const PERMISSIONS = [
  ["users:read", "Xem danh sách và chi tiết người dùng"],
  ["users:create", "Tạo người dùng"],
  ["users:update", "Sửa thông tin, khóa/mở khóa người dùng"],
  ["users:delete", "Xóa người dùng"],
  ["roles:read", "Xem role và quyền của role"],
  ["roles:create", "Tạo role"],
  ["roles:update", "Sửa role, thay bộ quyền của role"],
  ["roles:delete", "Xóa role"],
  ["roles:assign", "Gán / gỡ role cho người dùng"],
  ["permissions:read", "Xem danh mục quyền"],
].map(([code, description]) => ({
  code,
  resource: code.split(":")[0],
  action: code.split(":")[1],
  description,
}));

const ROLES = [
  {
    code: "super-admin",
    name: "Quản trị viên tối cao",
    description: "Toàn quyền quản trị hệ thống",
    isSystem: true,
    permissions: PERMISSIONS.map((p) => p.code),
  },
  {
    code: "user-manager",
    name: "Quản lý người dùng",
    description: "Quản lý thông tin người dùng và gán vai trò phù hợp",
    isSystem: true,
    permissions: [
      "users:read",
      "users:create",
      "users:update",
      "roles:read",
      "roles:assign",
      "permissions:read",
    ],
  },
  {
    code: "auditor",
    name: "Kiểm toán viên",
    description: "Chỉ xem danh sách người dùng, vai trò và danh mục quyền",
    isSystem: true,
    permissions: ["users:read", "roles:read", "permissions:read"],
  },
  {
    code: "member",
    name: "Thành viên",
    description: "Người dùng thông thường, chỉ xem hồ sơ cá nhân",
    isSystem: true,
    permissions: [],
  },
  {
    code: "tro-giang",
    name: "Trợ giảng",
    description: "Hỗ trợ xem danh sách người dùng",
    isSystem: false,
    permissions: ["users:read", "roles:read"],
  },
];

const USERS = [
  {
    email: "thanh.vv235433@sis.hust.edu.vn",
    fullName: "Vũ Văn Thành",
    phone: "+84912345000",
    password: "Admin@2026",
    roles: ["super-admin"],
  },
  {
    email: "son.dt20235413@sis.hust.edu.vn",
    fullName: "Đỗ Thanh Sơn",
    phone: "+84912345001",
    password: "UserMgr@2026",
    roles: ["user-manager"],
  },
  {
    email: "son.nq20235418@sis.hust.edu.vn",
    fullName: "Nguyễn Quang Sơn",
    phone: "+84912345002",
    password: "Auditor@2026",
    roles: ["auditor"],
  },
  {
    email: "an.nguyen@sis.hust.edu.vn",
    fullName: "Nguyễn Văn A",
    phone: "+84912345678",
    password: "Member@2026",
    roles: ["member"],
  },
  {
    email: "binh.nguyen@sis.hust.edu.vn",
    fullName: "Nguyễn Thị B",
    phone: "+84912345004",
    password: "TroGiang@2026",
    roles: ["tro-giang"],
  },
  {
    email: "cuong.pham@sis.hust.edu.vn",
    fullName: "Phạm Văn C",
    phone: "+84912345005",
    password: "Member@2026",
    roles: ["member"],
  },
  {
    email: "dung.hoang@sis.hust.edu.vn",
    fullName: "Hoàng Thị D",
    phone: null,
    password: "Member@2026",
    roles: ["member"],
  },
  {
    email: "locked.user@sis.hust.edu.vn",
    fullName: "Vũ Văn E",
    phone: null,
    password: "Member@2026",
    roles: ["member"],
    status: "locked",
  },
];

(async () => {
  await mongoose.connect(process.env.MONGODB_URI);
  await Promise.all([
    Permission.deleteMany({}),
    Role.deleteMany({}),
    User.deleteMany({}),
    RefreshToken.deleteMany({}),
    RevokedToken.deleteMany({}),
    LoginAttempt.deleteMany({}),
    AuditLog.deleteMany({}),
  ]);
  await Promise.all([
    Permission.init(),
    Role.init(),
    User.init(),
    RefreshToken.init(),
    RevokedToken.init(),
    LoginAttempt.init(),
  ]); // tạo unique & TTL index

  await Permission.insertMany(PERMISSIONS);
  const roles = await Role.insertMany(ROLES);
  const roleId = Object.fromEntries(roles.map((r) => [r.code, r._id]));

  for (const u of USERS) {
    await User.create({
      email: u.email,
      fullName: u.fullName,
      phone: u.phone ?? null,
      passwordHash: await bcrypt.hash(u.password, 10),
      status: u.status || "active",
      roles: u.roles.map((code) => roleId[code]),
    });
  }

  console.log(`Đã tạo ${PERMISSIONS.length} quyền, ${roles.length} role, ${USERS.length} người dùng.`);
  await mongoose.disconnect();
})();
