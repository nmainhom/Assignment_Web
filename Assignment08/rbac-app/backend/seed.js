
require("dotenv").config();
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const Permission = require("./models/Permission");
const Role = require("./models/Role");
const User = require("./models/User");

// 1. Danh sách 10 quyền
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
    description
}));

// 2. Danh sách vai trò theo ma trận quyền
const ROLES = [
    {
        code: "super-admin",
        name: "Quản trị viên tối cao",
        isSystem: true,
        permissions: PERMISSIONS.map((p) => p.code)
    },
    {
        code: "user-manager",
        name: "Quản lý người dùng",
        isSystem: true,
        permissions: [
            "users:read",
            "users:create",
            "users:update",
            "roles:read",
            "roles:assign",
            "permissions:read"
        ]
    },
    {
        code: "auditor",
        name: "Kiểm toán viên",
        isSystem: true,
        permissions: [
            "users:read",
            "roles:read",
            "permissions:read"
        ]
    },
    {
        code: "member",
        name: "Thành viên",
        isSystem: true,
        permissions: []
    },

    // Vai trò tự tạo theo yêu cầu mục 1.11
    {
        code: "user-viewer",
        name: "Người xem thông tin",
        isSystem: false,
        permissions: ["users:read"]
    }
];

// 3. Danh sách người dùng
const USERS = [
    {
        email: "20235370@sis.hust.edu.vn",
        fullName: "Nguyễn Trương Ngọc Mai",
        phone: null,
        password: process.env.SEED_ADMIN_PASSWORD,
        roles: ["super-admin"]
    },
    {
        email: "admin@example.com",
        fullName: "Quản trị viên",
        phone: null,
        password: process.env.SEED_USER_PASSWORD,
        roles: ["super-admin"]
    },
    {
        email: "manager@example.com",
        fullName: "Quản lý người dùng",
        phone: null,
        password: process.env.SEED_USER_PASSWORD,
        roles: ["user-manager"]
    },
    {
        email: "auditor@example.com",
        fullName: "Kiểm toán viên",
        phone: null,
        password: process.env.SEED_USER_PASSWORD,
        roles: ["auditor"]
    },
    {
        email: "member@example.com",
        fullName: "Thành viên",
        phone: null,
        password: process.env.SEED_USER_PASSWORD,
        roles: ["member"]
    },
    {
        email: "viewer@example.com",
        fullName: "Người xem thông tin",
        phone: null,
        password: process.env.SEED_USER_PASSWORD,
        roles: ["user-viewer"]
    }
];

// 4. Khởi tạo dữ liệu
(async () => {
    try {
        // Kiểm tra mật khẩu trước khi xóa dữ liệu
        if (!process.env.SEED_ADMIN_PASSWORD ||
            !process.env.SEED_USER_PASSWORD) {
            throw new Error("Chưa cấu hình mật khẩu seed trong .env");
        }

        await mongoose.connect(process.env.MONGODB_URI);
        console.log("Connected to MongoDB");

        // Xóa dữ liệu cũ
        await Promise.all([
            Permission.deleteMany({}),
            Role.deleteMany({}),
            User.deleteMany({})
        ]);

        // Tạo unique index
        await Promise.all([
            Permission.init(),
            Role.init(),
            User.init()
        ]);

        // Thêm danh sách quyền
        await Permission.insertMany(PERMISSIONS);

        // Thêm danh sách vai trò
        const roles = await Role.insertMany(ROLES);

        // Ánh xạ code của role sang ObjectId
        const roleId = Object.fromEntries(
            roles.map((r) => [r.code, r._id])
        );

        // Thêm danh sách người dùng
        for (const u of USERS) {
            await User.create({
                email: u.email,
                fullName: u.fullName,
                phone: u.phone ?? null,
                passwordHash: await bcrypt.hash(u.password, 10),
                roles: u.roles.map((code) => roleId[code]),
            });
        }

        console.log(
            `Đã tạo ${PERMISSIONS.length} quyền, ` +
            `${roles.length} role, ` +
            `${USERS.length} người dùng.`
        );

    } catch (err) {
        console.error("Seed Error:", err.message);
        process.exitCode = 1;
    } finally {
        await mongoose.disconnect();
    }
})();
