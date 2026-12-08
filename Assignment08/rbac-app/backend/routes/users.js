
const express = require("express");
const bcrypt = require("bcryptjs");

const User = require("../models/User");
const Role = require("../models/Role");

const {
    authenticate,
    requirePermission
} = require("../middleware/auth");

const {
    missingPermissions,
    isLastSuperAdmin
} = require("../utils/rbac");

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
    roleSummary
} = require("../utils/http");

const router = express.Router();

const PASSWORD_RE =
    /^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/;

// Tat ca endpoint deu yeu cau xac thuc
router.use(authenticate);


// ============================================
// MIDDLEWARE: LOAD USER
// ============================================

async function loadUser(req, res, next) {
    const { userId } = req.params;

    const user = isObjectId(userId)
        ? await User.findOne({
            _id: userId,
            status: { $ne: "deleted" }
        }).populate("roles")
        : null;

    if (!user) {
        return fail(
            res,
            404,
            "USER_NOT_FOUND",
            "Không tìm thấy người dùng."
        );
    }

    req.target = user;
    next();
}


// ============================================
// MIDDLEWARE: LOAD ROLE
// ============================================

async function loadRole(req, res, next) {
    const { roleId } = req.params;

    const role = isObjectId(roleId)
        ? await Role.findById(roleId)
        : null;

    if (!role) {
        return fail(
            res,
            404,
            "ROLE_NOT_FOUND",
            "Không tìm thấy vai trò."
        );
    }

    req.role = role;
    next();
}


// ============================================
// U1 - GET /users
// Danh sach, tim kiem, loc, sap xep, phan trang
// ============================================

router.get("/", requirePermission("users:read"), async (req, res) => {
        const q = req.query;
        const details = [];

        const { page, limit } =
            parsePaging(q, details);

        const sort = parseSort(
            q.sort || "-createdAt",
            [
                "fullName",
                "email",
                "createdAt",
                "lastLoginAt"
            ],
            details
        );

        // Kiem tra status
        if (
            q.status !== undefined &&
            !["active", "locked"].includes(q.status)
        ) {
            details.push(
                detail(
                    "status",
                    "INVALID_VALUE",
                    "status phải là active hoặc locked."
                )
            );
        }

        // Kiem tra roleId
        if (
            q.roleId !== undefined &&
            !isObjectId(q.roleId)
        ) {
            details.push(
                detail(
                    "roleId",
                    "INVALID_VALUE",
                    "roleId không hợp lệ."
                )
            );
        }

        // Kiem tra tu khoa tim kiem
        if (
            q.q !== undefined &&
            (
                typeof q.q !== "string" ||
                q.q.trim().length < 2
            )
        ) {
            details.push(
                detail(
                    "q",
                    "INVALID_VALUE",
                    "Từ khóa tìm kiếm phải có ít nhất 2 ký tự."
                )
            );
        }

        if (details.length) {
            return fail(
                res,
                400,
                "INVALID_QUERY_PARAMETER",
                "Tham số truy vấn không hợp lệ.",
                details
            );
        }

        // Khong lay nguoi dung da xoa mem
        const filter = {
            status: q.status || { $ne: "deleted" }
        };

        // Loc theo vai tro
        if (q.roleId) {
            filter.roles = q.roleId;
        }

        // Tim kiem theo ho ten hoac email
        if (q.q) {
            const re = {
                $regex: escapeRegex(q.q.trim()),
                $options: "i"
            };

            filter.$or = [
                { fullName: re },
                { email: re }
            ];
        }

        // Lay danh sach va dem tong so ban ghi
        const [items, totalItems] = await Promise.all([
            User.find(filter)
                .sort({ ...sort, _id: 1 })
                .skip((page - 1) * limit)
                .limit(limit)
                .populate("roles"),

            User.countDocuments(filter)
        ]);

        res.json({
            data: items.map(userView),
            meta: pageMeta(page, limit, totalItems)
        });
    }
);


// ============================================
// U2 - POST /users
// Tao nguoi dung moi
// ============================================

router.post(
    "/",
    requirePermission("users:create"),
    async (req, res) => {
        const body = req.body || {};

        // Allow-list
        const details = notAllowedFields(body, [
            "email",
            "fullName",
            "phone",
            "password",
            "roleIds"
        ]);

        // Kiem tra email
        if (
            typeof body.email !== "string" ||
            !body.email.trim()
        ) {
            details.push(
                detail(
                    "email",
                    "REQUIRED",
                    "Email không được để trống."
                )
            );
        }

        // Kiem tra fullName
        if (
            typeof body.fullName !== "string" ||
            !body.fullName.trim()
        ) {
            details.push(
                detail(
                    "fullName",
                    "REQUIRED",
                    "Họ tên không được để trống."
                )
            );
        }

        // Kiem tra mat khau
        if (!body.password) {
            details.push(
                detail(
                    "password",
                    "REQUIRED",
                    "Mật khẩu không được để trống."
                )
            );
        } else if (
            typeof body.password !== "string" ||
            !PASSWORD_RE.test(body.password)
        ) {
            details.push(
                detail(
                    "password",
                    "WEAK_PASSWORD",
                    "Mật khẩu tối thiểu 8 ký tự, có chữ hoa, chữ số và ký tự đặc biệt."
                )
            );
        }

        // Kiem tra roleIds
        if (
            body.roleIds !== undefined &&
            (
                !Array.isArray(body.roleIds) ||
                !body.roleIds.every(
                    id => isObjectId(id)
                )
            )
        ) {
            details.push(
                detail(
                    "roleIds",
                    "INVALID_VALUE",
                    "roleIds phải là mảng ObjectId hợp lệ."
                )
            );
        }

        if (details.length) {
            return fail(
                res,
                400,
                "VALIDATION_ERROR",
                "Dữ liệu đầu vào không hợp lệ.",
                details
            );
        }

        // Kiem tra vai tro
        let roles = [];

        const roleIds = [
            ...new Set(
                (body.roleIds || []).map(
                    id => String(id).toLowerCase()
                )
            )
        ];

        if (roleIds.length) {

            // Kiem tra quyen gan role
            if (!req.permissions.has("roles:assign")) {
                return fail(
                    res,
                    403,
                    "FORBIDDEN",
                    "Gán role khi tạo người dùng cần quyền roles:assign."
                );
            }

            roles = await Role.find({
                _id: { $in: roleIds }
            });

            // Kiem tra role co ton tai khong
            if (roles.length !== roleIds.length) {
                return fail(
                    res,
                    400,
                    "ROLE_NOT_FOUND",
                    "Có role không tồn tại trong roleIds."
                );
            }

            // Chong leo thang dac quyen
            const codes = roles.flatMap(
                r => r.permissions
            );

            const missing = missingPermissions(
                codes,
                req.permissions
            );

            if (missing.length) {
                return fail(
                    res,
                    403,
                    "PRIVILEGE_ESCALATION",
                    `Không thể cấp các quyền: ${missing.join(", ")}.`
                );
            }

        } else {

            // Vai tro mac dinh
            roles = await Role.find({
                code: "member"
            });

            if (!roles.length) {
                return fail(
                    res,
                    500,
                    "INTERNAL_ERROR",
                    "Vai trò mặc định chưa được khởi tạo."
                );
            }
        }

        // Chuan hoa email
        const email = body.email
            .trim()
            .toLowerCase();

        // Kiem tra email trung lap
        if (await User.exists({ email })) {
            return fail(
                res,
                409,
                "EMAIL_ALREADY_EXISTS",
                "Email đã được sử dụng."
            );
        }

        // Tao nguoi dung
        const user = await User.create({
            email: email,
            fullName: body.fullName,
            phone: body.phone ?? null,
            passwordHash: await bcrypt.hash(
                body.password,
                10
            ),
            roles: roles.map(r => r._id)
        });

        await user.populate("roles");

        res.status(201)
            .location(`${req.baseUrl}/${user._id}`)
            .json(userView(user));
    }
);


// ============================================
// U3 - GET /users/:userId
// Xem chi tiet nguoi dung
// ============================================

router.get(
    "/:userId",
    requirePermission("users:read"),
    loadUser,
    (req, res) => {
        res.json(userView(req.target));
    }
);


// ============================================
// U4 - PATCH /users/:userId
// Cap nhat thong tin, khoa/mo khoa tai khoan
// ============================================

router.patch(
    "/:userId",
    requirePermission("users:update"),
    loadUser,
    async (req, res) => {
        const user = req.target;
        const body = req.body || {};

        const allowed = [
            "fullName",
            "phone",
            "email",
            "status"
        ];

        const details = notAllowedFields(
            body,
            allowed
        );

        // Khong cho cap nhat truong ngoai allow-list
        if (details.length) {
            return fail(
                res,
                400,
                "FIELD_NOT_ALLOWED",
                "Có trường không được phép cập nhật.",
                details
            );
        }

        // Kiem tra status
        if (
            body.status !== undefined &&
            !["active", "locked"].includes(body.status)
        ) {
            return fail(
                res,
                400,
                "VALIDATION_ERROR",
                "Trạng thái không hợp lệ.",
                [
                    detail(
                        "status",
                        "INVALID_VALUE",
                        "status phải là active hoặc locked."
                    )
                ]
            );
        }

        // Khoa tai khoan
        if (body.status === "locked") {

            // BR-03: Chan tu khoa chinh minh
            if (
                String(req.user._id) ===
                String(user._id)
            ) {
                return fail(
                    res,
                    403,
                    "SELF_ACTION_FORBIDDEN",
                    "Không thể tự khóa tài khoản của mình."
                );
            }

            // BR-04: Bao ve super-admin cuoi cung
            if (
                user.status === "active" &&
                await isLastSuperAdmin(user)
            ) {
                return fail(
                    res,
                    409,
                    "LAST_SUPER_ADMIN",
                    "Không thể khóa super-admin đang hoạt động cuối cùng."
                );
            }
        }

        // Kiem tra email trung lap
        if (body.email !== undefined) {

            if (
                typeof body.email !== "string" ||
                !body.email.trim()
            ) {
                return fail(
                    res,
                    400,
                    "VALIDATION_ERROR",
                    "Email không hợp lệ.",
                    [
                        detail(
                            "email",
                            "INVALID_VALUE",
                            "Email không được để trống."
                        )
                    ]
                );
            }

            body.email = body.email
                .trim()
                .toLowerCase();

            const existingUser = await User.exists({
                _id: { $ne: user._id },
                email: body.email
            });

            if (existingUser) {
                return fail(
                    res,
                    409,
                    "EMAIL_ALREADY_EXISTS",
                    "Email đã được sử dụng."
                );
            }
        }

        // Chi cap nhat truong duoc gui len
        for (const k of allowed) {
            if (k in body) {
                user[k] = body[k];
            }
        }

        // save() chay validator cua schema
        await user.save();

        res.json(userView(user));
    }
);


// ============================================
// U5 - DELETE /users/:userId
// Xoa mem nguoi dung
// ============================================

router.delete(
    "/:userId",
    requirePermission("users:delete"),
    loadUser,
    async (req, res) => {
        const user = req.target;

        // BR-03: Chan tu xoa chinh minh
        if (
            String(req.user._id) ===
            String(user._id)
        ) {
            return fail(
                res,
                403,
                "SELF_ACTION_FORBIDDEN",
                "Không thể tự xóa tài khoản của mình."
            );
        }

        // BR-04: Bao ve super-admin cuoi cung
        if (
            user.status === "active" &&
            await isLastSuperAdmin(user)
        ) {
            return fail(
                res,
                409,
                "LAST_SUPER_ADMIN",
                "Không thể xóa super-admin đang hoạt động cuối cùng."
            );
        }

        // Xoa mem
        user.status = "deleted";

        await user.save();

        res.status(204).end();
    }
);


// ============================================
// UR1 - GET /users/:userId/roles
// Lay danh sach vai tro cua nguoi dung
// ============================================

router.get(
    "/:userId/roles",
    requirePermission("users:read"),
    loadUser,
    (req, res) => {
        const roles = req.target.roles;

        res.json({
            data: roles.map(roleSummary),
            meta: {
                totalItems: roles.length
            }
        });
    }
);


// ============================================
// UR2 - PUT /users/:userId/roles/:roleId
// Gan vai tro cho nguoi dung
// ============================================

router.put(
    "/:userId/roles/:roleId",
    requirePermission("roles:assign"),
    loadUser,
    loadRole,
    async (req, res) => {

        // BR-02: Chong leo thang dac quyen
        const missing = missingPermissions(
            req.role.permissions,
            req.permissions
        );

        if (missing.length) {
            return fail(
                res,
                403,
                "PRIVILEGE_ESCALATION",
                `Không thể gán role '${req.role.code}' vì bạn không có quyền: ${missing.join(", ")}.`
            );
        }

        // addToSet: khong them role trung lap
        await User.updateOne(
            { _id: req.target._id },
            {
                $addToSet: {
                    roles: req.role._id
                }
            }
        );

        res.status(204).end();
    }
);


// ============================================
// UR3 - DELETE /users/:userId/roles/:roleId
// Go vai tro cua nguoi dung
// ============================================

router.delete(
    "/:userId/roles/:roleId",
    requirePermission("roles:assign"),
    loadUser,
    loadRole,
    async (req, res) => {
        const user = req.target;
        const role = req.role;

        // BR-03: Chan tu go vai tro
        if (
            String(req.user._id) ===
            String(user._id)
        ) {
            return fail(
                res,
                403,
                "SELF_ACTION_FORBIDDEN",
                "Không thể tự gỡ vai trò của mình."
            );
        }

        // BR-02: Chong leo thang dac quyen
        const missing = missingPermissions(
            role.permissions,
            req.permissions
        );

        if (missing.length) {
            return fail(
                res,
                403,
                "PRIVILEGE_ESCALATION",
                `Không thể gỡ role '${role.code}' vì bạn không có quyền: ${missing.join(", ")}.`
            );
        }

        // BR-04: Bao ve super-admin cuoi cung
        if (
            role.code === "super-admin" &&
            user.status === "active" &&
            await isLastSuperAdmin(user)
        ) {
            return fail(
                res,
                409,
                "LAST_SUPER_ADMIN",
                "Không thể gỡ vai trò của super-admin đang hoạt động cuối cùng."
            );
        }

        // pull: go role khoi mang
        await User.updateOne(
            { _id: user._id },
            {
                $pull: {
                    roles: role._id
                }
            }
        );

        res.status(204).end();
    }
);

module.exports = router;
