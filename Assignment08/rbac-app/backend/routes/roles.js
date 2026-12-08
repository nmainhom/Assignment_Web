
const express = require("express");

const Role = require("../models/Role");
const User = require("../models/User");
const Permission = require("../models/Permission");

const {
    authenticate,
    requirePermission
} = require("../middleware/auth");

const {
    missingPermissions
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
    roleView
} = require("../utils/http");

const router = express.Router();

router.use(authenticate);


// ========================================
// HAM HO TRO
// ========================================

// Dem nguoi dung chua bi xoa dang mang role
const countUsers = (roleId) =>
    User.countDocuments({
        roles: roleId,
        status: { $ne: "deleted" }
    });


// Kiem tra danh sach permission
async function checkPermissionList(perms) {
    if (
        !Array.isArray(perms) ||
        !perms.every(p => typeof p === "string")
    ) {
        return {
            status: 400,
            code: "VALIDATION_ERROR",
            details: [
                detail(
                    "permissions",
                    "INVALID_TYPE",
                    "permissions phải là mảng mã quyền."
                )
            ]
        };
    }

    const known = new Set(
        (
            await Permission.find({
                code: { $in: perms }
            })
        ).map(p => p.code)
    );

    const unknown = perms.filter(
        p => !known.has(p)
    );

    if (unknown.length) {
        return {
            status: 400,
            code: "PERMISSION_NOT_FOUND",
            details: unknown.map(p =>
                detail(
                    "permissions",
                    "NOT_FOUND",
                    `Quyền '${p}' không tồn tại.`
                )
            )
        };
    }

    return null;
}


// Middleware nap role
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


// ========================================
// GET /roles
// ========================================

router.get(
    "/",
    requirePermission("roles:read"),
    async (req, res) => {
        const q = req.query;
        const details = [];

        const { page, limit } =
            parsePaging(q, details);

        const sort = parseSort(
            q.sort || "name",
            ["name", "code", "createdAt"],
            details
        );

        if (details.length) {
            return fail(
                res,
                400,
                "INVALID_QUERY_PARAMETER",
                "Tham số truy vấn không hợp lệ.",
                details
            );
        }

        const filter = {};

        if (q.q) {
            const re = {
                $regex: escapeRegex(String(q.q).trim()),
                $options: "i"
            };

            filter.$or = [
                { name: re },
                { code: re }
            ];
        }

        const [roles, totalItems] = await Promise.all([
            Role.find(filter)
                .sort({ ...sort, _id: 1 })
                .skip((page - 1) * limit)
                .limit(limit),

            Role.countDocuments(filter)
        ]);

        const counts = await Promise.all(
            roles.map(r => countUsers(r._id))
        );

        res.json({
            data: roles.map(
                (r, i) => roleView(r, counts[i])
            ),
            meta: pageMeta(page, limit, totalItems)
        });
    }
);


// ========================================
// POST /roles
// ========================================

router.post(
    "/",
    requirePermission("roles:create"),
    async (req, res) => {
        const body = req.body || {};

        const details = notAllowedFields(body, [
            "code",
            "name",
            "description",
            "permissions"
        ]);

        if (details.length) {
            return fail(
                res,
                400,
                "VALIDATION_ERROR",
                "Dữ liệu đầu vào không hợp lệ.",
                details
            );
        }

        const error = await checkPermissionList(
            body.permissions
        );

        if (error) {
            return fail(
                res,
                error.status,
                error.code,
                "Danh sách quyền không hợp lệ.",
                error.details
            );
        }

        const missing = missingPermissions(
            body.permissions,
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

        const code = String(body.code || "")
            .trim()
            .toLowerCase();

        if (await Role.exists({ code })) {
            return fail(
                res,
                409,
                "ROLE_CODE_EXISTS",
                "Mã vai trò đã tồn tại."
            );
        }

        const role = await Role.create({
            code,
            name: body.name,
            description: body.description,
            permissions: [
                ...new Set(body.permissions)
            ],
            isSystem: false
        });

        res.status(201)
            .location(`${req.baseUrl}/${role._id}`)
            .json(roleView(role, 0));
    }
);


// ========================================
// GET /roles/:roleId
// ========================================

router.get(
    "/:roleId",
    requirePermission("roles:read"),
    loadRole,
    async (req, res) => {
        const count = await countUsers(req.role._id);

        res.json(roleView(req.role, count));
    }
);


// ========================================
// PATCH /roles/:roleId
// ========================================

router.patch(
    "/:roleId",
    requirePermission("roles:update"),
    loadRole,
    async (req, res) => {
        const role = req.role;
        const body = req.body || {};

        const allowed = ["name", "description"];

        const details = notAllowedFields(
            body,
            allowed
        );

        if (details.length) {
            return fail(
                res,
                400,
                "FIELD_NOT_ALLOWED",
                "Có trường không được phép cập nhật.",
                details
            );
        }

        for (const k of allowed) {
            if (k in body) {
                role[k] = body[k];
            }
        }

        await role.save();

        const count = await countUsers(role._id);

        res.json(roleView(role, count));
    }
);


// ========================================
// DELETE /roles/:roleId
// ========================================

router.delete(
    "/:roleId",
    requirePermission("roles:delete"),
    loadRole,
    async (req, res) => {
        const role = req.role;

        if (role.isSystem) {
            return fail(
                res,
                409,
                "SYSTEM_ROLE_PROTECTED",
                "Không thể xóa vai trò hệ thống."
            );
        }

        const count = await countUsers(role._id);

        if (count > 0) {
            return fail(
                res,
                409,
                "ROLE_IN_USE",
                "Vai trò đang được người dùng sử dụng."
            );
        }

        await role.deleteOne();

        res.status(204).end();
    }
);


// ========================================
// GET /roles/:roleId/permissions
// ========================================

router.get(
    "/:roleId/permissions",
    requirePermission("roles:read"),
    loadRole,
    async (req, res) => {
        const permissions = await Permission.find({
            code: { $in: req.role.permissions }
        }).sort({
            resource: 1,
            code: 1
        });

        const data = permissions.map(p => ({
            code: p.code,
            resource: p.resource,
            action: p.action,
            description: p.description
        }));

        res.json({
            data,
            meta: {
                totalItems: data.length
            }
        });
    }
);


// ========================================
// PUT /roles/:roleId/permissions
// ========================================

router.put(
    "/:roleId/permissions",
    requirePermission("roles:update"),
    loadRole,
    async (req, res) => {
        const role = req.role;
        const body = req.body || {};

        const details = notAllowedFields(
            body,
            ["permissions"]
        );

        if (details.length) {
            return fail(
                res,
                400,
                "FIELD_NOT_ALLOWED",
                "Có trường không được phép cập nhật.",
                details
            );
        }

        const error = await checkPermissionList(
            body.permissions
        );

        if (error) {
            return fail(
                res,
                error.status,
                error.code,
                "Danh sách quyền không hợp lệ.",
                error.details
            );
        }

        if (role.isSystem) {
            return fail(
                res,
                409,
                "SYSTEM_ROLE_PROTECTED",
                "Không thể thay đổi quyền của vai trò hệ thống."
            );
        }

        const oldPermissions = new Set(
            role.permissions
        );

        const newPermissions = new Set(
            body.permissions
        );

        // Cac quyen duoc them
        const added = [...newPermissions].filter(
            p => !oldPermissions.has(p)
        );

        // Cac quyen bi go
        const removed = [...oldPermissions].filter(
            p => !newPermissions.has(p)
        );

        // Kiem tra ca quyen them va quyen go
        const missing = missingPermissions(
            [...added, ...removed],
            req.permissions
        );

        if (missing.length) {
            return fail(
                res,
                403,
                "PRIVILEGE_ESCALATION",
                `Không thể thay đổi các quyền: ${missing.join(", ")}.`
            );
        }

        role.permissions = [...newPermissions];

        await role.save();

        const count = await countUsers(role._id);

        res.json(roleView(role, count));
    }
);

module.exports = router;
