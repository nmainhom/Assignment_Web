
const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const User = require("../models/User");
const { authenticate } = require("../middleware/auth");
const { fail, detail, userView } = require("../utils/http");

const router = express.Router();

const ACCESS_TTL = Number(
    process.env.ACCESS_TOKEN_TTL || 3600
);

// API đăng nhập
router.post("/auth/tokens", async (req, res) => {
    const { grantType, email, password } = req.body || {};
    const details = [];

    // Kiểm tra dữ liệu đầu vào
    if (grantType !== "password") {
        details.push(
            detail(
                "grantType",
                "UNSUPPORTED",
                "grantType phải là 'password'."
            )
        );
    }

    if (!email) {
        details.push(
            detail("email", "REQUIRED", "Thiếu email.")
        );
    }

    if (!password) {
        details.push(
            detail("password", "REQUIRED", "Thiếu mật khẩu.")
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

    // Tìm người dùng chưa bị xóa mềm
    const user = await User.findOne({
        email: String(email).trim().toLowerCase(),
        status: { $ne: "deleted" }
    }).select("+passwordHash");

    // Kiểm tra mật khẩu
    const ok = user && (
        await bcrypt.compare(
            String(password),
            user.passwordHash
        )
    );

    if (!ok) {
        return fail(
            res,
            401,
            "INVALID_CREDENTIALS",
            "Email hoặc mật khẩu không đúng."
        );
    }

    // TODO: Kiểm tra tài khoản locked
    // Bổ sung theo hướng dẫn bên dưới

    // Cập nhật thời gian đăng nhập
    user.lastLoginAt = new Date();
    await user.save();

    // Tạo access token
    const accessToken = jwt.sign(
        { sub: String(user._id) },
        process.env.JWT_SECRET,
        { expiresIn: ACCESS_TTL }
    );

    res.set("Cache-Control", "no-store");

    res.json({
        tokenType: "Bearer",
        accessToken,
        expiresIn: ACCESS_TTL
    });
});

// API lấy thông tin người dùng hiện tại
router.get("/me", authenticate, (req, res) => {
    res.json({
        ...userView(req.user),
        permissions: [...req.permissions].sort()
    });
});

module.exports = router;
