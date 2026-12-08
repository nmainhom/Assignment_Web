
const express = require("express");

const Permission = require("../models/Permission");

const {
    authenticate,
    requirePermission
} = require("../middleware/auth");

const router = express.Router();

router.use(authenticate);


// GET /permissions
// Lay danh muc quyen, loc theo resource

router.get(
    "/",
    requirePermission("permissions:read"),
    async (req, res) => {
        const filter = {};

        if (req.query.resource) {
            filter.resource = String(
                req.query.resource
            ).trim();
        }

        const permissions = await Permission.find(
            filter
        ).sort({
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

module.exports = router;
