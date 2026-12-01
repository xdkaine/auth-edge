"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.DEFAULT_DASHBOARD_LAYOUT = exports.DASHBOARD_WIDGET_KEYS = void 0;
exports.validateDashboardLayout = validateDashboardLayout;
exports.buildDashboardData = buildDashboardData;
exports.loadDashboardLayout = loadDashboardLayout;
exports.saveDashboardLayout = saveDashboardLayout;
const db_1 = require("./db");
const session_store_1 = require("./session-store");
/**
 * Auth Manager console dashboard (ADR-0012 follow-up): a fixed widget
 * registry with per-admin layout persistence. Widgets are read-only
 * operational aggregates - no secrets, no token material, no PII beyond
 * what the console already exposes.
 */
exports.DASHBOARD_WIDGET_KEYS = [
    'active_sessions',
    'distinct_users',
    'signins_24h',
    'failed_signins_24h',
    'high_risk_signins_24h',
    'registered_apps',
    'recent_activity',
];
exports.DEFAULT_DASHBOARD_LAYOUT = [
    'high_risk_signins_24h',
    'failed_signins_24h',
    'active_sessions',
    'distinct_users',
    'signins_24h',
    'recent_activity',
    'registered_apps',
];
const MAX_LAYOUT_WIDGETS = 12;
function validateDashboardLayout(input) {
    if (!Array.isArray(input) || input.length === 0 || input.length > MAX_LAYOUT_WIDGETS) {
        return { ok: false };
    }
    const seen = new Set();
    const widgets = [];
    for (const entry of input) {
        if (typeof entry !== 'string')
            return { ok: false };
        if (!exports.DASHBOARD_WIDGET_KEYS.includes(entry))
            return { ok: false };
        if (seen.has(entry))
            return { ok: false };
        seen.add(entry);
        widgets.push(entry);
    }
    return { ok: true, widgets };
}
async function buildDashboardData(redis) { return require('./admin-visibility.cjs').buildDashboardData(redis); }

async function loadDashboardLayout(db, adminUsername) {
    try {
        const row = await db.adminConsoleLayout.findUnique({
            where: { adminUsername },
            select: { widgets: true },
        });
        if (row) {
            const parsed = validateDashboardLayout(row.widgets);
            if (parsed.ok)
                return parsed.widgets;
        }
    }
    catch (error) {
        // Pre-migration deployments keep the default layout.
        console.error('[auth] dashboard layout read failed', error);
    }
    return exports.DEFAULT_DASHBOARD_LAYOUT;
}
async function saveDashboardLayout(db, adminUsername, widgets) {
    await db.adminConsoleLayout.upsert({
        where: { adminUsername },
        update: { widgets },
        create: { adminUsername, widgets },
    });
}
//# sourceMappingURL=admin-dashboard.js.map