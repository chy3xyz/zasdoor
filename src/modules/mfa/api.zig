//! MFA HTTP API - TOTP enrollment/verification, recovery codes, IdP, policy.

const std = @import("std");
const zmodu = @import("zmodu");
const http = zmodu.http;
const mw = @import("../../middleware/auth.zig");
const authorize_mw = @import("../../middleware/authorize.zig");
const user_svc = @import("../user/service.zig");
const audit_svc = @import("../audit/service.zig");
const service = @import("service.zig");

pub fn MfaApi(comptime Service: type, comptime UserService: type) type {
    return struct {
        const Self = @This();
        svc: *Service,
        users: *UserService,
        default_tenant_id: i64,
        audit: ?*audit_svc.AuditService = null,
        login_registry: ?*zmodu.RateLimiterRegistry = null,

        pub fn init(svc: *Service, users: *UserService, default_tenant_id: i64) Self {
            return .{ .svc = svc, .users = users, .default_tenant_id = default_tenant_id };
        }

        fn clientIpKey(ctx: *http.Context) []const u8 {
            return http.RequestUtil.getRealIp(ctx);
        }

        pub fn registerRoutes(self: *Self, group: anytype) !void {
            // Public second step of password login when a tenant requires MFA.
            // Guarded with per-IP rate limiting when a registry is bound.
            if (self.login_registry) |reg| {
                var limited = try group.use(try zmodu.http.tracing_middleware.rateLimitPerClient(reg, clientIpKey));
                try limited.post("/mfa/login/finish", loginFinish, @ptrCast(@alignCast(self)));
            } else {
                try group.post("/mfa/login/finish", loginFinish, @ptrCast(@alignCast(self)));
            }

            var g = try group.use(zmodu.http.http_middleware.jwtAuthWithSecurity(&self.users.sec.module));
            g = try g.use(mw.tokenVersionGuard(self.users.sec, self.users.store));
            g = try g.use(authorize_mw.enforce());
            try g.post("/mfa/totp/enroll", enrollTotp, @ptrCast(@alignCast(self)));
            try g.post("/mfa/totp/verify", verifyTotp, @ptrCast(@alignCast(self)));
            if (self.login_registry) |reg| {
                var vlim = try g.use(try zmodu.http.tracing_middleware.rateLimitPerClient(reg, clientIpKey));
                try vlim.post("/mfa/verify", verifyFactor, @ptrCast(@alignCast(self)));
            } else {
                try g.post("/mfa/verify", verifyFactor, @ptrCast(@alignCast(self)));
            }
            try g.get("/mfa/recovery", listRecovery, @ptrCast(@alignCast(self)));
            try g.post("/mfa/recovery", generateRecovery, @ptrCast(@alignCast(self)));
            try g.get("/mfa/policy", getPolicy, @ptrCast(@alignCast(self)));
            try g.put("/mfa/policy", setPolicy, @ptrCast(@alignCast(self)));
        }

        /// Public second step: verify password + TOTP (or recovery code when
        /// enabled by tenant policy) and issue the normal session.
        fn loginFinish(ctx: *http.Context) !void {
            const self: *Self = @ptrCast(@alignCast(ctx.user_data orelse return error.UnexpectedError));
            const Req = struct { email: []const u8, password: []const u8, code: []const u8 };
            const req = ctx.bindJsonLoose(Req) catch {
                try ctx.sendErrorResponse(400, 400, "请求体格式错误");
                return;
            };
            defer {
                ctx.allocator.free(req.email);
                ctx.allocator.free(req.password);
                ctx.allocator.free(req.code);
            }
            const session_opt = self.users.login(ctx.allocator, req.email, req.password) catch {
                try ctx.sendErrorResponse(401, 401, "邮箱或密码错误");
                return;
            };
            const session = session_opt orelse {
                try ctx.sendErrorResponse(401, 401, "邮箱或密码错误");
                return;
            };
            // Verify TOTP first; fall back to a one-time recovery code if the
            // tenant policy permits it.
            var ok = self.svc.verifyTotp(session.row.id, req.code) catch false;
            if (!ok) {
                const pol = self.svc.store.getPolicy(session.row.tenant_id) catch null;
                if (pol) |p| {
                    if (p.allow_recovery_codes) {
                        ok = self.svc.verifyRecoveryCode(session.row.id, req.code) catch false;
                    }
                }
            }
            if (!ok) {
                // A wrong second factor must not leave the newly-created IAM
                // session row active in the database.
                self.users.discardSession(session);
                try ctx.sendErrorResponse(401, 401, "MFA 验证码无效");
                return;
            }
            defer self.users.freeSession(session);
            try ctx.jsonStruct(200, .{
                .code = 0,
                .msg = "登录成功",
                .data = .{
                    .token = session.token,
                    .user = .{
                        .id = session.row.id,
                        .name = session.row.name,
                        .email = session.row.email,
                        .verified = session.row.verified,
                        .admin = session.row.admin,
                        .tenant_id = session.row.tenant_id,
                        .created_at = session.row.created_at,
                        .updated_at = session.row.updated_at,
                    },
                },
            });
        }

        const AdminActor = struct { uid: i64, tenant_id: i64 };

        fn requireUser(ctx: *http.Context, self: *Self) !?i64 {
            _ = self;
            const uid = mw.authUserId(ctx) orelse {
                try ctx.sendErrorResponse(401, 401, "未登录或登录已过期");
                return null;
            };
            return uid;
        }

        fn requireAdmin(ctx: *http.Context, self: *Self) !?AdminActor {
            const uid = (try requireUser(ctx, self)) orelse return null;
            const row_opt = self.users.getUserById(uid) catch {
                try ctx.sendErrorResponse(500, 500, "服务器内部错误");
                return null;
            };
            const row = row_opt orelse {
                try ctx.sendErrorResponse(401, 401, "用户不存在");
                return null;
            };
            defer row.free(self.users.store.allocator);
            if (!row.admin) {
                try ctx.sendErrorResponse(403, 403, "需要管理员权限");
                return null;
            }
            return .{ .uid = uid, .tenant_id = row.tenant_id };
        }

        // ENROLL: returns the base32 secret to scan into an authenticator.
        fn enrollTotp(ctx: *http.Context) !void {
            const self: *Self = @ptrCast(@alignCast(ctx.user_data orelse return error.UnexpectedError));
            const uid = (try requireUser(ctx, self)) orelse return;
            const tenant_id = mw.authTenantId(ctx) orelse self.default_tenant_id;
            const secret = self.svc.enrollTotp(tenant_id, uid) catch {
                try ctx.sendErrorResponse(500, 500, "服务器内部错误");
                return;
            };
            defer self.svc.allocator.free(secret);
            try ctx.jsonStruct(200, .{ .code = 0, .msg = "", .data = .{ .secret = secret } });
        }

        const VerifyCodeReq = struct { code: []const u8 };

        // VERIFY + ENABLE: first-time confirmation after scanning the secret.
        fn verifyTotp(ctx: *http.Context) !void {
            const self: *Self = @ptrCast(@alignCast(ctx.user_data orelse return error.UnexpectedError));
            const uid = (try requireUser(ctx, self)) orelse return;
            const req = ctx.bindJsonLoose(VerifyCodeReq) catch {
                try ctx.sendErrorResponse(400, 400, "请求体格式错误");
                return;
            };
            defer ctx.allocator.free(req.code);
            self.svc.verifyAndEnable(uid, req.code) catch |err| switch (err) {
                error.NotConfigured => {
                    try ctx.sendErrorResponse(400, 400, "尚未配置 TOTP");
                    return;
                },
                error.InvalidCode => {
                    try ctx.sendErrorResponse(400, 400, "验证码无效");
                    return;
                },
                else => {
                    try ctx.sendErrorResponse(500, 500, "服务器内部错误");
                    return;
                },
            };
            if (self.audit) |a| {
                a.log(uid, "user", "mfa.totp.enable", "user", uid, "", http.RequestUtil.getRealIp(ctx), true, mw.authTenantId(ctx) orelse self.default_tenant_id);
            }
            try ctx.jsonStruct(200, .{ .code = 0, .msg = "TOTP 已启用", .data = null });
        }

        // VERIFY as a step-up / factor check. Bound to the authenticated caller
        // (another user_id is only allowed for a same-tenant admin).
        const VerifyFactorReq = struct { user_id: ?i64 = null, code: []const u8 };
        fn verifyFactor(ctx: *http.Context) !void {
            const self: *Self = @ptrCast(@alignCast(ctx.user_data orelse return error.UnexpectedError));
            const uid = (try requireUser(ctx, self)) orelse return;
            const req = ctx.bindJsonLoose(VerifyFactorReq) catch {
                try ctx.sendErrorResponse(400, 400, "请求体格式错误");
                return;
            };
            defer ctx.allocator.free(req.code);
            const target_uid = req.user_id orelse uid;
            if (target_uid != uid) {
                const actor = (try requireAdmin(ctx, self)) orelse return;
                const target_opt = self.users.getUserById(target_uid) catch {
                    try ctx.sendErrorResponse(500, 500, "服务器内部错误");
                    return;
                };
                const target = target_opt orelse {
                    try ctx.sendErrorResponse(404, 404, "用户不存在");
                    return;
                };
                defer target.free(self.users.store.allocator);
                if (target.tenant_id != actor.tenant_id) {
                    try ctx.sendErrorResponse(403, 403, "无权验证其他租户用户的 MFA");
                    return;
                }
            }
            const ok = self.svc.verifyTotp(target_uid, req.code) catch false;
            if (!ok) {
                try ctx.sendErrorResponse(401, 401, "MFA 验证码无效");
                return;
            }
            try ctx.jsonStruct(200, .{ .code = 0, .msg = "MFA 校验通过", .data = .{ .verified = true } });
        }

        fn listRecovery(ctx: *http.Context) !void {
            const self: *Self = @ptrCast(@alignCast(ctx.user_data orelse return error.UnexpectedError));
            _ = (try requireUser(ctx, self)) orelse return;
            try ctx.jsonStruct(200, .{ .code = 0, .msg = "", .data = .{ .note = "调用 POST /mfa/recovery 重新生成恢复码，旧码立即作废" } });
        }

        fn generateRecovery(ctx: *http.Context) !void {
            const self: *Self = @ptrCast(@alignCast(ctx.user_data orelse return error.UnexpectedError));
            const uid = (try requireUser(ctx, self)) orelse return;
            const tenant_id = mw.authTenantId(ctx) orelse self.default_tenant_id;
            const codes = self.svc.generateRecoveryCodes(tenant_id, uid, 10) catch {
                try ctx.sendErrorResponse(500, 500, "服务器内部错误");
                return;
            };
            defer {
                for (codes) |c| self.svc.allocator.free(c);
                self.svc.allocator.free(codes);
            }
            try ctx.jsonStruct(200, .{ .code = 0, .msg = "恢复码已生成", .data = .{ .codes = codes } });
        }
        // MFA policy (tenant-wide requirement).
        fn getPolicy(ctx: *http.Context) !void {
            const self: *Self = @ptrCast(@alignCast(ctx.user_data orelse return error.UnexpectedError));
            _ = (try requireUser(ctx, self)) orelse return;
            const tenant_id = mw.authTenantId(ctx) orelse self.default_tenant_id;
            const p = self.svc.store.getPolicy(tenant_id) catch {
                try ctx.sendErrorResponse(500, 500, "服务器内部错误");
                return;
            };
            try ctx.jsonStruct(200, .{ .code = 0, .msg = "", .data = .{
                .require_mfa = p.require_mfa,
                .allow_recovery_codes = p.allow_recovery_codes,
                .allow_totp = p.allow_totp,
            } });
        }

        const SetPolicyReq = struct { require_mfa: ?bool = null, allow_recovery_codes: ?bool = null, allow_totp: ?bool = null };

        fn setPolicy(ctx: *http.Context) !void {
            const self: *Self = @ptrCast(@alignCast(ctx.user_data orelse return error.UnexpectedError));
            const actor = (try requireAdmin(ctx, self)) orelse return;
            const req = ctx.bindJsonLoose(SetPolicyReq) catch {
                try ctx.sendErrorResponse(400, 400, "请求体格式错误");
                return;
            };
            const cur = self.svc.store.getPolicy(actor.tenant_id) catch {
                try ctx.sendErrorResponse(500, 500, "服务器内部错误");
                return;
            };
            const require_mfa = req.require_mfa orelse cur.require_mfa;
            const allow_recovery = req.allow_recovery_codes orelse cur.allow_recovery_codes;
            const allow_totp = req.allow_totp orelse cur.allow_totp;
            self.svc.store.upsertPolicy(actor.tenant_id, require_mfa, allow_recovery, allow_totp, self.svc.now()) catch {
                try ctx.sendErrorResponse(500, 500, "服务器内部错误");
                return;
            };
            if (self.audit) |a| {
                a.log(actor.uid, "admin", "mfa.policy.update", "mfa_policy", actor.tenant_id, "", http.RequestUtil.getRealIp(ctx), true, actor.tenant_id);
            }
            try ctx.jsonStruct(200, .{ .code = 0, .msg = "策略已更新", .data = null });
        }
    };
}
