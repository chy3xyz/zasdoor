//! Agent HTTP API - create/inspect/deactivate agents, issue + verify agent tokens.

const std = @import("std");
const zmodu = @import("zmodu");
const http = zmodu.http;
const mw = @import("../../middleware/auth.zig");
const authorize_mw = @import("../../middleware/authorize.zig");
const user_svc = @import("../user/service.zig");
const audit_svc = @import("../audit/service.zig");
const service = @import("service.zig");
const oauth_service = @import("../oauth/service.zig");

pub fn AgentApi(comptime Service: type, comptime UserService: type) type {
    return struct {
        const Self = @This();
        svc: *Service,
        users: *UserService,
        default_tenant_id: i64,
        audit: ?*audit_svc.AuditService = null,

        pub fn init(svc: *Service, users: *UserService, default_tenant_id: i64) Self {
            return .{ .svc = svc, .users = users, .default_tenant_id = default_tenant_id };
        }

        pub fn registerRoutes(self: *Self, group: anytype) !void {
            var g = try group.use(zmodu.http.http_middleware.jwtAuthWithSecurity(&self.users.sec.module));
            g = try g.use(mw.tokenVersionGuard(self.users.sec, self.users.store));
            g = try g.use(authorize_mw.enforce());
            try g.get("/agents", list, @ptrCast(@alignCast(self)));
            try g.post("/agents", create, @ptrCast(@alignCast(self)));
            try g.post("/agents/token/verify", verifyToken, @ptrCast(@alignCast(self)));
            try g.get("/agents/{id}", get, @ptrCast(@alignCast(self)));
            try g.post("/agents/{id}/deactivate", deactivate, @ptrCast(@alignCast(self)));
            try g.post("/agents/{id}/token", issueToken, @ptrCast(@alignCast(self)));
            try g.post("/agents/{id}/invoke", invoke, @ptrCast(@alignCast(self)));
        }

        const Caller = struct {
            uid: i64,
            admin: bool,
            tenant_id: i64,
        };

        fn requireCaller(self: *Self, ctx: *http.Context) !?Caller {
            const uid = mw.authUserId(ctx) orelse {
                try ctx.sendErrorResponse(401, 401, "未登录或登录已过期");
                return null;
            };
            const row_opt = self.users.getUserById(uid) catch {
                try ctx.sendErrorResponse(500, 500, "服务器内部错误");
                return null;
            };
            const row = row_opt orelse {
                try ctx.sendErrorResponse(401, 401, "用户不存在");
                return null;
            };
            defer row.free(self.users.store.allocator);
            return .{ .uid = uid, .admin = row.admin, .tenant_id = row.tenant_id };
        }

        /// Fetch agent `{id}` and enforce tenant + ownership/admin isolation.
        /// Caller owns the returned row and must free it with `self.svc.allocator`.
        fn loadAuthorizedAgent(self: *Self, ctx: *http.Context, caller: Caller, id: i64) !?service.AgentRow {
            const row_opt = self.svc.getAgent(id) catch {
                try ctx.sendErrorResponse(500, 500, "服务器内部错误");
                return null;
            };
            const row = row_opt orelse {
                try ctx.sendErrorResponse(404, 404, "Agent 不存在");
                return null;
            };
            if (row.tenant_id != caller.tenant_id or (!caller.admin and row.owner_user_id != caller.uid)) {
                row.free(self.svc.allocator);
                try ctx.sendErrorResponse(403, 403, "无权访问该 Agent");
                return null;
            }
            return row;
        }

        /// Map an agent-authorization failure to the documented HTTP status:
        /// 403 for missing capability / expired / unusable identity,
        /// 429 for exhausted budget, 500 for unexpected store failures.
        fn sendAgentError(ctx: *http.Context, err: service.AgentError) !void {
            switch (err) {
                error.MissingCapability => try ctx.sendErrorResponse(403, 403, "Agent 无此操作能力"),
                error.Expired, error.NotUsable => try ctx.sendErrorResponse(403, 403, "Agent 已失效或未授权"),
                error.BudgetExceeded, error.InsufficientBudget => try ctx.sendErrorResponse(429, 429, "Agent 预算不足"),
                error.Unexpected => try ctx.sendErrorResponse(500, 500, "服务器内部错误"),
            }
        }

        const AgentDto = struct {
            id: i64,
            name: []const u8,
            owner_user_id: i64,
            budget: i64,
            budget_period_seconds: i64,
            expires_at: i64,
            active: bool,
        };

        fn agentToDto(row: service.AgentRow) AgentDto {
            return .{
                .id = row.id,
                .name = row.name,
                .owner_user_id = row.owner_user_id,
                .budget = row.budget,
                .budget_period_seconds = row.budget_period_seconds,
                .expires_at = row.expires_at,
                .active = row.active,
            };
        }

        fn list(ctx: *http.Context) !void {
            const self: *Self = @ptrCast(@alignCast(ctx.user_data orelse return error.UnexpectedError));
            const caller = (try self.requireCaller(ctx)) orelse return;
            const params = zmodu.http.PageParams.parse(ctx, .{ .max_page_size = 100 });
            const owner_filter: ?i64 = if (caller.admin) null else caller.uid;
            var result = self.svc.listAgentsForTenant(params.page, params.page_size, caller.tenant_id, owner_filter) catch |err| {
                std.log.err("internal error: {s}", .{@errorName(err)});
                try ctx.sendErrorResponse(500, 500, "服务器内部错误");
                return;
            };
            defer result.free(self.svc.allocator);
            const dtos = try zmodu.http.Extract.toDtoList(ctx.allocator, result.items, AgentDto, agentToDto);
            try zmodu.http.sendPaged(ctx, dtos, @intCast(result.total), params, .ruoyi);
        }

        const CreateAgentReq = struct {
            name: []const u8,
            description: ?[]const u8 = null,
            capabilities: ?[]const u8 = null,
            scopes: ?[]const u8 = null,
            budget: ?i64 = null,
            period_seconds: ?i64 = null,
            expires_at: ?i64 = null,
        };

        fn create(ctx: *http.Context) !void {
            const self: *Self = @ptrCast(@alignCast(ctx.user_data orelse return error.UnexpectedError));
            const caller = (try self.requireCaller(ctx)) orelse return;
            const req = ctx.bindJsonLoose(CreateAgentReq) catch {
                try ctx.sendErrorResponse(400, 400, "请求体格式错误");
                return;
            };
            defer ctx.allocator.free(req.name);
            defer if (req.description) |v| ctx.allocator.free(v);
            defer if (req.capabilities) |v| ctx.allocator.free(v);
            defer if (req.scopes) |v| ctx.allocator.free(v);
            const id = self.svc.createAgent(
                caller.tenant_id,
                caller.uid,
                req.name,
                req.description orelse "",
                req.capabilities orelse "[]",
                req.scopes orelse "[]",
                req.budget orelse 0,
                req.period_seconds orelse 86400,
                req.expires_at orelse 0,
            ) catch {
                try ctx.sendErrorResponse(500, 500, "服务器内部错误");
                return;
            };
            if (self.audit) |a| {
                a.log(caller.uid, "user", "agent.create", "agent", id, req.name, http.RequestUtil.getRealIp(ctx), true, caller.tenant_id);
            }
            try ctx.jsonStruct(201, .{ .code = 0, .msg = "Agent 已创建", .data = .{ .id = id } });
        }

        fn get(ctx: *http.Context) !void {
            const self: *Self = @ptrCast(@alignCast(ctx.user_data orelse return error.UnexpectedError));
            const caller = (try self.requireCaller(ctx)) orelse return;
            const id = ctx.paramInt(i64, "id") catch {
                try ctx.sendErrorResponse(400, 400, "无效的 Agent ID");
                return;
            };
            const row = (try self.loadAuthorizedAgent(ctx, caller, id)) orelse return;
            defer row.free(self.svc.allocator);
            try ctx.jsonStruct(200, .{ .code = 0, .msg = "", .data = .{
                .id = row.id,
                .name = row.name,
                .owner_user_id = row.owner_user_id,
                .budget = row.budget,
                .budget_period_seconds = row.budget_period_seconds,
                .expires_at = row.expires_at,
                .active = row.active,
            } });
        }

        fn deactivate(ctx: *http.Context) !void {
            const self: *Self = @ptrCast(@alignCast(ctx.user_data orelse return error.UnexpectedError));
            const caller = (try self.requireCaller(ctx)) orelse return;
            const id = ctx.paramInt(i64, "id") catch {
                try ctx.sendErrorResponse(400, 400, "无效的 Agent ID");
                return;
            };
            const row = (try self.loadAuthorizedAgent(ctx, caller, id)) orelse return;
            defer row.free(self.svc.allocator);
            self.svc.setActive(id, false) catch {
                try ctx.sendErrorResponse(500, 500, "服务器内部错误");
                return;
            };
            if (self.audit) |a| {
                a.log(caller.uid, if (caller.admin) "admin" else "user", "agent.deactivate", "agent", id, "", http.RequestUtil.getRealIp(ctx), true, caller.tenant_id);
            }
            try ctx.jsonStruct(200, .{ .code = 0, .msg = "Agent 已停用", .data = null });
        }

        const IssueTokenReq = struct {
            ttl: ?i64 = null,
            /// When present, issuance is gated on this capability from the
            /// agent's allow-list. `agent.token.issue` is the conventional
            /// value for self-service minting. Omitted = owner/admin path.
            capability: ?[]const u8 = null,
        };

        fn issueToken(ctx: *http.Context) !void {
            const self: *Self = @ptrCast(@alignCast(ctx.user_data orelse return error.UnexpectedError));
            const caller = (try self.requireCaller(ctx)) orelse return;
            const id = ctx.paramInt(i64, "id") catch {
                try ctx.sendErrorResponse(400, 400, "无效的 Agent ID");
                return;
            };
            const row = (try self.loadAuthorizedAgent(ctx, caller, id)) orelse return;
            defer row.free(self.svc.allocator);
            const req = ctx.bindJsonLoose(IssueTokenReq) catch IssueTokenReq{ .ttl = null, .capability = null };
            defer if (req.capability) |v| ctx.allocator.free(v);
            const ttl = req.ttl orelse 3600;

            // Explicit capability-gated path: the target agent must hold the
            // requested capability before a token is minted.
            if (req.capability) |cap| {
                const minted = self.svc.issueAgentTokenFor(id, ttl, cap) catch |err| {
                    try sendAgentError(ctx, err);
                    return;
                };
                defer self.svc.allocator.free(minted);
                if (self.audit) |a| {
                    a.log(caller.uid, if (caller.admin) "admin" else "user", "agent.token.issue", "agent", id, cap, http.RequestUtil.getRealIp(ctx), true, caller.tenant_id);
                }
                try ctx.jsonStruct(200, .{ .code = 0, .msg = "", .data = .{ .access_token = minted, .token_type = "Bearer" } });
                return;
            }

            const tok_opt = self.svc.issueAgentToken(id, ttl) catch {
                try ctx.sendErrorResponse(500, 500, "服务器内部错误");
                return;
            };
            const tok = tok_opt orelse {
                try ctx.sendErrorResponse(400, 400, "Agent 不可用(已停用或过期)");
                return;
            };
            defer self.svc.allocator.free(tok);
            if (self.audit) |a| {
                a.log(caller.uid, if (caller.admin) "admin" else "user", "agent.token.issue", "agent", id, "", http.RequestUtil.getRealIp(ctx), true, caller.tenant_id);
            }
            try ctx.jsonStruct(200, .{ .code = 0, .msg = "", .data = .{ .access_token = tok, .token_type = "Bearer" } });
        }

        /// Mediated execution entry point. The authenticated owner/admin mediates
        /// an operation on agent `{id}`; the service enforces that agent's
        /// declared capability allow-list and atomically charges the cost
        /// from its per-period budget before returning 200.
        const InvokeReq = struct {
            capability: []const u8,
            cost: ?i64 = null,
        };

        fn invoke(ctx: *http.Context) !void {
            const self: *Self = @ptrCast(@alignCast(ctx.user_data orelse return error.UnexpectedError));
            const caller = (try self.requireCaller(ctx)) orelse return;
            const id = ctx.paramInt(i64, "id") catch {
                try ctx.sendErrorResponse(400, 400, "无效的 Agent ID");
                return;
            };
            const row = (try self.loadAuthorizedAgent(ctx, caller, id)) orelse return;
            defer row.free(self.svc.allocator);
            const req = ctx.bindJsonLoose(InvokeReq) catch {
                try ctx.sendErrorResponse(400, 400, "请求体格式错误");
                return;
            };
            defer ctx.allocator.free(req.capability);
            if (req.capability.len == 0) {
                try ctx.sendErrorResponse(400, 400, "capability 不能为空");
                return;
            }
            const cost = req.cost orelse 1;
            if (cost < 0) {
                try ctx.sendErrorResponse(400, 400, "cost 不能为负数");
                return;
            }
            const remaining = self.svc.invoke(id, req.capability, cost) catch |err| {
                try sendAgentError(ctx, err);
                return;
            };
            try ctx.jsonStruct(200, .{ .code = 0, .msg = "", .data = .{ .remaining_budget = remaining } });
        }

        const VerifyTokenReq = struct { token: []const u8 };

        fn verifyToken(ctx: *http.Context) !void {
            const self: *Self = @ptrCast(@alignCast(ctx.user_data orelse return error.UnexpectedError));
            _ = (try self.requireCaller(ctx)) orelse return;
            const req = ctx.bindJsonLoose(VerifyTokenReq) catch {
                try ctx.sendErrorResponse(400, 400, "请求体格式错误");
                return;
            };
            defer ctx.allocator.free(req.token);
            const payload = oauth_service.verifyJwt(ctx.allocator, self.users.sec.module.jwt_secret, req.token) catch {
                try ctx.jsonStruct(200, .{ .code = 0, .msg = "", .data = .{ .valid = false, .reason = "签名无效" } });
                return;
            };
            defer ctx.allocator.free(payload);
            try ctx.jsonStruct(200, .{ .code = 0, .msg = "", .data = .{ .valid = true, .payload = payload } });
        }
    };
}
