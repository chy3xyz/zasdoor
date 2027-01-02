//! Persistence over the zent Client — AI platform tables.

const std = @import("std");
const zent = @import("zent");
const crud = zent.crud_helpers;
const model = @import("model.zig");
const schema = @import("../../schema.zig");

const graph = zent.codegen.graph.buildGraph(&.{
    model.AiProvider,
    model.AiSession,
    model.AiMessage,
    model.AiApproval,
    model.AiRun,
});
pub const infos = graph.types;
pub const Client = schema.Client;

pub const ProviderInfo = infos[0];
pub const SessionInfo = infos[1];
pub const MessageInfo = infos[2];
pub const ApprovalInfo = infos[3];
pub const RunInfo = infos[4];

// 单表图,用于逐表迁移(zent migrate 的 comptime 有每调用分支配额)。
pub const provider_infos = zent.codegen.graph.buildGraph(&.{model.AiProvider}).types;
pub const session_infos = zent.codegen.graph.buildGraph(&.{model.AiSession}).types;
pub const message_infos = zent.codegen.graph.buildGraph(&.{model.AiMessage}).types;
pub const approval_infos = zent.codegen.graph.buildGraph(&.{model.AiApproval}).types;
pub const run_infos = zent.codegen.graph.buildGraph(&.{model.AiRun}).types;

// ── Rows ───────────────────────────────────────────────────────────────────

pub const ProviderRow = struct {
    id: i64,
    name: []const u8,
    endpoint: []const u8,
    api_keys_encrypted: []const u8,
    models: []const u8,
    fallback_providers: []const u8,
    enabled: bool,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: ProviderRow, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        allocator.free(self.endpoint);
        allocator.free(self.api_keys_encrypted);
        allocator.free(self.models);
        allocator.free(self.fallback_providers);
    }
};

pub const SessionRow = struct {
    id: i64,
    user_id: i64,
    tenant_id: i64,
    title: []const u8,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: SessionRow, allocator: std.mem.Allocator) void {
        allocator.free(self.title);
    }
};

pub const MessageRow = struct {
    id: i64,
    session_id: i64,
    role: []const u8,
    content: []const u8,
    reasoning_content: []const u8,
    created_at: i64,

    pub fn free(self: MessageRow, allocator: std.mem.Allocator) void {
        allocator.free(self.role);
        allocator.free(self.content);
        allocator.free(self.reasoning_content);
    }
};

pub const ApprovalRow = struct {
    id: i64,
    session_id: i64,
    requested_by: i64,
    skill_name: []const u8,
    args: []const u8,
    status: []const u8,
    approved_by: i64,
    approved_at: i64,
    created_at: i64,

    pub fn free(self: ApprovalRow, allocator: std.mem.Allocator) void {
        allocator.free(self.skill_name);
        allocator.free(self.args);
        allocator.free(self.status);
    }
};

pub const RunRow = struct {
    id: i64,
    session_id: i64,
    user_id: i64,
    tenant_id: i64,
    kind: []const u8,
    prompt: []const u8,
    model: []const u8,
    tokens_in: i64,
    tokens_out: i64,
    steps: i64,
    tool_calls: i64,
    tool_errors: i64,
    status: []const u8,
    err: []const u8,
    created_at: i64,

    pub fn free(self: RunRow, allocator: std.mem.Allocator) void {
        allocator.free(self.kind);
        allocator.free(self.prompt);
        allocator.free(self.model);
        allocator.free(self.status);
        allocator.free(self.err);
    }
};

// ── List results ───────────────────────────────────────────────────────────

pub const ProviderListResult = struct {
    items: []ProviderRow,
    total: i64,
    pub fn free(self: *ProviderListResult, allocator: std.mem.Allocator) void {
        for (self.items) |r| r.free(allocator);
        allocator.free(self.items);
    }
};

pub const SessionListResult = struct {
    items: []SessionRow,
    total: i64,
    pub fn free(self: *SessionListResult, allocator: std.mem.Allocator) void {
        for (self.items) |r| r.free(allocator);
        allocator.free(self.items);
    }
};

pub const MessageListResult = struct {
    items: []MessageRow,
    total: i64,
    pub fn free(self: *MessageListResult, allocator: std.mem.Allocator) void {
        for (self.items) |r| r.free(allocator);
        allocator.free(self.items);
    }
};

pub const ApprovalListResult = struct {
    items: []ApprovalRow,
    total: i64,
    pub fn free(self: *ApprovalListResult, allocator: std.mem.Allocator) void {
        for (self.items) |r| r.free(allocator);
        allocator.free(self.items);
    }
};

pub const RunListResult = struct {
    items: []RunRow,
    total: i64,
    pub fn free(self: *RunListResult, allocator: std.mem.Allocator) void {
        for (self.items) |r| r.free(allocator);
        allocator.free(self.items);
    }
};

pub const RunCursorPage = struct {
    items: []RunRow,
    next_cursor: ?i64,
    has_more: bool,
    pub fn free(self: *RunCursorPage, allocator: std.mem.Allocator) void {
        for (self.items) |r| r.free(allocator);
        allocator.free(self.items);
    }
};

pub const NotifyApprovalArgs = struct {
    user_id: i64,
    title: []const u8,
    body: []const u8,
    kind: []const u8,
};

/// Daily token usage for quota checks (sum by user).
pub const QuotaAgg = struct {
    tokens_in: i64 = 0,
    tokens_out: i64 = 0,
};

// ── Store ──────────────────────────────────────────────────────────────────

pub const AiStore = struct {
    allocator: std.mem.Allocator,
    client: Client,

    pub fn init(allocator: std.mem.Allocator, client: Client) AiStore {
        return .{ .allocator = allocator, .client = client };
    }

    fn dupProvider(self: *AiStore, e: anytype) !ProviderRow {
        const name = try self.allocator.dupe(u8, e.name);
        errdefer self.allocator.free(name);
        const endpoint = try self.allocator.dupe(u8, e.endpoint);
        errdefer self.allocator.free(endpoint);
        const keys = try self.allocator.dupe(u8, e.api_keys_encrypted);
        errdefer self.allocator.free(keys);
        const models = try self.allocator.dupe(u8, e.models);
        errdefer self.allocator.free(models);
        const fb = try self.allocator.dupe(u8, e.fallback_providers);
        errdefer self.allocator.free(fb);
        return .{
            .id = e.id,
            .name = name,
            .endpoint = endpoint,
            .api_keys_encrypted = keys,
            .models = models,
            .fallback_providers = fb,
            .enabled = e.enabled,
            .created_at = e.created_at orelse 0,
            .updated_at = e.updated_at orelse 0,
        };
    }

    fn dupSession(self: *AiStore, e: anytype) !SessionRow {
        const title = try self.allocator.dupe(u8, e.title);
        errdefer self.allocator.free(title);
        return .{
            .id = e.id,
            .user_id = e.user_id,
            .tenant_id = e.tenant_id,
            .title = title,
            .created_at = e.created_at orelse 0,
            .updated_at = e.updated_at orelse 0,
        };
    }

    fn dupMessage(self: *AiStore, e: anytype) !MessageRow {
        const role = try self.allocator.dupe(u8, e.role);
        errdefer self.allocator.free(role);
        const content = try self.allocator.dupe(u8, e.content);
        errdefer self.allocator.free(content);
        const reasoning = try self.allocator.dupe(u8, e.reasoning_content);
        errdefer self.allocator.free(reasoning);
        return .{
            .id = e.id,
            .session_id = e.session_id,
            .role = role,
            .content = content,
            .reasoning_content = reasoning,
            .created_at = e.created_at orelse 0,
        };
    }

    fn dupApproval(self: *AiStore, e: anytype) !ApprovalRow {
        const skill_name = try self.allocator.dupe(u8, e.skill_name);
        errdefer self.allocator.free(skill_name);
        const args = try self.allocator.dupe(u8, e.args);
        errdefer self.allocator.free(args);
        const status = try self.allocator.dupe(u8, e.status);
        errdefer self.allocator.free(status);
        return .{
            .id = e.id,
            .session_id = e.session_id,
            .requested_by = e.requested_by,
            .skill_name = skill_name,
            .args = args,
            .status = status,
            .approved_by = e.approved_by,
            .approved_at = e.approved_at,
            .created_at = e.created_at orelse 0,
        };
    }

    fn dupRun(self: *AiStore, e: anytype) !RunRow {
        const kind = try self.allocator.dupe(u8, e.kind);
        errdefer self.allocator.free(kind);
        const prompt = try self.allocator.dupe(u8, e.prompt);
        errdefer self.allocator.free(prompt);
        const model_name = try self.allocator.dupe(u8, e.model);
        errdefer self.allocator.free(model_name);
        const status = try self.allocator.dupe(u8, e.status);
        errdefer self.allocator.free(status);
        const err = try self.allocator.dupe(u8, e.err_msg);
        errdefer self.allocator.free(err);
        return .{
            .id = e.id,
            .session_id = e.session_id,
            .user_id = e.user_id,
            .tenant_id = e.tenant_id,
            .kind = kind,
            .prompt = prompt,
            .model = model_name,
            .tokens_in = e.tokens_in,
            .tokens_out = e.tokens_out,
            .steps = e.steps,
            .tool_calls = e.tool_calls,
            .tool_errors = e.tool_errors,
            .status = status,
            .err = err,
            .created_at = e.created_at orelse 0,
        };
    }

    // ── Providers ──

    pub fn createProvider(self: *AiStore, name: []const u8, endpoint: []const u8, api_keys_encrypted: []const u8, models: []const u8, fallback_providers: []const u8, enabled: bool, now: i64) !i64 {
        var row = try crud.create(self.client.ai_provider, .{
            .name = name,
            .endpoint = endpoint,
            .api_keys_encrypted = api_keys_encrypted,
            .models = models,
            .fallback_providers = fallback_providers,
            .enabled = enabled,
            .created_at = now,
            .updated_at = now,
        });
        defer self.client.ai_provider.deinitRow(&row);
        return row.id;
    }

    pub fn updateProvider(self: *AiStore, id: i64, name: []const u8, endpoint: []const u8, api_keys_encrypted: []const u8, models: []const u8, fallback_providers: []const u8, enabled: bool, now: i64) !void {
        const preds = self.client.ai_provider.predicates;
        _ = try crud.update(self.client.ai_provider, .{
            .name = name,
            .endpoint = endpoint,
            .api_keys_encrypted = api_keys_encrypted,
            .models = models,
            .fallback_providers = fallback_providers,
            .enabled = enabled,
            .updated_at = now,
        }, .{preds.idEQ(.{ .int = id })});
    }

    pub fn listProviders(self: *AiStore, page: usize, page_size: usize) !ProviderListResult {
        var q = self.client.ai_provider.Query();
        defer q.deinit();
        _ = try q.OrderBy(&.{ zent.sql.OrderAsc("name"), zent.sql.OrderAsc("id") });
        var result = try q.paged(page, if (page_size == 0) 10 else page_size);
        defer result.deinit();
        var out = try self.allocator.alloc(ProviderRow, result.items.items.len);
        var n: usize = 0;
        errdefer {
            for (out[0..n]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (result.items.items) |e| {
            out[n] = try self.dupProvider(e);
            n += 1;
        }
        return .{ .items = out, .total = result.total };
    }

    /// First enabled provider ordered by `name` (same ordering as listProviders),
    /// fetched in a single LIMIT 1 query without decrypting or listing others.
    pub fn firstEnabledProvider(self: *AiStore) !?ProviderRow {
        const preds = self.client.ai_provider.predicates;
        var q = self.client.ai_provider.Query();
        defer q.deinit();
        _ = try q.Where(.{preds.enabledEQ(.{ .bool = true })});
        _ = try q.OrderBy(&[_]zent.sql.Order{.{ .column = .{ .name = "name", .desc = false } }});
        var e = (try q.First()) orelse return null;
        defer self.client.ai_provider.deinitRow(&e);
        return try self.dupProvider(e);
    }

    /// zent.crud_helpers.get — 按主键查单行。
    pub fn getProvider(self: *AiStore, id: i64) !?ProviderRow {
        var entity = (try crud.get(self.client.ai_provider, id)) orelse return null;
        defer self.client.ai_provider.deinitRow(&entity);
        return try self.dupProvider(entity);
    }

    pub fn getProviderByName(self: *AiStore, name: []const u8) !?ProviderRow {
        const preds = self.client.ai_provider.predicates;
        var entity = (try crud.first(self.client.ai_provider, .{preds.nameEQ(.{ .string = name })})) orelse return null;
        defer self.client.ai_provider.deinitRow(&entity);
        return try self.dupProvider(entity);
    }

    pub fn deleteProvider(self: *AiStore, id: i64) !void {
        const preds = self.client.ai_provider.predicates;
        _ = try crud.delete(self.client.ai_provider, .{preds.idEQ(.{ .int = id })});
    }

    // ── Sessions ──

    pub fn createSession(self: *AiStore, user_id: i64, tenant_id: i64, title: []const u8, now: i64) !i64 {
        var row = try crud.create(self.client.ai_session, .{
            .user_id = user_id,
            .tenant_id = tenant_id,
            .title = title,
            .created_at = now,
            .updated_at = now,
        });
        defer self.client.ai_session.deinitRow(&row);
        return row.id;
    }

    pub fn listSessions(self: *AiStore, user_id: i64, page: usize, page_size: usize) !SessionListResult {
        const preds = self.client.ai_session.predicates;
        var q = self.client.ai_session.Query();
        defer q.deinit();
        _ = try q.Where(.{preds.user_idEQ(.{ .int = user_id })});
        _ = try q.OrderBy(&.{ zent.sql.OrderDesc("updated_at"), zent.sql.OrderDesc("id") });
        var result = try q.paged(page, if (page_size == 0) 10 else page_size);
        defer result.deinit();
        var out = try self.allocator.alloc(SessionRow, result.items.items.len);
        var n: usize = 0;
        errdefer {
            for (out[0..n]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (result.items.items) |e| {
            out[n] = try self.dupSession(e);
            n += 1;
        }
        return .{ .items = out, .total = result.total };
    }

    pub fn getSession(self: *AiStore, id: i64, user_id: i64) !?SessionRow {
        const preds = self.client.ai_session.predicates;
        var e = (try crud.first(self.client.ai_session, .{
            preds.idEQ(.{ .int = id }),
            preds.user_idEQ(.{ .int = user_id }),
        })) orelse return null;
        defer self.client.ai_session.deinitRow(&e);
        return try self.dupSession(e);
    }

    pub fn touchSession(self: *AiStore, id: i64, now: i64) !void {
        const preds = self.client.ai_session.predicates;
        _ = try crud.update(self.client.ai_session, .{ .updated_at = now }, .{preds.idEQ(.{ .int = id })});
    }

    pub fn deleteSession(self: *AiStore, id: i64, user_id: i64) !bool {
        // 级联删除消息+会话:同一事务,避免中途失败产生孤儿数据。
        // 先删会话并校验 owner(0 行 → 非 owner/不存在 → 回滚返回 false,
        // 避免先删消息造成越权删除他人会话的消息)。
        var tx = try zent.codegen.beginTx(schema.infos, self.client);
        defer tx.deinit();
        {
            const preds = tx.client.ai_session.predicates;
            const removed = try crud.delete(tx.client.ai_session, .{
                preds.idEQ(.{ .int = id }),
                preds.user_idEQ(.{ .int = user_id }),
            });
            if (removed == 0) return false; // defer tx.deinit() → ROLLBACK

            const mpreds = tx.client.ai_message.predicates;
            _ = try crud.delete(tx.client.ai_message, .{mpreds.session_idEQ(.{ .int = id })});
        }
        try tx.commit();
        return true;
    }

    // ── Messages ──

    pub fn addMessage(self: *AiStore, session_id: i64, role: []const u8, content: []const u8, reasoning: []const u8, now: i64) !i64 {
        var row = try crud.create(self.client.ai_message, .{
            .session_id = session_id,
            .role = role,
            .content = content,
            .reasoning_content = reasoning,
            .created_at = now,
        });
        defer self.client.ai_message.deinitRow(&row);
        return row.id;
    }

    pub fn listMessages(self: *AiStore, session_id: i64) !MessageListResult {
        const preds = self.client.ai_message.predicates;
        var q = self.client.ai_message.Query();
        defer q.deinit();
        _ = try q.Where(.{preds.session_idEQ(.{ .int = session_id })});
        _ = try q.OrderBy(&.{ zent.sql.OrderAsc("created_at"), zent.sql.OrderAsc("id") });
        var paged = try q.paged(1, 500);
        defer paged.deinit();
        var out = try self.allocator.alloc(MessageRow, paged.items.items.len);
        var n: usize = 0;
        errdefer {
            for (out[0..n]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (paged.items.items) |e| {
            out[n] = try self.dupMessage(e);
            n += 1;
        }
        return .{ .items = out, .total = paged.total };
    }

    // ── Approvals ──

    pub fn createApproval(self: *AiStore, session_id: i64, requested_by: i64, skill_name: []const u8, args: []const u8, now: i64) !i64 {
        var row = try crud.create(self.client.ai_approval, .{
            .session_id = session_id,
            .requested_by = requested_by,
            .skill_name = skill_name,
            .args = args,
            .status = "pending",
            .approved_by = 0,
            .approved_at = 0,
            .created_at = now,
        });
        defer self.client.ai_approval.deinitRow(&row);
        return row.id;
    }

    pub fn listApprovals(self: *AiStore, status: ?[]const u8, page: usize, page_size: usize) !ApprovalListResult {
        // 可选谓词走动态 slice；排序以 id 作唯一 tiebreaker 后用 q.paged 合并 count。
        var preds_buf: [1]zent.sql.Predicate = undefined;
        var n_preds: usize = 0;
        if (status) |s| {
            if (s.len > 0) {
                preds_buf[n_preds] = self.client.ai_approval.predicates.statusEQ(.{ .string = s });
                n_preds += 1;
            }
        }
        var q = self.client.ai_approval.Query();
        defer q.deinit();
        if (n_preds > 0) _ = try q.Where(preds_buf[0..n_preds]);
        _ = try q.OrderBy(&.{ zent.sql.OrderDesc("created_at"), zent.sql.OrderDesc("id") });
        var result = try q.paged(page, if (page_size == 0) 10 else page_size);
        defer result.deinit();
        var out = try self.allocator.alloc(ApprovalRow, result.items.items.len);
        var n: usize = 0;
        errdefer {
            for (out[0..n]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (result.items.items) |e| {
            out[n] = try self.dupApproval(e);
            n += 1;
        }
        return .{ .items = out, .total = result.total };
    }

    pub fn getApproval(self: *AiStore, id: i64) !?ApprovalRow {
        const preds = self.client.ai_approval.predicates;
        var e = (try crud.first(self.client.ai_approval, .{preds.idEQ(.{ .int = id })})) orelse return null;
        defer self.client.ai_approval.deinitRow(&e);
        return try self.dupApproval(e);
    }

    /// 乐观锁:仅当仍为 pending 时更新,返回受影响行数(0 = 已被并发处理)。
    pub fn resolveApproval(self: *AiStore, id: i64, status: []const u8, approved_by: i64, now: i64) !usize {
        const preds = self.client.ai_approval.predicates;
        return try crud.update(self.client.ai_approval, .{
            .status = status,
            .approved_by = approved_by,
            .approved_at = now,
        }, .{
            preds.idEQ(.{ .int = id }),
            preds.statusEQ(.{ .string = "pending" }),
        });
    }

    /// Atomically transition `ai_approval` to approved and insert its notification
    /// in one transaction so neither half commits without the other.
    pub fn resolveApprovalWithNotification(self: *AiStore, id: i64, approved_by: i64, now: i64, n: NotifyApprovalArgs) !usize {
        var tx = try zent.codegen.beginTx(schema.infos, self.client);
        defer tx.deinit();
        {
            const preds = tx.client.ai_approval.predicates;
            const affected = try crud.update(tx.client.ai_approval, .{
                .status = "approved",
                .approved_by = approved_by,
                .approved_at = now,
            }, .{
                preds.idEQ(.{ .int = id }),
                preds.statusEQ(.{ .string = "pending" }),
            });
            if (affected == 0) return 0;
        }
        var nrow = try crud.create(tx.client.notification, .{
            .user_id = n.user_id,
            .title = n.title,
            .body = n.body,
            .read = false,
            .kind = n.kind,
            .created_at = now,
            .updated_at = now,
        });
        defer tx.client.notification.deinitRow(&nrow);
        try tx.commit();
        return 1;
    }

    // ── Runs (audit / metrics / quota) ──

    pub fn createRun(self: *AiStore, session_id: i64, user_id: i64, tenant_id: i64, kind: []const u8, prompt: []const u8, model_name: []const u8, tokens_in: i64, tokens_out: i64, steps: i64, tool_calls: i64, tool_errors: i64, status: []const u8, err: []const u8, now: i64) !i64 {
        var row = try crud.create(self.client.ai_run, .{
            .session_id = session_id,
            .user_id = user_id,
            .tenant_id = tenant_id,
            .kind = kind,
            .prompt = prompt,
            .model = model_name,
            .tokens_in = tokens_in,
            .tokens_out = tokens_out,
            .steps = steps,
            .tool_calls = tool_calls,
            .tool_errors = tool_errors,
            .status = status,
            .err_msg = err,
            .created_at = now,
        });
        defer self.client.ai_run.deinitRow(&row);
        return row.id;
    }

    pub fn listRuns(self: *AiStore, user_id: ?i64, page: usize, page_size: usize) !RunListResult {
        // 可选谓词走动态 slice；排序以 id 作唯一 tiebreaker 后用 q.paged 合并 count。
        var preds_buf: [1]zent.sql.Predicate = undefined;
        var n_preds: usize = 0;
        if (user_id) |uid| {
            preds_buf[n_preds] = self.client.ai_run.predicates.user_idEQ(.{ .int = uid });
            n_preds += 1;
        }
        var q = self.client.ai_run.Query();
        defer q.deinit();
        if (n_preds > 0) _ = try q.Where(preds_buf[0..n_preds]);
        _ = try q.OrderBy(&.{ zent.sql.OrderDesc("created_at"), zent.sql.OrderDesc("id") });
        var result = try q.paged(page, if (page_size == 0) 10 else page_size);
        defer result.deinit();
        var out = try self.allocator.alloc(RunRow, result.items.items.len);
        var n: usize = 0;
        errdefer {
            for (out[0..n]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (result.items.items) |e| {
            out[n] = try self.dupRun(e);
            n += 1;
        }
        return .{ .items = out, .total = result.total };
    }

    /// Keyset page over `ai_run.id` desc, with the same optional `user_id` filter as listRuns.
    pub fn listRunsCursor(self: *AiStore, user_id: ?i64, after: ?i64, page_size: usize) !RunCursorPage {
        var preds_buf: [1]zent.sql.Predicate = undefined;
        var n_preds: usize = 0;
        if (user_id) |uid| {
            preds_buf[n_preds] = self.client.ai_run.predicates.user_idEQ(.{ .int = uid });
            n_preds += 1;
        }
        var page_result = try crud.cursorPage(self.client.ai_run, preds_buf[0..n_preds], .{
            .cursor_col = "id",
            .after = after,
            .desc = true,
        }, page_size);
        defer page_result.deinit(infos, RunInfo, self.allocator);
        var out = try self.allocator.alloc(RunRow, page_result.items.items.len);
        var n: usize = 0;
        errdefer {
            for (out[0..n]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (page_result.items.items) |e| {
            out[n] = try self.dupRun(e);
            n += 1;
        }
        return .{
            .items = out,
            .next_cursor = page_result.next_cursor,
            .has_more = page_result.has_more,
        };
    }

    /// Number of runs by `user_id` since `since` (rolling daily quota).
    pub fn runCountForUser(self: *AiStore, user_id: i64, since: i64) !i64 {
        const preds = self.client.ai_run.predicates;
        return try crud.count(self.client.ai_run, .{
            preds.user_idEQ(.{ .int = user_id }),
            preds.created_atGTE(.{ .int = since }),
        });
    }

    /// Sum of tokens consumed by `user_id` since `since` (daily quota).
    /// zent v0.34 `SumOrZero`: an empty window (a user with no runs) folds
    /// SQL NULL to 0 instead of `Sum`'s `error.TypeMismatch`; the number
    /// arrives as f64 text, so convert with `@intFromFloat` (not @intCast).
    pub fn quotaForUser(self: *AiStore, user_id: i64, since: i64) !QuotaAgg {
        const preds = self.client.ai_run.predicates;
        var q = self.client.ai_run.Query();
        defer q.deinit();
        _ = try q.Where(.{
            preds.user_idEQ(.{ .int = user_id }),
            preds.created_atGTE(.{ .int = since }),
        });
        return .{
            .tokens_in = @intFromFloat(try q.SumOrZero("tokens_in")),
            .tokens_out = @intFromFloat(try q.SumOrZero("tokens_out")),
        };
    }
};
