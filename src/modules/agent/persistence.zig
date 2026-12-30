//! Persistence over the zent Client for AI Agent identity + budget ledger.

const std = @import("std");
const zent = @import("zent");
const crud = zent.crud_helpers;
const model = @import("model.zig");
const schema = @import("../../schema.zig");

const graph = zent.codegen.graph.buildGraph(&.{ model.Agent, model.AgentUsage });
pub const infos = graph.types;
pub const Client = schema.Client;
pub const AgentInfo = infos[0];
pub const AgentUsageInfo = infos[1];

pub const AgentRow = struct {
    id: i64,
    tenant_id: i64,
    owner_user_id: i64,
    name: []const u8,
    description: []const u8,
    capabilities: []const u8,
    scopes: []const u8,
    budget: i64,
    budget_period_seconds: i64,
    expires_at: i64,
    active: bool,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: AgentRow, a: std.mem.Allocator) void {
        a.free(self.name);
        a.free(self.description);
        a.free(self.capabilities);
        a.free(self.scopes);
    }
};

pub const AgentListResult = struct {
    items: []AgentRow,
    total: i64,

    pub fn free(self: *AgentListResult, a: std.mem.Allocator) void {
        for (self.items) |r| r.free(a);
        a.free(self.items);
    }
};

pub const AgentUsageRow = struct {
    id: i64,
    agent_id: i64,
    period_start: i64,
    used: i64,

    pub fn free(_: AgentUsageRow, _: std.mem.Allocator) void {}
};

pub const AgentStore = struct {
    allocator: std.mem.Allocator,
    client: Client,

    pub fn init(allocator: std.mem.Allocator, client: Client) AgentStore {
        return .{ .allocator = allocator, .client = client };
    }

    fn ts(e: anytype) i64 {
        return @as(?i64, e) orelse 0;
    }

    fn dup(self: *AgentStore, e: anytype) !AgentRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .owner_user_id = e.owner_user_id,
            .name = try self.allocator.dupe(u8, e.name),
            .description = try self.allocator.dupe(u8, e.description),
            .capabilities = try self.allocator.dupe(u8, e.capabilities),
            .scopes = try self.allocator.dupe(u8, e.scopes),
            .budget = e.budget,
            .budget_period_seconds = e.budget_period_seconds,
            .expires_at = e.expires_at,
            .active = e.active,
            .created_at = ts(e.created_at),
            .updated_at = ts(e.updated_at),
        };
    }

    fn dupUsage(_: *AgentStore, e: anytype) AgentUsageRow {
        return .{
            .id = e.id,
            .agent_id = e.agent_id,
            .period_start = e.period_start,
            .used = e.used,
        };
    }

    pub fn create(
        self: *AgentStore,
        tenant_id: i64,
        owner_user_id: i64,
        name: []const u8,
        description: []const u8,
        capabilities: []const u8,
        scopes: []const u8,
        budget: i64,
        budget_period_seconds: i64,
        expires_at: i64,
    ) !i64 {
        var tx = try zent.codegen.beginTx(schema.infos, self.client);
        defer tx.deinit();
        const id: i64 = blk: {
            var b = try tx.client.agent.Create();
            defer b.deinit();
            _ = try b.setFieldValue("tenant_id", tenant_id);
            _ = try b.setFieldValue("owner_user_id", owner_user_id);
            _ = try b.setFieldValue("name", name);
            _ = try b.setFieldValue("description", description);
            _ = try b.setFieldValue("capabilities", capabilities);
            _ = try b.setFieldValue("scopes", scopes);
            _ = try b.setFieldValue("budget", budget);
            _ = try b.setFieldValue("budget_period_seconds", budget_period_seconds);
            _ = try b.setFieldValue("expires_at", expires_at);
            _ = try b.setFieldValue("active", true);
            var row = try b.Save();
            defer zent.codegen.deinitEntity(infos, AgentInfo, &row, self.allocator);
            break :blk row.id;
        };
        var ub = try tx.client.agent_usage.Create();
        defer ub.deinit();
        _ = try ub.setFieldValue("agent_id", id);
        _ = try ub.setFieldValue("period_start", 0);
        _ = try ub.setFieldValue("used", 0);
        var urow = try ub.Save();
        defer zent.codegen.deinitEntity(infos, AgentUsageInfo, &urow, self.allocator);
        try tx.commit();
        return id;
    }

    pub fn getById(self: *AgentStore, id: i64) !?AgentRow {
        var e = (try crud.get(self.client.agent, id)) orelse return null;
        defer zent.codegen.deinitEntity(infos, AgentInfo, &e, self.allocator);
        return try self.dup(e);
    }

    pub fn listAgents(self: *AgentStore, page: usize, page_size: usize, owner: ?i64) !AgentListResult {
        return self.listAgentsForTenant(page, page_size, null, owner);
    }

    pub fn listAgentsForTenant(self: *AgentStore, page: usize, page_size: usize, tenant_id: ?i64, owner: ?i64) !AgentListResult {
        const preds = self.client.agent.predicates;
        var preds_buf: [2]zent.sql.Predicate = undefined;
        var n: usize = 0;
        if (tenant_id) |tid| {
            preds_buf[n] = preds.tenant_idEQ(.{ .int = tid });
            n += 1;
        }
        if (owner) |oid| {
            preds_buf[n] = preds.owner_user_idEQ(.{ .int = oid });
            n += 1;
        }
        var result = try crud.paginatedWithOptions(self.client.agent, preds_buf[0..n], .{ .sort_col = "id" }, page, page_size);
        defer result.deinit(infos, AgentInfo, self.allocator);
        var out = try self.allocator.alloc(AgentRow, result.items.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (result.items.items) |e| {
            out[i] = try self.dup(e);
            i += 1;
        }
        return .{ .items = out, .total = result.total };
    }

    pub fn setActive(self: *AgentStore, id: i64, active: bool, now: i64) !void {
        const preds = self.client.agent.predicates;
        var u = self.client.agent.Update();
        defer u.deinit();
        _ = try u.setFieldValue("active", active);
        _ = try u.setFieldValue("updated_at", now);
        _ = try u.Where(.{preds.idEQ(.{ .int = id })});
        _ = try u.Save();
    }

    /// Look up the usage row for an agent, or null when none exists yet.
    pub fn getUsageRow(self: *AgentStore, agent_id: i64) !?AgentUsageRow {
        const preds = self.client.agent_usage.predicates;
        var e = (try crud.first(self.client.agent_usage, .{preds.agent_idEQ(.{ .int = agent_id })})) orelse return null;
        defer zent.codegen.deinitEntity(infos, AgentUsageInfo, &e, self.allocator);
        return self.dupUsage(e);
    }

    /// Look up the usage row for an agent. Returns a zeroed value row
    /// (`period_start = 0, used = 0`) if none exists; use `getUsageRow` to
    /// distinguish an absent row from a stored `period_start = 0` row.
    pub fn currentUsage(self: *AgentStore, agent_id: i64) !AgentUsageRow {
        return (try self.getUsageRow(agent_id)) orelse .{ .id = 0, .agent_id = agent_id, .period_start = 0, .used = 0 };
    }

    /// CAS update of `used` for an existing row matching `(agent_id, period_start, expected_used)`.
    pub fn addUsageIfCurrent(self: *AgentStore, agent_id: i64, expected_period_start: i64, expected_used: i64, new_used: i64, now: i64) !bool {
        if (new_used == expected_used) return true;
        const preds = self.client.agent_usage.predicates;
        var u = self.client.agent_usage.Update();
        defer u.deinit();
        try u.setFields(.{ .used = new_used, .updated_at = now });
        _ = try u.Where(.{
            preds.agent_idEQ(.{ .int = agent_id }),
            preds.period_startEQ(.{ .int = expected_period_start }),
            preds.usedEQ(.{ .int = expected_used }),
        });
        return (try u.Save()) > 0;
    }

    /// CAS rollover of an expired period matching `(agent_id, period_start)`.
    pub fn resetPeriodUsageIfCurrent(self: *AgentStore, agent_id: i64, expected_period_start: i64, new_period_start: i64, initial_used: i64) !bool {
        const preds = self.client.agent_usage.predicates;
        var u = self.client.agent_usage.Update();
        defer u.deinit();
        try u.setFields(.{ .period_start = new_period_start, .used = initial_used });
        _ = try u.Where(.{
            preds.agent_idEQ(.{ .int = agent_id }),
            preds.period_startEQ(.{ .int = expected_period_start }),
        });
        return (try u.Save()) > 0;
    }

    /// Fallback initial insert for agents whose usage row predates eager creation.
    pub fn createUsageRow(self: *AgentStore, agent_id: i64, period_start: i64, used: i64) !bool {
        if (try self.getUsageRow(agent_id) != null) return false;
        var b = try self.client.agent_usage.Create();
        defer b.deinit();
        _ = try b.setFieldValue("agent_id", agent_id);
        _ = try b.setFieldValue("period_start", period_start);
        _ = try b.setFieldValue("used", used);
        var row = try b.Save();
        defer zent.codegen.deinitEntity(infos, AgentUsageInfo, &row, self.allocator);
        return true;
    }
};
