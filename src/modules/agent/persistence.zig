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
            var row = try crud.create(tx.client.agent, .{
                .tenant_id = tenant_id,
                .owner_user_id = owner_user_id,
                .name = name,
                .description = description,
                .capabilities = capabilities,
                .scopes = scopes,
                .budget = budget,
                .budget_period_seconds = budget_period_seconds,
                .expires_at = expires_at,
                .active = true,
            });
            defer tx.client.agent.deinitRow(&row);
            break :blk row.id;
        };
        var urow = try crud.create(tx.client.agent_usage, .{
            .agent_id = id,
            .period_start = 0,
            .used = 0,
        });
        defer tx.client.agent_usage.deinitRow(&urow);
        try tx.commit();
        return id;
    }

    pub fn getById(self: *AgentStore, id: i64) !?AgentRow {
        var e = (try crud.get(self.client.agent, id)) orelse return null;
        defer self.client.agent.deinitRow(&e);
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
        _ = try crud.update(self.client.agent, .{ .active = active, .updated_at = now }, .{preds.idEQ(.{ .int = id })});
    }

    /// Look up the usage row for an agent, or null when none exists yet.
    pub fn getUsageRow(self: *AgentStore, agent_id: i64) !?AgentUsageRow {
        const preds = self.client.agent_usage.predicates;
        var e = (try crud.first(self.client.agent_usage, .{preds.agent_idEQ(.{ .int = agent_id })})) orelse return null;
        defer self.client.agent_usage.deinitRow(&e);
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
        return (try crud.update(self.client.agent_usage, .{ .used = new_used, .updated_at = now }, .{
            preds.agent_idEQ(.{ .int = agent_id }),
            preds.period_startEQ(.{ .int = expected_period_start }),
            preds.usedEQ(.{ .int = expected_used }),
        })) > 0;
    }

    /// CAS rollover of an expired period matching `(agent_id, period_start)`.
    pub fn resetPeriodUsageIfCurrent(self: *AgentStore, agent_id: i64, expected_period_start: i64, new_period_start: i64, initial_used: i64) !bool {
        const preds = self.client.agent_usage.predicates;
        return (try crud.update(self.client.agent_usage, .{ .period_start = new_period_start, .used = initial_used }, .{
            preds.agent_idEQ(.{ .int = agent_id }),
            preds.period_startEQ(.{ .int = expected_period_start }),
        })) > 0;
    }

    /// Fallback initial insert for agents whose usage row predates eager creation.
    pub fn createUsageRow(self: *AgentStore, agent_id: i64, period_start: i64, used: i64) !bool {
        if (try self.getUsageRow(agent_id) != null) return false;
        var row = try crud.create(self.client.agent_usage, .{
            .agent_id = agent_id,
            .period_start = period_start,
            .used = used,
        });
        defer self.client.agent_usage.deinitRow(&row);
        return true;
    }
};
