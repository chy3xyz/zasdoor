//! Persistence for authorization policies and decision records.

const std = @import("std");
const zent = @import("zent");
const crud = zent.crud_helpers;
const model = @import("model.zig");
const iam_svc = @import("../iam/service.zig");
const schema = @import("../../schema.zig");
const cache_svc = @import("../../services/cache.zig");

const enabled_policies_cache_key = "authz:policies:enabled";

const graph = zent.codegen.graph.buildGraph(&.{ model.Policy, model.AuthzDecision });
pub const infos = graph.types;
pub const Client = schema.Client;
pub const PolicyInfo = infos[0];
pub const DecisionInfo = infos[1];

pub const PolicyRow = struct {
    id: i64,
    tenant_id: i64,
    name: []const u8,
    effect: []const u8,
    subject: []const u8,
    resource: []const u8,
    action: []const u8,
    condition: []const u8,
    priority: i64,
    enabled: bool,

    pub fn free(self: PolicyRow, a: std.mem.Allocator) void {
        a.free(self.name);
        a.free(self.effect);
        a.free(self.subject);
        a.free(self.resource);
        a.free(self.action);
        a.free(self.condition);
    }
};

/// Partial update for a policy; null fields are left untouched.
pub const PolicyPatch = struct {
    name: ?[]const u8 = null,
    effect: ?[]const u8 = null,
    subject: ?[]const u8 = null,
    resource: ?[]const u8 = null,
    action: ?[]const u8 = null,
    condition: ?[]const u8 = null,
    priority: ?i64 = null,
    enabled: ?bool = null,
};

pub const DecisionRow = struct {
    id: i64,
    tenant_id: i64,
    subject_id: i64,
    resource: []const u8,
    action: []const u8,
    decision: []const u8,
    source: []const u8,
    policy_id: i64,
    created_at: i64,

    pub fn free(self: DecisionRow, a: std.mem.Allocator) void {
        a.free(self.resource);
        a.free(self.action);
        a.free(self.decision);
        a.free(self.source);
    }
};

pub const AuthzStore = struct {
    allocator: std.mem.Allocator,
    client: Client,
    /// Optional shared LRU cache for enabled policies (invalidated on writes).
    cache: ?*cache_svc.CacheService = null,

    pub fn init(allocator: std.mem.Allocator, client: Client) AuthzStore {
        return .{ .allocator = allocator, .client = client };
    }

    fn invalidatePolicyCache(self: *AuthzStore) void {
        if (self.cache) |c| {
            _ = c.remove(enabled_policies_cache_key);
        }
    }

    fn dupPolicy(self: *AuthzStore, e: anytype) !PolicyRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .name = try self.allocator.dupe(u8, e.name),
            .effect = try self.allocator.dupe(u8, e.effect),
            .subject = try self.allocator.dupe(u8, e.subject),
            .resource = try self.allocator.dupe(u8, e.resource),
            .action = try self.allocator.dupe(u8, e.action),
            .condition = try self.allocator.dupe(u8, e.condition),
            .priority = e.priority,
            .enabled = e.enabled,
        };
    }

    pub fn createPolicy(
        self: *AuthzStore,
        tenant_id: i64,
        name: []const u8,
        effect: []const u8,
        subject: []const u8,
        resource: []const u8,
        action: []const u8,
        condition: []const u8,
        priority: i64,
        enabled: bool,
        now: i64,
    ) !i64 {
        var b = try self.client.policy.Create();
        defer b.deinit();
        _ = try b.setFieldValue("tenant_id", tenant_id);
        _ = try b.setFieldValue("name", name);
        _ = try b.setFieldValue("effect", effect);
        _ = try b.setFieldValue("subject", subject);
        _ = try b.setFieldValue("resource", resource);
        _ = try b.setFieldValue("action", action);
        _ = try b.setFieldValue("condition", condition);
        _ = try b.setFieldValue("priority", priority);
        _ = try b.setFieldValue("enabled", enabled);
        _ = try b.setFieldValue("created_at", now);
        _ = try b.setFieldValue("updated_at", now);
        var row = try b.Save();
        defer zent.codegen.deinitEntity(infos, PolicyInfo, &row, self.allocator);
        self.invalidatePolicyCache();
        return row.id;
    }

    pub fn updatePolicy(self: *AuthzStore, id: i64, patch: PolicyPatch, now: i64) !bool {
        return self.updatePolicyScoped(id, null, patch, now);
    }

    pub fn updatePolicyForTenant(self: *AuthzStore, id: i64, tenant_id: i64, patch: PolicyPatch, now: i64) !bool {
        return self.updatePolicyScoped(id, tenant_id, patch, now);
    }

    fn updatePolicyScoped(self: *AuthzStore, id: i64, tenant_id: ?i64, patch: PolicyPatch, now: i64) !bool {
        const preds = self.client.policy.predicates;
        var preds_buf: [2]zent.sql.Predicate = undefined;
        var n_preds: usize = 0;
        preds_buf[n_preds] = preds.idEQ(.{ .int = id });
        n_preds += 1;
        if (tenant_id) |tid| {
            preds_buf[n_preds] = preds.tenant_idEQ(.{ .int = tid });
            n_preds += 1;
        }
        const where_preds = preds_buf[0..n_preds];
        var u = self.client.policy.Update();
        defer u.deinit();
        if (patch.name) |v| _ = try u.setFieldValue("name", v);
        if (patch.effect) |v| _ = try u.setFieldValue("effect", v);
        if (patch.subject) |v| _ = try u.setFieldValue("subject", v);
        if (patch.resource) |v| _ = try u.setFieldValue("resource", v);
        if (patch.action) |v| _ = try u.setFieldValue("action", v);
        if (patch.condition) |v| _ = try u.setFieldValue("condition", v);
        if (patch.priority) |v| _ = try u.setFieldValue("priority", v);
        if (patch.enabled) |v| _ = try u.setFieldValue("enabled", v);
        _ = try u.setFieldValue("updated_at", now);
        _ = try u.Where(where_preds);
        const affected = try u.Save();
        if (affected == 0) {
            if (self.client.policy.driver.dialect().kind() == .mysql) {
                // MySQL changed-rows count: verify predicate still matches.
                if (!try crud.exists(self.client.policy, where_preds)) return false;
            } else {
                return false;
            }
        }
        self.invalidatePolicyCache();
        return true;
    }

    /// Batch-load roles by id (optionally tenant-scoped) in one query.
    /// Returns owned `RoleRow`s on `allocator` (free each `r.free(allocator)`
    /// and the slice with `allocator.free`), in first-seen `role_ids` order.
    pub fn listRolesByIds(self: *AuthzStore, allocator: std.mem.Allocator, role_ids: []const i64, tenant_id: ?i64) ![]iam_svc.RoleRow {
        if (role_ids.len == 0) return allocator.alloc(iam_svc.RoleRow, 0);
        const vals = try allocator.alloc(zent.sql.Value, role_ids.len);
        defer allocator.free(vals);
        for (role_ids, 0..) |rid, i| vals[i] = .{ .int = rid };

        const preds = self.client.role.predicates;
        var preds_buf: [2]zent.sql.Predicate = undefined;
        var n_preds: usize = 0;
        preds_buf[n_preds] = zent.sql.In("id", vals);
        n_preds += 1;
        if (tenant_id) |tid| {
            preds_buf[n_preds] = preds.tenant_idEQ(.{ .int = tid });
            n_preds += 1;
        }
        var rows = try crud.all(self.client.role, preds_buf[0..n_preds]);
        defer self.client.role.deinitRows(&rows);

        var list = std.ArrayList(iam_svc.RoleRow).empty;
        errdefer {
            for (list.items) |r| r.free(allocator);
            list.deinit(allocator);
        }
        for (role_ids) |rid| {
            var already = false;
            for (list.items) |r| {
                if (r.id == rid) {
                    already = true;
                    break;
                }
            }
            if (already) continue;
            for (rows.items) |e| {
                if (e.id != rid) continue;
                const key = try allocator.dupe(u8, e.key);
                errdefer allocator.free(key);
                const name = try allocator.dupe(u8, e.name);
                errdefer allocator.free(name);
                const permissions = try allocator.dupe(u8, e.permissions);
                errdefer allocator.free(permissions);
                try list.append(allocator, .{
                    .id = e.id,
                    .tenant_id = e.tenant_id,
                    .project_id = e.project_id,
                    .key = key,
                    .name = name,
                    .permissions = permissions,
                    .created_at = @as(?i64, e.created_at) orelse 0,
                    .updated_at = @as(?i64, e.updated_at) orelse 0,
                });
                break;
            }
        }
        return list.toOwnedSlice(allocator);
    }

    fn collect(self: *AuthzStore, rows: anytype) ![]PolicyRow {
        var out = try self.allocator.alloc(PolicyRow, rows.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |p| p.free(self.allocator);
            self.allocator.free(out);
        }
        for (rows.items) |e| {
            out[i] = try self.dupPolicy(e);
            i += 1;
        }
        std.mem.sort(PolicyRow, out, {}, struct {
            fn lt(_: void, a: PolicyRow, b: PolicyRow) bool {
                return a.priority > b.priority;
            }
        }.lt);
        return out;
    }

    fn decodeCachedPolicies(self: *AuthzStore, raw: []const u8) ![]PolicyRow {
        var parsed = try std.json.parseFromSlice([]PolicyRow, self.allocator, raw, .{ .ignore_unknown_fields = true });
        defer parsed.deinit();
        var out = try self.allocator.alloc(PolicyRow, parsed.value.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |p| p.free(self.allocator);
            self.allocator.free(out);
        }
        for (parsed.value) |p| {
            out[i] = .{
                .id = p.id,
                .tenant_id = p.tenant_id,
                .name = try self.allocator.dupe(u8, p.name),
                .effect = try self.allocator.dupe(u8, p.effect),
                .subject = try self.allocator.dupe(u8, p.subject),
                .resource = try self.allocator.dupe(u8, p.resource),
                .action = try self.allocator.dupe(u8, p.action),
                .condition = try self.allocator.dupe(u8, p.condition),
                .priority = p.priority,
                .enabled = p.enabled,
            };
            i += 1;
        }
        return out;
    }

    pub fn listEnabledPolicies(self: *AuthzStore) ![]PolicyRow {
        if (self.cache) |c| {
            if (c.getCopy(self.allocator, enabled_policies_cache_key)) |raw| {
                defer self.allocator.free(raw);
                if (self.decodeCachedPolicies(raw)) |decoded| {
                    return decoded;
                } else |_| {
                    _ = c.remove(enabled_policies_cache_key);
                }
            }
        }
        const preds = self.client.policy.predicates;
        const rows = try crud.all(self.client.policy, .{preds.enabledEQ(.{ .bool = true })});
        defer zent.crud_helpers.deinitRows(infos, PolicyInfo, rows, self.allocator);
        const out = try self.collect(rows);
        if (self.cache) |c| {
            if (std.json.Stringify.valueAlloc(self.allocator, out, .{})) |encoded| {
                defer self.allocator.free(encoded);
                c.set(enabled_policies_cache_key, encoded) catch {};
            } else |_| {}
        }
        return out;
    }

    pub fn listPolicies(self: *AuthzStore) ![]PolicyRow {
        const rows = try crud.all(self.client.policy, .{});
        defer zent.crud_helpers.deinitRows(infos, PolicyInfo, rows, self.allocator);
        return self.collect(rows);
    }

    pub fn listPoliciesForTenant(self: *AuthzStore, tenant_id: i64) ![]PolicyRow {
        const preds = self.client.policy.predicates;
        const rows = try crud.all(self.client.policy, .{preds.tenant_idEQ(.{ .int = tenant_id })});
        defer zent.crud_helpers.deinitRows(infos, PolicyInfo, rows, self.allocator);
        return self.collect(rows);
    }

    pub fn deletePolicy(self: *AuthzStore, id: i64) !bool {
        const preds = self.client.policy.predicates;
        var d = self.client.policy.Delete();
        defer d.deinit();
        _ = try d.Where(.{preds.idEQ(.{ .int = id })});
        const removed = (try d.Exec()) > 0;
        if (removed) self.invalidatePolicyCache();
        return removed;
    }

    pub fn deletePolicyForTenant(self: *AuthzStore, id: i64, tenant_id: i64) !bool {
        const preds = self.client.policy.predicates;
        var d = self.client.policy.Delete();
        defer d.deinit();
        _ = try d.Where(.{
            preds.idEQ(.{ .int = id }),
            preds.tenant_idEQ(.{ .int = tenant_id }),
        });
        const removed = (try d.Exec()) > 0;
        if (removed) self.invalidatePolicyCache();
        return removed;
    }

    // ---- Decision log ----

    pub fn recordDecision(
        self: *AuthzStore,
        tenant_id: i64,
        subject_id: i64,
        resource: []const u8,
        action: []const u8,
        decision: []const u8,
        source: []const u8,
        policy_id: i64,
        now: i64,
    ) !void {
        var b = try self.client.authz_decision.Create();
        defer b.deinit();
        _ = try b.setFieldValue("tenant_id", tenant_id);
        _ = try b.setFieldValue("subject_id", subject_id);
        _ = try b.setFieldValue("resource", resource);
        _ = try b.setFieldValue("action", action);
        _ = try b.setFieldValue("decision", decision);
        _ = try b.setFieldValue("source", source);
        _ = try b.setFieldValue("policy_id", policy_id);
        _ = try b.setFieldValue("created_at", now);
        _ = try b.setFieldValue("updated_at", now);
        var row = try b.Save();
        defer zent.codegen.deinitEntity(infos, DecisionInfo, &row, self.allocator);
    }

    /// Most recent decisions first, capped at the given limit.
    pub fn listDecisions(self: *AuthzStore, limit: usize) ![]DecisionRow {
        return self.listDecisionsScoped(null, limit);
    }

    /// Most recent decisions for a specific tenant, capped at the given limit.
    pub fn listDecisionsForTenant(self: *AuthzStore, tenant_id: i64, limit: usize) ![]DecisionRow {
        return self.listDecisionsScoped(tenant_id, limit);
    }

    fn listDecisionsScoped(self: *AuthzStore, tenant_id: ?i64, limit: usize) ![]DecisionRow {
        var preds_buf: [1]zent.sql.Predicate = undefined;
        var n_preds: usize = 0;
        if (tenant_id) |tid| {
            preds_buf[n_preds] = self.client.authz_decision.predicates.tenant_idEQ(.{ .int = tid });
            n_preds += 1;
        }
        var q = self.client.authz_decision.Query();
        defer q.deinit();
        try q.apply(zent.codegen.QueryOptions{
            .where = preds_buf[0..n_preds],
            .order_by = &[_]zent.sql.Order{zent.sql.OrderDesc("id")},
            .limit = limit,
        });
        var rows = try q.All();
        defer {
            for (rows.items) |*e| zent.codegen.deinitEntity(infos, DecisionInfo, e, self.allocator);
            rows.deinit();
        }
        return self.collectDecisions(rows.items);
    }

    fn collectDecisions(self: *AuthzStore, rows: anytype) ![]DecisionRow {
        var out = try self.allocator.alloc(DecisionRow, rows.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |d| d.free(self.allocator);
            self.allocator.free(out);
        }
        for (rows) |e| {
            out[i] = .{
                .id = e.id,
                .tenant_id = e.tenant_id,
                .subject_id = e.subject_id,
                .resource = try self.allocator.dupe(u8, e.resource),
                .action = try self.allocator.dupe(u8, e.action),
                .decision = try self.allocator.dupe(u8, e.decision),
                .source = try self.allocator.dupe(u8, e.source),
                .policy_id = e.policy_id,
                .created_at = @as(?i64, e.created_at) orelse 0,
            };
            i += 1;
        }
        return out;
    }

    pub fn purgeDecisionsBefore(self: *AuthzStore, cutoff: i64) !usize {
        const preds = self.client.authz_decision.predicates;
        var d = self.client.authz_decision.Delete();
        defer d.deinit();
        _ = try d.Where(.{preds.created_atLT(.{ .int = cutoff })});
        return try d.Exec();
    }
};
