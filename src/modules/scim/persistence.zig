//! Persistence for SCIM bearer tokens over the shared zent Client.
//! Only hashes are ever stored; raw secrets never leave the service layer.

const std = @import("std");
const zent = @import("zent");
const crud = zent.crud_helpers;
const model = @import("model.zig");
const schema = @import("../../schema.zig");

const graph = zent.codegen.graph.buildGraph(&.{model.ScimToken});
pub const infos = graph.types;
pub const Client = schema.Client;
pub const TokenInfo = infos[0];

pub const ScimTokenRow = struct {
    id: i64,
    tenant_id: i64,
    token_hash: []const u8,
    enabled: bool,
    created_at: i64,

    pub fn free(self: ScimTokenRow, allocator: std.mem.Allocator) void {
        allocator.free(self.token_hash);
    }
};

pub const ScimStore = struct {
    allocator: std.mem.Allocator,
    client: Client,

    pub fn init(allocator: std.mem.Allocator, client: Client) ScimStore {
        return .{ .allocator = allocator, .client = client };
    }

    fn dupToken(self: *ScimStore, e: anytype) !ScimTokenRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .token_hash = try self.allocator.dupe(u8, e.token_hash),
            .enabled = e.enabled,
            .created_at = e.created_at orelse 0,
        };
    }

    pub fn createToken(self: *ScimStore, tenant_id: i64, token_hash: []const u8, now: i64) !i64 {
        var b = try self.client.scim_token.Create();
        defer b.deinit();
        _ = try b.setFieldValue("tenant_id", tenant_id);
        _ = try b.setFieldValue("token_hash", token_hash);
        _ = try b.setFieldValue("enabled", true);
        _ = try b.setFieldValue("created_at", now);
        _ = try b.setFieldValue("updated_at", now);
        var row = try b.Save();
        defer zent.codegen.deinitEntity(infos, TokenInfo, &row, self.allocator);
        return row.id;
    }

    /// Look up a stored hash by the exact hash string. Never returns raw tokens.
    pub fn findByHash(self: *ScimStore, token_hash: []const u8) !?ScimTokenRow {
        const preds = self.client.scim_token.predicates;
        var e = (try crud.first(self.client.scim_token, .{preds.token_hashEQ(.{ .string = token_hash })})) orelse return null;
        defer zent.codegen.deinitEntity(infos, TokenInfo, &e, self.allocator);
        return try self.dupToken(e);
    }

    pub fn listTokensByTenant(self: *ScimStore, tenant_id: i64) ![]ScimTokenRow {
        const preds = self.client.scim_token.predicates;
        var q = self.client.scim_token.Query();
        defer q.deinit();
        _ = try q.Where(.{preds.tenant_idEQ(.{ .int = tenant_id })});
        var rows = try q.All();
        defer {
            for (rows.items) |*r| zent.codegen.deinitEntity(infos, TokenInfo, r, self.allocator);
            rows.deinit();
        }
        var out = try std.ArrayList(ScimTokenRow).initCapacity(self.allocator, rows.items.len);
        errdefer {
            for (out.items) |r| r.free(self.allocator);
            out.deinit(self.allocator);
        }
        for (rows.items) |r| try out.append(self.allocator, try self.dupToken(r));
        return out.toOwnedSlice(self.allocator);
    }

    pub fn revokeTokenForTenant(self: *ScimStore, id: i64, tenant_id: i64, now: i64) !bool {
        const preds = self.client.scim_token.predicates;
        var u = self.client.scim_token.Update();
        defer u.deinit();
        _ = try u.setFieldValue("enabled", false);
        _ = try u.setFieldValue("updated_at", now);
        _ = try u.Where(.{
            preds.idEQ(.{ .int = id }),
            preds.tenant_idEQ(.{ .int = tenant_id }),
        });
        return (try u.Save()) > 0;
    }

    pub fn setEnabled(self: *ScimStore, id: i64, enabled: bool, now: i64) !void {
        const preds = self.client.scim_token.predicates;
        var u = self.client.scim_token.Update();
        defer u.deinit();
        _ = try u.setFieldValue("enabled", enabled);
        _ = try u.setFieldValue("updated_at", now);
        _ = try u.Where(.{preds.idEQ(.{ .int = id })});
        _ = try u.Save();
    }
};
