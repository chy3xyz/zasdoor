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
        var row = try crud.create(self.client.scim_token, .{
            .tenant_id = tenant_id,
            .token_hash = token_hash,
            .enabled = true,
            .created_at = now,
            .updated_at = now,
        });
        defer self.client.scim_token.deinitRow(&row);
        return row.id;
    }

    /// Look up a stored hash by the exact hash string. Never returns raw tokens.
    pub fn findByHash(self: *ScimStore, token_hash: []const u8) !?ScimTokenRow {
        const preds = self.client.scim_token.predicates;
        var e = (try crud.first(self.client.scim_token, .{preds.token_hashEQ(.{ .string = token_hash })})) orelse return null;
        defer self.client.scim_token.deinitRow(&e);
        return try self.dupToken(e);
    }

    pub fn listTokensByTenant(self: *ScimStore, tenant_id: i64) ![]ScimTokenRow {
        const preds = self.client.scim_token.predicates;
        var rows = try crud.all(self.client.scim_token, .{preds.tenant_idEQ(.{ .int = tenant_id })});
        defer self.client.scim_token.deinitRows(&rows);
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
        return (try crud.update(self.client.scim_token, .{ .enabled = false, .updated_at = now }, .{
            preds.idEQ(.{ .int = id }),
            preds.tenant_idEQ(.{ .int = tenant_id }),
        })) > 0;
    }

    pub fn setEnabled(self: *ScimStore, id: i64, enabled: bool, now: i64) !void {
        const preds = self.client.scim_token.predicates;
        _ = try crud.update(self.client.scim_token, .{ .enabled = enabled, .updated_at = now }, .{preds.idEQ(.{ .int = id })});
    }
};
