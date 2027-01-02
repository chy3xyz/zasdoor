//! Persistence over the zent Client for Web3 wallet identity and SIWE nonces.

const std = @import("std");
const zent = @import("zent");
const crud = zent.crud_helpers;
const model = @import("model.zig");
const schema = @import("../../schema.zig");

const graph = zent.codegen.graph.buildGraph(&.{ model.Wallet, model.SiweNonce });
pub const infos = graph.types;
pub const Client = schema.Client;
pub const WalletInfo = infos[0];
pub const SiweNonceInfo = infos[1];

pub const WalletRow = struct {
    id: i64,
    tenant_id: i64,
    user_id: i64,
    chain: []const u8,
    address: []const u8,
    verified: bool,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: WalletRow, a: std.mem.Allocator) void {
        a.free(self.chain);
        a.free(self.address);
    }
};

pub const SiweNonceRow = struct {
    id: i64,
    tenant_id: i64,
    nonce: []const u8,
    domain: []const u8,
    address: []const u8,
    expires_at: i64,
    used: bool,
    created_at: i64,

    pub fn free(self: SiweNonceRow, a: std.mem.Allocator) void {
        a.free(self.nonce);
        a.free(self.domain);
        a.free(self.address);
    }
};

pub const WalletStore = struct {
    allocator: std.mem.Allocator,
    client: Client,

    pub fn init(allocator: std.mem.Allocator, client: Client) WalletStore {
        return .{ .allocator = allocator, .client = client };
    }

    fn ts(e: anytype) i64 {
        return @as(?i64, e) orelse 0;
    }

    fn dup(self: *WalletStore, e: anytype) !WalletRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .user_id = e.user_id,
            .chain = try self.allocator.dupe(u8, e.chain),
            .address = try self.allocator.dupe(u8, e.address),
            .verified = e.verified,
            .created_at = ts(e.created_at),
            .updated_at = ts(e.updated_at),
        };
    }

    pub fn create(self: *WalletStore, tenant_id: i64, chain: []const u8, address: []const u8) !i64 {
        var row = try crud.create(self.client.wallet, .{
            .tenant_id = tenant_id,
            .user_id = 0,
            .chain = chain,
            .address = address,
            .verified = false,
        });
        defer self.client.wallet.deinitRow(&row);
        return row.id;
    }

    /// Insert a wallet already bound to `user_id` in a single write.
    pub fn createForUser(self: *WalletStore, tenant_id: i64, user_id: i64, chain: []const u8, address: []const u8, now: i64) !WalletRow {
        var row = try crud.create(self.client.wallet, .{
            .tenant_id = tenant_id,
            .user_id = user_id,
            .chain = chain,
            .address = address,
            .verified = false,
            .created_at = now,
            .updated_at = now,
        });
        defer self.client.wallet.deinitRow(&row);
        return self.dup(row);
    }

    pub fn findByAddress(self: *WalletStore, chain: []const u8, address: []const u8) !?WalletRow {
        const preds = self.client.wallet.predicates;
        const c_q = preds.chainEQ(.{ .string = chain });
        const a_q = preds.addressEQ(.{ .string = address });
        const and_q = zent.sql.And(&c_q, &a_q);
        var e = (try crud.first(self.client.wallet, .{and_q})) orelse return null;
        defer self.client.wallet.deinitRow(&e);
        return try self.dup(e);
    }

    pub fn listForUser(self: *WalletStore, user_id: i64) ![]WalletRow {
        const preds = self.client.wallet.predicates;
        var rows = try crud.all(self.client.wallet, .{preds.user_idEQ(.{ .int = user_id })});
        defer self.client.wallet.deinitRows(&rows);
        var out = try self.allocator.alloc(WalletRow, rows.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (rows.items) |e| {
            out[i] = try self.dup(e);
            i += 1;
        }
        return out;
    }

    pub fn bindUser(self: *WalletStore, id: i64, user_id: i64, now: i64) !void {
        const preds = self.client.wallet.predicates;
        _ = try crud.update(self.client.wallet, .{ .user_id = user_id, .updated_at = now }, .{preds.idEQ(.{ .int = id })});
    }

    /// Atomically claim an unbound wallet; returns false if another writer
    /// bound it first.
    pub fn claimUnbound(self: *WalletStore, id: i64, user_id: i64, now: i64) !bool {
        const preds = self.client.wallet.predicates;
        return (try crud.update(self.client.wallet, .{ .user_id = user_id, .updated_at = now }, .{
            preds.idEQ(.{ .int = id }),
            preds.user_idEQ(.{ .int = 0 }),
        })) > 0;
    }

    pub fn setVerified(self: *WalletStore, id: i64, verified: bool, now: i64) !void {
        const preds = self.client.wallet.predicates;
        _ = try crud.update(self.client.wallet, .{ .verified = verified, .updated_at = now }, .{preds.idEQ(.{ .int = id })});
    }

    // ---- SIWE nonce store ----

    fn dupNonce(self: *WalletStore, e: anytype) !SiweNonceRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .nonce = try self.allocator.dupe(u8, e.nonce),
            .domain = try self.allocator.dupe(u8, e.domain),
            .address = try self.allocator.dupe(u8, e.address),
            .expires_at = e.expires_at,
            .used = e.used,
            .created_at = ts(e.created_at),
        };
    }

    pub fn reserveNonce(
        self: *WalletStore,
        tenant_id: i64,
        nonce: []const u8,
        domain: []const u8,
        address: []const u8,
        expires_at: i64,
        now: i64,
    ) !i64 {
        _ = now;
        var row = try crud.create(self.client.siwe_nonce, .{
            .tenant_id = tenant_id,
            .nonce = nonce,
            .domain = domain,
            .address = address,
            .expires_at = expires_at,
            .used = false,
        });
        defer self.client.siwe_nonce.deinitRow(&row);
        return row.id;
    }

    /// Find an unused, unexpired nonce by (tenant, nonce) and mark it used
    /// atomically. Returns null when the nonce was not reserved, was already
    /// consumed, or expired.
    pub fn consumeNonce(
        self: *WalletStore,
        tenant_id: i64,
        nonce: []const u8,
        domain: []const u8,
        address: []const u8,
        now: i64,
    ) !?SiweNonceRow {
        const preds = self.client.siwe_nonce.predicates;
        const t_q = preds.tenant_idEQ(.{ .int = tenant_id });
        const n_q = preds.nonceEQ(.{ .string = nonce });
        const used_q = preds.usedEQ(.{ .bool = false });
        const nu_q = zent.sql.And(&n_q, &used_q);
        const all_q = zent.sql.And(&t_q, &nu_q);
        const raw_row = try crud.first(self.client.siwe_nonce, .{all_q});
        const raw_or_null = raw_row orelse return null;
        var row_copy = raw_or_null;
        defer self.client.siwe_nonce.deinitRow(&row_copy);
        if (row_copy.expires_at > 0 and row_copy.expires_at <= now) return null;
        if (!std.mem.eql(u8, row_copy.domain, domain)) return null;
        if (!std.mem.eql(u8, row_copy.address, address)) return null;
        const id_q = preds.idEQ(.{ .int = row_copy.id });
        const unused = preds.usedEQ(.{ .bool = false });
        if ((try crud.update(self.client.siwe_nonce, .{ .used = true }, .{zent.sql.And(&id_q, &unused)})) == 0) return null; // lost the race
        row_copy.used = true;
        return try self.dupNonce(row_copy);
    }
};
