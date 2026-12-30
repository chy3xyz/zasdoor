//! Web3 service: SIWE wallet verification + EIP-4361 validation + binding.

const std = @import("std");
const zmodu = @import("zmodu");
const persist = @import("persistence.zig");
const siwe = @import("siwe.zig");
const siwe_msg = @import("siwe_message.zig");
const user_svc = @import("../user/service.zig");

pub const WalletRow = persist.WalletRow;
pub const SiweNonceRow = persist.SiweNonceRow;
pub const Signature = siwe.Signature;

pub const VerifySiweError = error{
    InvalidSiweMessage,
    SignatureInvalid,
    AddressMismatch,
    NonceUnavailable,
    WalletNotFound,
    Unexpected,
};

pub const VerifySiweResult = struct {
    address: [20]u8,
    message: siwe_msg.SiweMessage,
};

pub const Web3Service = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    store: *persist.WalletStore,
    users: *user_svc.UserService,
    sec: *zmodu.security.AppSecurity,

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        store: *persist.WalletStore,
        users: *user_svc.UserService,
        sec: *zmodu.security.AppSecurity,
    ) Web3Service {
        return .{ .allocator = allocator, .io = io, .store = store, .users = users, .sec = sec };
    }

    fn now(self: *Web3Service) i64 {
        return zmodu.time.wallClockSeconds(self.io);
    }

    /// Verify an EIP-191 (personal_sign) SIWE signature and derive the address.
    pub fn verifySignature(self: *Web3Service, message: []const u8, sig: siwe.Signature, out_addr: *[20]u8) bool {
        _ = self;
        var digest: [32]u8 = undefined;
        siwe.personalSignDigest(message, &digest) catch return false;
        return siwe.recoverAddress(digest, sig, out_addr);
    }

    /// Reserve a fresh single-use SIWE nonce bound to (domain, address).
    pub fn reserveNonce(
        self: *Web3Service,
        tenant_id: i64,
        nonce: []const u8,
        domain: []const u8,
        address: []const u8,
        ttl_seconds: i64,
    ) !void {
        const exp = self.now() + ttl_seconds;
        _ = try self.store.reserveNonce(tenant_id, nonce, domain, address, exp, self.now());
    }

    /// Full SIWE (EIP-4361) verification: parse the message, enforce the time
    /// window, consume the nonce (single-use), recover the address from the
    /// signature, and confirm it matches the message's `address` field.
    /// The returned `SiweMessage` is owned by the caller; free with
    /// `result.message.free(allocator)`.
    pub fn verifySiwe(
        self: *Web3Service,
        tenant_id: i64,
        message: []const u8,
        sig: siwe.Signature,
        expected_domain: []const u8,
    ) VerifySiweError!VerifySiweResult {
        var parsed = siwe_msg.parse(self.allocator, message) catch return error.InvalidSiweMessage;
        // Ownership of `parsed` transfers to the caller on success (it is part
        // of the returned result); free it only on error paths.
        errdefer parsed.free(self.allocator);
        const now_s = self.now();
        if (parsed.expiration_time) |exp| {
            if (now_s > exp) return error.InvalidSiweMessage; // Expired
        }
        if (parsed.not_before) |nb| {
            if (now_s < nb) return error.InvalidSiweMessage; // NotYetValid
        }
        if (!std.mem.eql(u8, parsed.domain, expected_domain)) return error.InvalidSiweMessage; // DomainMismatch
        // Recover signer from the personal_sign digest.
        var recovered: [20]u8 = undefined;
        if (!self.verifySignature(parsed.raw, sig, &recovered)) return error.SignatureInvalid;
        // Compare the recovered 20-byte address against the message address
        // (a 0x-prefixed hex string). Normalize by stripping the 0x prefix and
        // comparing case-insensitively.
        const rec_hex = hexEncode(self.allocator, &recovered) catch return error.Unexpected;
        defer self.allocator.free(rec_hex);
        const msg_addr = if (std.mem.startsWith(u8, parsed.address, "0x") or std.mem.startsWith(u8, parsed.address, "0X"))
            parsed.address[2..]
        else
            parsed.address;
        if (!std.ascii.eqlIgnoreCase(msg_addr, rec_hex)) return error.AddressMismatch;
        // Single-use nonce: must match the reserved (domain, address).
        const nonce_row = self.store.consumeNonce(tenant_id, parsed.nonce, parsed.domain, parsed.address, now_s) catch return error.Unexpected;
        const row = nonce_row orelse return error.NonceUnavailable;
        defer row.free(self.allocator);
        return .{ .address = recovered, .message = parsed };
    }

    /// Find a wallet by (chain, address).
    pub fn findWallet(self: *Web3Service, chain: []const u8, address: []const u8) !?WalletRow {
        return self.store.findByAddress(chain, address);
    }

    /// Generate a cryptographically-random 32-hex-char SIWE nonce.
    pub fn generateNonce(self: *Web3Service) ![]const u8 {
        var buf: [16]u8 = undefined;
        try fillEntropy(self.io, &buf);
        return hexEncode(self.allocator, &buf);
    }

    /// One-shot SIWE login: verify signature + consume nonce, then look up the
    /// wallet's bound user. Returns (token, user_id); token is null when the
    /// wallet is not yet bound to a user (caller should prompt binding).
    pub fn siweLogin(
        self: *Web3Service,
        tenant_id: i64,
        message: []const u8,
        sig: siwe.Signature,
        expected_domain: []const u8,
    ) VerifySiweError!struct { token: ?[]const u8, user_id: i64 } {
        const result = try self.verifySiwe(tenant_id, message, sig, expected_domain);
        defer result.message.free(self.allocator);
        var addr_hex: [40]u8 = undefined;
        const hex = "0123456789abcdef";
        for (result.address, 0..) |b, i| {
            addr_hex[i * 2] = hex[b >> 4];
            addr_hex[i * 2 + 1] = hex[b & 0xf];
        }
        // Wallets are stored 0x-prefixed (as bound via the API), so look up with
        // the "0x" prefix to match the exact string stored by bindWallet.
        const wallet_opt = self.store.findByAddress("evm", addr_hex[0..]) catch return error.Unexpected;
        var wallet: ?persist.WalletRow = wallet_opt;
        if (wallet == null) {
            var prefixed: [42]u8 = undefined;
            prefixed[0] = '0';
            prefixed[1] = 'x';
            @memcpy(prefixed[2..42], addr_hex[0..]);
            wallet = self.store.findByAddress("evm", prefixed[0..]) catch return error.Unexpected;
        }
        const wallet_row = wallet;
        var wallet_user: i64 = 0;
        if (wallet_row) |w| {
            if (w.tenant_id == tenant_id) {
                wallet_user = w.user_id;
            }
            w.free(self.allocator);
        }
        if (wallet_user == 0) return .{ .token = null, .user_id = 0 };
        const row_opt = self.users.getUserById(wallet_user) catch return error.Unexpected;
        const row = row_opt orelse return error.Unexpected;
        defer row.free(self.users.store.allocator);
        const sub = std.fmt.allocPrint(self.allocator, "{d}", .{row.id}) catch return error.Unexpected;
        defer self.allocator.free(sub);
        const tenant = std.fmt.allocPrint(self.allocator, "{d}", .{row.tenant_id}) catch return error.Unexpected;
        defer self.allocator.free(tenant);
        const roles: []const []const u8 = if (row.admin) &[_][]const u8{"admin"} else &.{};
        const token = self.sec.module.generateTokenWithTenantAndVersion(sub, roles, tenant, row.token_version) catch return error.Unexpected;
        return .{ .token = token, .user_id = wallet_user };
    }

    /// DID for a chain-scoped wallet address. This is a deterministic
    /// identifier, not proof of control — binding still requires SIWE.
    pub fn didForWallet(self: *Web3Service, chain: []const u8, address: []const u8) ![]const u8 {
        return std.fmt.allocPrint(self.allocator, "did:zasdoor:{s}:{s}", .{ chain, address });
    }

    /// Validate an address shape per chain family. Rejects obvious garbage
    /// before it reaches the unique address index.
    pub fn validAddress(chain: []const u8, address: []const u8) bool {
        if (address.len < 8 or address.len > 128) return false;
        if (std.mem.eql(u8, chain, "evm")) {
            if (address.len != 42 or !std.mem.startsWith(u8, address, "0x")) return false;
            for (address[2..]) |c| if (!std.ascii.isHex(c)) return false;
            return true;
        }
        if (std.mem.eql(u8, chain, "solana")) {
            // Base58, no 0/O/I/l.
            for (address) |c| {
                if (std.mem.indexOfScalar(u8, "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz", c) == null) return false;
            }
            return true;
        }
        if (std.mem.eql(u8, chain, "btc")) {
            // Bech32 or base58check; basic charset/length guard.
            for (address) |c| {
                if (!std.ascii.isAlphanumeric(c)) return false;
            }
            return true;
        }
        // Unknown chain families are allowed but must be printable.
        for (address) |c| if (c < 0x21 or c > 0x7e) return false;
        return true;
    }

    /// Bind a wallet address to a user (creating the wallet if needed).
    pub fn bindWallet(
        self: *Web3Service,
        tenant_id: i64,
        user_id: i64,
        chain: []const u8,
        address: []const u8,
    ) !?WalletRow {
        // Normalize the address to lowercase hex (with 0x prefix) so lookups
        // from SIWE (which derives lowercase hex from the recovered key) match.
        const norm = normalizeAddress(self.allocator, address) catch return error.Unexpected;
        defer self.allocator.free(norm);
        const now_s = self.now();
        const row_opt = try self.store.findByAddress(chain, norm);
        if (row_opt) |row| {
            if (row.tenant_id != tenant_id) {
                row.free(self.allocator);
                return error.WalletNotFound;
            }
            if (row.user_id == user_id) {
                return row;
            }
            if (row.user_id != 0) {
                row.free(self.allocator);
                return error.WalletAlreadyBound;
            }
            if (!try self.store.claimUnbound(row.id, user_id, now_s)) {
                row.free(self.allocator);
                const again_opt = try self.store.findByAddress(chain, norm);
                if (again_opt) |again| {
                    if (again.tenant_id != tenant_id) {
                        again.free(self.allocator);
                        return error.WalletNotFound;
                    }
                    if (again.user_id == user_id) return again;
                    again.free(self.allocator);
                }
                return error.WalletAlreadyBound;
            }
            var claimed = row;
            claimed.user_id = user_id;
            claimed.updated_at = now_s;
            return claimed;
        }
        const created = self.store.createForUser(tenant_id, user_id, chain, norm, now_s) catch |err| switch (err) {
            error.UniqueViolation => blk: {
                // A concurrent insert won the global address unique index;
                // resolve it through the same checks as a pre-existing row.
                const raced_opt = try self.store.findByAddress(chain, norm);
                if (raced_opt) |raced| {
                    if (raced.tenant_id == tenant_id and raced.user_id == user_id) break :blk raced;
                    raced.free(self.allocator);
                }
                return error.WalletAlreadyBound;
            },
            else => return err,
        };
        return created;
    }
};

fn fillEntropy(io: std.Io, buf: []u8) !void {
    var file = try std.Io.Dir.cwd().openFile(io, "/dev/urandom", .{});
    defer file.close(io);
    const read = try file.readPositionalAll(io, buf, 0);
    if (read != buf.len) return error.Unexpected;
}

/// Normalize an EVM address string: strip a "0x"/"0X" prefix and lowercase
/// the remaining hex so stored values are canonical.
fn normalizeAddress(allocator: std.mem.Allocator, address: []const u8) ![]const u8 {
    const body = if (std.mem.startsWith(u8, address, "0x") or std.mem.startsWith(u8, address, "0X"))
        address[2..]
    else
        address;
    const out = try allocator.alloc(u8, body.len + 2);
    out[0] = '0';
    out[1] = 'x';
    for (body, 0..) |c, i| {
        out[i + 2] = std.ascii.toLower(c);
    }
    return out;
}

fn hexEncode(allocator: std.mem.Allocator, bytes: []const u8) ![]const u8 {
    const hex_chars = "0123456789abcdef";
    const out = try allocator.alloc(u8, bytes.len * 2);
    for (bytes, 0..) |b, i| {
        out[i * 2] = hex_chars[b >> 4];
        out[i * 2 + 1] = hex_chars[b & 0xf];
    }
    return out;
}
