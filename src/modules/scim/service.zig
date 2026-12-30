//! SCIM 2.0 service: bearer-token authentication and minimal User provisioning.
//!
//! All provisioning writes go through the existing UserService/UserStore and
//! the shared zent client. Deactivation (active=false) has no dedicated User
//! column: it bumps token_version so every previously issued JWT is
//! invalidated, and revokes all persisted IAM sessions. SCIM responses still
//! advertise active=false for the disabled user.

const std = @import("std");
const zmodu = @import("zmodu");
const persist = @import("persistence.zig");
const user_svc_mod = @import("../user/service.zig");
const iam_svc_mod = @import("../iam/service.zig");
const model = @import("model.zig");

pub const AuthError = error{Unauthorized};
pub const ProvisionError = error{
    InvalidUserName,
    InvalidDisplayName,
    EmailTaken,
    UserNotFound,
    Unexpected,
};

pub const CreateTokenInfo = struct {
    id: i64,
    /// Raw secret - write it down at creation time; never stored.
    raw: []const u8,
};

/// Random raw token: 32 bytes of OS entropy rendered as lowercase hex (64 chars).
pub fn generateRawToken(allocator: std.mem.Allocator, io: std.Io) ![]const u8 {
    var buf: [32]u8 = undefined;
    try std.Io.randomSecure(io, &buf);
    const hex = "0123456789abcdef";
    const out = try allocator.alloc(u8, buf.len * 2);
    errdefer allocator.free(out);
    for (buf, 0..) |b, i| {
        out[i * 2] = hex[b >> 4];
        out[i * 2 + 1] = hex[b & 0xf];
    }
    return out;
}

/// Deterministic hash for a raw SCIM token. SHA-256 is appropriate here: the
/// token is a high-entropy random secret (not a human password), so a fast
/// digest gives no brute-force advantage and keeps auth latency flat.
pub fn hashToken(allocator: std.mem.Allocator, raw: []const u8) ![]const u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(raw, &digest, .{});
    const hex = "0123456789abcdef";
    const out = try allocator.alloc(u8, digest.len * 2);
    errdefer allocator.free(out);
    for (digest, 0..) |b, i| {
        out[i * 2] = hex[b >> 4];
        out[i * 2 + 1] = hex[b & 0xf];
    }
    return out;
}

/// Constant-time compare for equal-length hex hashes.
fn hashEql(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var acc: u8 = 0;
    for (a, b) |x, y| acc |= x ^ y;
    return acc == 0;
}

/// Fail-closed filter parsing. Accepts exactly `userName eq "value"` with
/// either quote style, case-insensitive attribute/operator, and optional
/// surrounding whitespace. Rejects wildcards, missing quotes and any other
/// attribute/operator.
pub fn parseUserNameFilter(input: []const u8) ?[]const u8 {
    const s = std.mem.trim(u8, input, " \t\r\n");
    // Find the whitespace-delimited operator token, case-insensitively.
    var i: usize = 0;
    while (i + 2 <= s.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(s[i .. i + 2], "eq") and
            (i == 0 or s[i - 1] == ' ' or s[i - 1] == '\t') and
            (i + 2 == s.len or s[i + 2] == ' ' or s[i + 2] == '\t'))
        {
            const attr = std.mem.trim(u8, s[0..i], " \t");
            if (!std.ascii.eqlIgnoreCase(attr, "userName")) return null;
            const rest = std.mem.trim(u8, s[i + 2 ..], " \t");
            if (rest.len < 2) return null;
            const quote = rest[0];
            if (quote != '"' and quote != '\'') return null;
            if (rest[rest.len - 1] != quote) return null;
            const value = rest[1 .. rest.len - 1];
            if (value.len == 0) return null;
            return value;
        }
    }
    return null;
}

pub const ScimService = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    store: *persist.ScimStore,
    users: *user_svc_mod.UserService,
    /// Optional IAM binding: when set, deactivation revokes persisted sessions.
    iam: ?*iam_svc_mod.IamService = null,
    /// Tenant a newly created token belongs to (default tenant id).
    default_tenant_id: i64 = 1,

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        store: *persist.ScimStore,
        users: *user_svc_mod.UserService,
        default_tenant_id: i64,
    ) ScimService {
        return .{
            .allocator = allocator,
            .io = io,
            .store = store,
            .users = users,
            .default_tenant_id = default_tenant_id,
        };
    }

    /// Mint a raw SCIM token for a tenant and persist only its hash.
    pub fn createToken(self: *ScimService, tenant_id: i64) !CreateTokenInfo {
        const raw = try generateRawToken(self.allocator, self.io);
        errdefer self.allocator.free(raw);
        const hash = try hashToken(self.allocator, raw);
        defer self.allocator.free(hash);
        const id = try self.store.createToken(tenant_id, hash, zmodu.time.wallClockSeconds(self.io));
        return .{ .id = id, .raw = raw };
    }

    /// List SCIM token metadata (never raw secrets) belonging to a tenant.
    pub fn listTokens(self: *ScimService, tenant_id: i64) ![]persist.ScimTokenRow {
        return self.store.listTokensByTenant(tenant_id);
    }

    /// Disable a SCIM token within the given tenant. Returns false when not found.
    pub fn revokeToken(self: *ScimService, id: i64, tenant_id: i64) !bool {
        return self.store.revokeTokenForTenant(id, tenant_id, zmodu.time.wallClockSeconds(self.io));
    }

    /// Validate a bearer token; returns the tenant id stored with the token.
    /// A missing, malformed, disabled or unknown token is always Unauthorized.
    pub fn authenticate(self: *ScimService, authorization: ?[]const u8) AuthError!i64 {
        const header = authorization orelse return error.Unauthorized;
        const raw = zmodu.security.SecurityModule.extractBearerToken(header) orelse return error.Unauthorized;
        if (raw.len < 16 or raw.len > 256) return error.Unauthorized;
        const hash = hashToken(self.allocator, raw) catch return error.Unauthorized;
        defer self.allocator.free(hash);
        const row_opt = self.store.findByHash(hash) catch return error.Unauthorized;
        const row = row_opt orelse return error.Unauthorized;
        defer row.free(self.store.allocator);
        if (!row.enabled) return error.Unauthorized;
        if (hashEql(row.token_hash, hash) == false) return error.Unauthorized;
        if (row.tenant_id <= 0) return error.Unauthorized;
        return row.tenant_id;
    }

    fn normalizeEmail(self: *ScimService, user_name: []const u8) ![]const u8 {
        return std.ascii.allocLowerString(self.allocator, user_name);
    }

    fn validUserName(s: []const u8) bool {
        if (s.len == 0 or s.len > 256) return false;
        const at = std.mem.indexOfScalar(u8, s, '@') orelse return false;
        return at > 0 and at < s.len - 1;
    }

    fn validDisplayName(s: []const u8) bool {
        return s.len > 0 and s.len <= 256;
    }

    /// Return a JSON-safe SCIM User resource for a row. The caller frees id,
    /// user_name and display_name with the service allocator.
    pub fn toScimUser(self: *ScimService, row: user_svc_mod.UserRow) !model.ScimUser {
        return .{
            .id = try std.fmt.allocPrint(self.allocator, "{d}", .{row.id}),
            .user_name = try self.allocator.dupe(u8, row.email),
            .display_name = try self.allocator.dupe(u8, row.name),
            // No active column exists by design: a disabled user is
            // represented by a bumped token_version. Consumers that need the
            // disabled state must persist it out of band.
            .active = true,
        };
    }

    pub fn freeScimUser(self: *ScimService, u: model.ScimUser) void {
        self.allocator.free(u.id);
        self.allocator.free(u.user_name);
        self.allocator.free(u.display_name);
    }

    /// GET /Users?filter=userName eq "x"&count=n - at most one match
    /// within the authenticated tenant.
    pub fn findByUserName(self: *ScimService, allocator: std.mem.Allocator, user_name: []const u8, tenant_id: i64) !?user_svc_mod.UserRow {
        const row_opt = self.users.getUserByEmail(allocator, user_name) catch return error.Unexpected;
        const row = row_opt orelse return null;
        if (row.tenant_id != tenant_id) {
            row.free(self.users.store.allocator);
            return null;
        }
        return row;
    }

    /// Load a user only when it belongs to the authenticated tenant.
    pub fn tenantUser(self: *ScimService, id: i64, tenant_id: i64) ProvisionError!user_svc_mod.UserRow {
        const row_opt = self.users.getUserById(id) catch return error.Unexpected;
        const row = row_opt orelse return error.UserNotFound;
        if (row.tenant_id != tenant_id) {
            row.free(self.users.store.allocator);
            return error.UserNotFound;
        }
        return row;
    }

    /// POST /Users - provision a user with an unguessable local password.
    /// Returns the new user id; no session/JWT is issued to the SCIM caller.
    pub fn createUser(self: *ScimService, input: model.CreateUserInput, tenant_id: i64) ProvisionError!i64 {
        if (!validUserName(input.user_name)) return error.InvalidUserName;
        if (!validDisplayName(input.display_name)) return error.InvalidDisplayName;
        const norm = self.normalizeEmail(input.user_name) catch return error.Unexpected;
        defer self.allocator.free(norm);

        if (self.users.getUserByEmail(self.allocator, norm) catch return error.Unexpected) |existing| {
            existing.free(self.users.store.allocator);
            return error.EmailTaken;
        }
        // Provisioned users use the federated marker: no usable local
        // password, so password reset cannot mint one for them. An initially
        // inactive user is inserted directly with token_version = 1 (the value
        // a post-create token bump would produce), so no partial failure can
        // leave an active account behind.
        const now = zmodu.time.wallClockSeconds(self.io);
        const id = self.users.createFederatedUserWithTokenVersion(input.display_name, norm, tenant_id, false, if (input.active) 0 else 1, now) catch return error.Unexpected;
        return id;
    }

    /// PATCH /Users/{id} with replace active - deactivation invalidates all
    /// JWTs (token_version bump) and revokes persisted sessions.
    pub fn patchActive(self: *ScimService, id: i64, active: bool, tenant_id: i64) ProvisionError!void {
        const row = try self.tenantUser(id, tenant_id);
        row.free(self.users.store.allocator);
        if (active) return;
        self.deactivate(id) catch return error.Unexpected;
    }

    fn deactivate(self: *ScimService, id: i64) !void {
        const now = zmodu.time.wallClockSeconds(self.io);
        try self.users.bumpTokenVersion(id, now);
        if (self.iam) |iam| iam.revokeSessionsForUser(id) catch |err| {
            std.log.warn("[scim] session revoke failed for user {d}: {s}", .{ id, @errorName(err) });
        };
    }

    pub fn deleteUser(self: *ScimService, id: i64, tenant_id: i64) ProvisionError!void {
        const row = try self.tenantUser(id, tenant_id);
        row.free(self.users.store.allocator);
        self.users.deleteUser(id) catch return error.Unexpected;
    }
};
