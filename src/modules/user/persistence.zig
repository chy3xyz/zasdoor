//! Persistence over the zent Client — all SQL lives in zent builders.
//!
//! Results are duped into plain DTOs (`UserRow`, `PasswordTokenRow`) so the
//! zent entity lifecycle never leaks past this boundary.

const std = @import("std");
const zent = @import("zent");
const crud = zent.crud_helpers;
const model = @import("model.zig");
const schema = @import("../../schema.zig");
const cache_svc = @import("../../services/cache.zig");

const graph = zent.codegen.graph.buildGraph(&.{ model.User, model.PasswordToken, model.EmailVerification, model.LoginAttempt });
pub const infos = graph.types;
/// Shared, application-wide typed client (all schemas registered in schema.zig).
pub const Client = schema.Client;
pub const UserInfo = infos[0];
pub const PasswordTokenInfo = infos[1];
pub const EmailVerificationInfo = infos[2];
pub const LoginAttemptInfo = infos[3];

/// Marker stored in User.password for accounts that have no local password
/// (federated/SSO accounts). It is not a valid PBKDF2 string, so password
/// verification always fails.
pub const FEDERATED_PASSWORD_MARKER = "!federated";

pub const UserRow = struct {
    id: i64,
    name: []const u8,
    email: []const u8,
    verified: bool,
    admin: bool,
    tenant_id: i64,
    token_version: i64,
    phone: []const u8,
    address: []const u8,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: UserRow, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        allocator.free(self.email);
        allocator.free(self.phone);
        allocator.free(self.address);
    }
};

pub const PasswordTokenRow = struct {
    id: i64,
    user_id: i64,
    token: []const u8,
    created_at: i64,

    pub fn free(self: PasswordTokenRow, allocator: std.mem.Allocator) void {
        allocator.free(self.token);
    }
};

/// Persisted failed-login lockout row (see model.LoginAttempt).
pub const LoginAttemptRow = struct {
    lock_key: []const u8,
    failures: i64,
    window_start: i64,
    locked_until: i64,
};

pub const UserListResult = struct {
    items: []UserRow,
    total: i64,

    pub fn free(self: *UserListResult, allocator: std.mem.Allocator) void {
        for (self.items) |r| r.free(allocator);
        allocator.free(self.items);
    }
};

pub const UserStore = struct {
    allocator: std.mem.Allocator,
    client: Client,
    /// Optional shared LRU cache for per-user hot lookups (e.g. token_version).
    cache: ?*cache_svc.CacheService = null,

    pub fn init(allocator: std.mem.Allocator, client: Client) UserStore {
        return .{ .allocator = allocator, .client = client };
    }

    fn tokenVersionCacheKey(buf: []u8, id: i64) []const u8 {
        return std.fmt.bufPrint(buf, "tver:{d}", .{id}) catch "tver:0";
    }

    fn dupUser(self: *UserStore, e: anytype) !UserRow {
        const name = try self.allocator.dupe(u8, e.name);
        errdefer self.allocator.free(name);
        const email = try self.allocator.dupe(u8, e.email);
        errdefer self.allocator.free(email);
        const phone = try self.allocator.dupe(u8, e.phone);
        errdefer self.allocator.free(phone);
        const address = try self.allocator.dupe(u8, e.address);
        errdefer self.allocator.free(address);
        return .{
            .id = e.id,
            .name = name,
            .email = email,
            .verified = e.verified,
            .admin = e.admin,
            .tenant_id = e.tenant_id,
            .token_version = e.token_version,
            .phone = phone,
            .address = address,
            .created_at = e.created_at orelse 0,
            .updated_at = e.updated_at orelse 0,
        };
    }

    /// Create a user. Returns the new row id.
    pub fn createUser(
        self: *UserStore,
        name: []const u8,
        email: []const u8,
        password_hash: []const u8,
        verified: bool,
        admin: bool,
        tenant_id: i64,
        now: i64,
    ) !i64 {
        return self.createUserWithTokenVersion(name, email, password_hash, verified, admin, tenant_id, 0, now);
    }

    /// Create a user with an explicit initial `token_version` (SCIM users
    /// provisioned inactive start at 1, matching a post-create token bump).
    pub fn createUserWithTokenVersion(
        self: *UserStore,
        name: []const u8,
        email: []const u8,
        password_hash: []const u8,
        verified: bool,
        admin: bool,
        tenant_id: i64,
        token_version: i64,
        now: i64,
    ) !i64 {
        var b = try self.client.user.Create();
        defer b.deinit();
        _ = try b.setFieldValue("name", name);
        _ = try b.setFieldValue("email", email);
        _ = try b.setFieldValue("password", password_hash);
        _ = try b.setFieldValue("verified", verified);
        _ = try b.setFieldValue("admin", admin);
        _ = try b.setFieldValue("tenant_id", tenant_id);
        _ = try b.setFieldValue("token_version", token_version);
        _ = try b.setFieldValue("created_at", now);
        _ = try b.setFieldValue("updated_at", now);
        var row = try b.Save();
        defer zent.codegen.deinitEntity(infos, UserInfo, &row, self.allocator);
        return row.id;
    }

    /// zent.crud_helpers.get — 按主键查单行,生命周期由 helper 处理。
    pub fn getUserById(self: *UserStore, id: i64) !?UserRow {
        var entity = (try crud.get(self.client.user, id)) orelse return null;
        defer zent.codegen.deinitEntity(infos, UserInfo, &entity, self.allocator);
        return try self.dupUser(entity);
    }

    pub fn getUserByEmail(self: *UserStore, email: []const u8) !?UserRow {
        const preds = self.client.user.predicates;
        var entity = (try crud.first(self.client.user, .{preds.emailEQ(.{ .string = email })})) orelse return null;
        defer zent.codegen.deinitEntity(infos, UserInfo, &entity, self.allocator);
        return try self.dupUser(entity);
    }

    /// Set the optional contact fields (OIDC phone / address scopes).
    pub fn updateContact(self: *UserStore, id: i64, phone: []const u8, address: []const u8, now: i64) !void {
        const preds = self.client.user.predicates;
        var u = self.client.user.Update();
        defer u.deinit();
        _ = try u.setFieldValue("phone", phone);
        _ = try u.setFieldValue("address", address);
        _ = try u.setFieldValue("updated_at", now);
        _ = try u.Where(.{preds.idEQ(.{ .int = id })});
        _ = try u.Save();
    }

    /// Fetch the stored password hash for a user (sensitive field is not in UserRow).
    pub fn getPasswordHashById(self: *UserStore, id: i64) !?[]const u8 {
        var q = self.client.user.Query();
        defer q.deinit();
        const preds = self.client.user.predicates;
        _ = try q.Where(.{preds.idEQ(.{ .int = id })});
        _ = q.Select(&.{"password"});
        var entity = (try q.First()) orelse return null;
        defer zent.codegen.deinitEntity(infos, UserInfo, &entity, self.allocator);
        return try self.allocator.dupe(u8, entity.password);
    }

    pub fn listUsers(self: *UserStore, page: usize, page_size: usize, keyword: ?[]const u8, tenant_id: ?i64, sort_col: ?[]const u8, sort_desc: bool) !UserListResult {
        // zent v0.29.7:Where 支持动态 []sql.Predicate — 可选谓词(含 keyword OR)交给 paginatedWithOptions。
        const preds = self.client.user.predicates;
        var preds_buf: [2]zent.sql.Predicate = undefined;
        var n_preds: usize = 0;
        if (tenant_id) |tid| {
            preds_buf[n_preds] = preds.tenant_idEQ(.{ .int = tid });
            n_preds += 1;
        }
        // ContainsEscaped renders LIKE '%…%' with wildcard/quote escaping —
        // user input stays literal, no temporary pattern allocation needed.
        if (keyword) |kw| {
            if (kw.len > 0) {
                const p1 = preds.nameContainsEscaped(kw);
                const p2 = preds.emailContainsEscaped(kw);
                preds_buf[n_preds] = zent.sql.Or(&p1, &p2);
                n_preds += 1;
            }
        }
        // 排序列白名单(非法列回退 email asc,与改写前一致)。
        const sort_col_name: []const u8 = if (sort_col) |col| blk: {
            if (!(std.mem.eql(u8, col, "name") or std.mem.eql(u8, col, "email") or std.mem.eql(u8, col, "created_at")))
                break :blk "email";
            break :blk col;
        } else "email";
        const sort_desc_b: bool = if (sort_col) |col| blk: {
            if (!(std.mem.eql(u8, col, "name") or std.mem.eql(u8, col, "email") or std.mem.eql(u8, col, "created_at")))
                break :blk false;
            break :blk sort_desc;
        } else false;
        var q = self.client.user.Query();
        defer q.deinit();
        if (n_preds > 0) _ = try q.Where(preds_buf[0..n_preds]);
        if (sort_desc_b) {
            _ = try q.OrderBy(&.{zent.sql.OrderDesc(sort_col_name)});
        } else {
            _ = try q.OrderBy(&.{zent.sql.OrderAsc(sort_col_name)});
        }
        var result = try q.paged(page, if (page_size == 0) 10 else page_size);
        defer result.deinit();

        var out = try self.allocator.alloc(UserRow, result.items.items.len);
        var n: usize = 0;
        errdefer {
            for (out[0..n]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (result.items.items) |e| {
            out[n] = try self.dupUser(e);
            n += 1;
        }
        return .{ .items = out, .total = result.total };
    }

    /// Update a user's name/email/profile fields. Sensitive updates are
    /// separate methods.
    pub fn updateProfile(self: *UserStore, id: i64, name: []const u8, email: []const u8, now: i64) !void {
        var upd = self.client.user.Update();
        defer upd.deinit();
        _ = try upd.set("name", .{ .string = name });
        _ = try upd.set("email", .{ .string = email });
        _ = try upd.setFieldValue("updated_at", now);
        const preds = self.client.user.predicates;
        _ = try upd.Where(.{preds.idEQ(.{ .int = id })});
        _ = try upd.Save();
    }

    pub fn setVerified(self: *UserStore, id: i64, verified: bool, now: i64) !void {
        var upd = self.client.user.Update();
        defer upd.deinit();
        _ = try upd.setFieldValue("verified", verified);
        _ = try upd.setFieldValue("updated_at", now);
        const preds = self.client.user.predicates;
        _ = try upd.Where(.{preds.idEQ(.{ .int = id })});
        _ = try upd.Save();
    }

    pub fn setAdmin(self: *UserStore, id: i64, admin: bool, now: i64) !void {
        var upd = self.client.user.Update();
        defer upd.deinit();
        _ = try upd.setFieldValue("admin", admin);
        _ = try upd.setFieldValue("updated_at", now);
        const preds = self.client.user.predicates;
        _ = try upd.Where(.{preds.idEQ(.{ .int = id })});
        _ = try upd.Save();
    }

    /// Admin user update in one conditional statement: only non-null fields
    /// are written so profile + verified + admin never partially commit.
    pub fn updateAdminUser(self: *UserStore, id: i64, name: ?[]const u8, email: ?[]const u8, verified: ?bool, admin: ?bool, now: i64) !void {
        if (name == null and email == null and verified == null and admin == null) return;
        var upd = self.client.user.Update();
        defer upd.deinit();
        if (name) |n| _ = try upd.set("name", .{ .string = n });
        if (email) |e| _ = try upd.set("email", .{ .string = e });
        if (verified) |v| _ = try upd.setFieldValue("verified", v);
        if (admin) |a| _ = try upd.setFieldValue("admin", a);
        _ = try upd.setFieldValue("updated_at", now);
        const preds = self.client.user.predicates;
        _ = try upd.Where(.{preds.idEQ(.{ .int = id })});
        _ = try upd.Save();
        if (self.cache) |c| {
            var kbuf: [32]u8 = undefined;
            _ = c.remove(tokenVersionCacheKey(&kbuf, id));
        }
    }

    pub fn setPasswordHash(self: *UserStore, id: i64, password_hash: []const u8, now: i64) !void {
        var upd = self.client.user.Update();
        defer upd.deinit();
        _ = try upd.set("password", .{ .string = password_hash });
        _ = try upd.setFieldValue("updated_at", now);
        const preds = self.client.user.predicates;
        _ = try upd.Where(.{preds.idEQ(.{ .int = id })});
        _ = try upd.Save();
    }

    pub fn freeList(self: *UserStore, result: *UserListResult) void {
        result.free(self.allocator);
    }

    pub fn deleteUser(self: *UserStore, id: i64) !void {
        const preds = self.client.user.predicates;
        var d = self.client.user.Delete();
        defer d.deinit();
        _ = try d.Where(.{preds.idEQ(.{ .int = id })});
        _ = try d.Exec();
    }

    // ── PasswordToken ──────────────────────────────────────────────

    pub fn createPasswordToken(self: *UserStore, user_id: i64, token_hash: []const u8, now: i64) !i64 {
        var b = try self.client.password_token.Create();
        defer b.deinit();
        _ = try b.setFieldValue("user_id", user_id);
        _ = try b.setFieldValue("token", token_hash);
        _ = try b.setFieldValue("created_at", now);
        var row = try b.Save();
        defer zent.codegen.deinitEntity(infos, PasswordTokenInfo, &row, self.allocator);
        return row.id;
    }

    /// Delete tokens for `user_id` older than `max_age` seconds. Keeps the
    /// table bounded: forgot-password no longer grows it without bound.
    pub fn deleteExpiredPasswordTokens(self: *UserStore, user_id: i64, now: i64, max_age: i64) !void {
        const preds = self.client.password_token.predicates;
        const cutoff = now - max_age;
        var d = self.client.password_token.Delete();
        defer d.deinit();
        _ = try d.Where(.{preds.user_idEQ(.{ .int = user_id })});
        _ = try d.Where(.{preds.created_atLT(.{ .int = cutoff })});
        _ = try d.Exec();
    }

    /// Find the most recent password token for a user, if any.
    /// zent v0.29.6 crud.latest — OrderBy(created_at desc) + First 封装。
    pub fn getLatestPasswordToken(self: *UserStore, user_id: i64) !?PasswordTokenRow {
        const preds = self.client.password_token.predicates;
        var entity = (try crud.latest(self.client.password_token, .{preds.user_idEQ(.{ .int = user_id })}, "created_at")) orelse return null;
        defer zent.codegen.deinitEntity(infos, PasswordTokenInfo, &entity, self.allocator);
        const token_dup = try self.allocator.dupe(u8, entity.token);
        return .{
            .id = entity.id,
            .user_id = entity.user_id,
            .token = token_dup,
            .created_at = entity.created_at orelse 0,
        };
    }

    pub fn deleteTokensForUser(self: *UserStore, user_id: i64) !void {
        const preds = self.client.password_token.predicates;
        var d = self.client.password_token.Delete();
        defer d.deinit();
        _ = try d.Where(.{preds.user_idEQ(.{ .int = user_id })});
        _ = try d.Exec();
    }

    // ── EmailVerification ─────────────────────────────────────────

    pub fn createEmailVerification(self: *UserStore, user_id: i64, token_hash: []const u8, now: i64) !i64 {
        var b = try self.client.email_verification.Create();
        defer b.deinit();
        _ = try b.setFieldValue("user_id", user_id);
        _ = try b.setFieldValue("token", token_hash);
        _ = try b.setFieldValue("created_at", now);
        var row = try b.Save();
        defer zent.codegen.deinitEntity(infos, EmailVerificationInfo, &row, self.allocator);
        return row.id;
    }

    pub const EmailVerificationRow = struct {
        id: i64,
        user_id: i64,
        token: []const u8,
        created_at: i64,

        pub fn free(self: EmailVerificationRow, allocator: std.mem.Allocator) void {
            allocator.free(self.token);
        }
    };

    /// Find the most recent email verification for a user, if any.
    /// zent v0.29.6 crud.latest — OrderBy(created_at desc) + First 封装。
    pub fn getLatestEmailVerification(self: *UserStore, user_id: i64) !?EmailVerificationRow {
        const preds = self.client.email_verification.predicates;
        var entity = (try crud.latest(self.client.email_verification, .{preds.user_idEQ(.{ .int = user_id })}, "created_at")) orelse return null;
        defer zent.codegen.deinitEntity(infos, EmailVerificationInfo, &entity, self.allocator);
        const token_dup = try self.allocator.dupe(u8, entity.token);
        return .{
            .id = entity.id,
            .user_id = entity.user_id,
            .token = token_dup,
            .created_at = entity.created_at orelse 0,
        };
    }

    pub fn deleteEmailVerificationsForUser(self: *UserStore, user_id: i64) !void {
        const preds = self.client.email_verification.predicates;
        var d = self.client.email_verification.Delete();
        defer d.deinit();
        _ = try d.Where(.{preds.user_idEQ(.{ .int = user_id })});
        _ = try d.Exec();
    }

    /// Consume the specific verification token row and mark the user verified
    /// in one transaction. Returns false when the token row was already
    /// consumed by a concurrent request (or the user no longer exists).
    pub fn verifyEmailAndConsume(self: *UserStore, user_id: i64, token_id: i64, now: i64) !bool {
        var tx = try zent.codegen.beginTx(schema.infos, self.client);
        defer tx.deinit();
        {
            const tpreds = tx.client.email_verification.predicates;
            var d = tx.client.email_verification.Delete();
            defer d.deinit();
            _ = try d.Where(.{ tpreds.idEQ(.{ .int = token_id }), tpreds.user_idEQ(.{ .int = user_id }) });
            if ((try d.Exec()) == 0) return false;
        }
        {
            const tpreds = tx.client.email_verification.predicates;
            var d = tx.client.email_verification.Delete();
            defer d.deinit();
            _ = try d.Where(.{tpreds.user_idEQ(.{ .int = user_id })});
            _ = try d.Exec();
        }
        {
            const upreds = tx.client.user.predicates;
            var upd = tx.client.user.Update();
            defer upd.deinit();
            _ = try upd.setFieldValue("verified", true);
            _ = try upd.setFieldValue("updated_at", now);
            _ = try upd.Where(.{upreds.idEQ(.{ .int = user_id })});
            if ((try upd.Save()) == 0) return false;
        }
        try tx.commit();
        return true;
    }

    pub fn deleteExpiredEmailVerifications(self: *UserStore, user_id: i64, now: i64, max_age: i64) !void {
        const preds = self.client.email_verification.predicates;
        const cutoff = now - max_age;
        var d = self.client.email_verification.Delete();
        defer d.deinit();
        _ = try d.Where(.{preds.user_idEQ(.{ .int = user_id })});
        _ = try d.Where(.{preds.created_atLT(.{ .int = cutoff })});
        _ = try d.Exec();
    }

    /// Password change made atomic: hash update + clearing all of the user's
    /// password tokens commit in one transaction, removing the window where
    /// "password changed, tokens not cleared" lets an old reset link replay.
    /// Zero rows match for a missing user -> rollback + UserNotFound.
    pub fn resetPasswordAtomic(self: *UserStore, id: i64, password_hash: []const u8, now: i64) !void {
        var tx = try zent.codegen.beginTx(schema.infos, self.client);
        defer tx.deinit();
        {
            const upreds = tx.client.user.predicates;
            var upd = tx.client.user.Update();
            defer upd.deinit();
            _ = try upd.set("password", .{ .string = password_hash });
            _ = try upd.setFieldValue("updated_at", now);
            _ = try upd.Where(.{upreds.idEQ(.{ .int = id })});
            if ((try upd.Save()) == 0) return error.UserNotFound; // defer -> ROLLBACK
        }
        {
            const tpreds = tx.client.password_token.predicates;
            var d = tx.client.password_token.Delete();
            defer d.deinit();
            _ = try d.Where(.{tpreds.user_idEQ(.{ .int = id })});
            _ = try d.Exec();
        }
        try tx.commit();
    }

    /// Global sweep (cron): remove every expired password-reset token.
    pub fn purgeExpiredPasswordTokens(self: *UserStore, now: i64, max_age: i64) !usize {
        const preds = self.client.password_token.predicates;
        const cutoff = now - max_age;
        var d = self.client.password_token.Delete();
        defer d.deinit();
        _ = try d.Where(.{preds.created_atLT(.{ .int = cutoff })});
        return try d.Exec();
    }

    /// Global sweep (cron): remove every expired email-verification token.
    pub fn purgeExpiredEmailVerifications(self: *UserStore, now: i64, max_age: i64) !usize {
        const preds = self.client.email_verification.predicates;
        const cutoff = now - max_age;
        var d = self.client.email_verification.Delete();
        defer d.deinit();
        _ = try d.Where(.{preds.created_atLT(.{ .int = cutoff })});
        return try d.Exec();
    }
    // ── Failed-login lockout (shared across instances) ───────

    pub fn getLoginAttempt(self: *UserStore, key: []const u8) !?LoginAttemptRow {
        const preds = self.client.login_attempt.predicates;
        var e = (try crud.first(self.client.login_attempt, .{preds.lock_keyEQ(.{ .string = key })})) orelse return null;
        defer zent.codegen.deinitEntity(infos, LoginAttemptInfo, &e, self.allocator);
        return .{
            .lock_key = try self.allocator.dupe(u8, e.lock_key),
            .failures = e.failures,
            .window_start = e.window_start,
            .locked_until = e.locked_until,
        };
    }

    /// Record one failed attempt atomically (read-modify-write in a
    /// transaction) and lock the key once it crosses the threshold within the
    /// rolling window. Shared storage makes the counter global, not per node.
    pub fn recordLoginFailure(
        self: *UserStore,
        key: []const u8,
        now: i64,
        window_seconds: i64,
        max_failures: u32,
        lockout_seconds: i64,
    ) !void {
        var tx = try zent.codegen.beginTx(schema.infos, self.client);
        defer tx.deinit();
        const preds = tx.client.login_attempt.predicates;
        const key_q = preds.lock_keyEQ(.{ .string = key });
        var existing = try crud.first(tx.client.login_attempt, .{key_q});
        if (existing) |*e| {
            defer zent.codegen.deinitEntity(infos, LoginAttemptInfo, e, self.allocator);
            var failures: i64 = e.failures;
            var window_start: i64 = e.window_start;
            var locked_until: i64 = e.locked_until;
            if (locked_until > now) {
                try tx.commit();
                return; // already locked; keep the cooldown
            }
            if (now - window_start > window_seconds) {
                failures = 1;
                window_start = now;
                locked_until = 0;
            } else {
                failures += 1;
                if (failures >= @as(i64, max_failures)) locked_until = now + lockout_seconds;
            }
            var u = tx.client.login_attempt.Update();
            defer u.deinit();
            _ = try u.setFieldValue("failures", failures);
            _ = try u.setFieldValue("window_start", window_start);
            _ = try u.setFieldValue("locked_until", locked_until);
            _ = try u.setFieldValue("updated_at", now);
            _ = try u.Where(.{key_q});
            _ = try u.Save();
        } else {
            var b = try tx.client.login_attempt.Create();
            defer b.deinit();
            _ = try b.setFieldValue("lock_key", key);
            _ = try b.setFieldValue("failures", 1);
            _ = try b.setFieldValue("window_start", now);
            _ = try b.setFieldValue("locked_until", if (max_failures <= 1) now + lockout_seconds else 0);
            _ = try b.setFieldValue("created_at", now);
            _ = try b.setFieldValue("updated_at", now);
            var row = try b.Save();
            defer zent.codegen.deinitEntity(infos, LoginAttemptInfo, &row, self.allocator);
        }
        try tx.commit();
    }

    pub fn clearLoginFailure(self: *UserStore, key: []const u8) !void {
        const preds = self.client.login_attempt.predicates;
        var d = self.client.login_attempt.Delete();
        defer d.deinit();
        _ = try d.Where(.{preds.lock_keyEQ(.{ .string = key })});
        _ = try d.Exec();
    }

    /// Global sweep (cron): drop lockout rows untouched for the given age.
    pub fn purgeStaleLoginAttempts(self: *UserStore, now: i64, max_age: i64) !usize {
        const preds = self.client.login_attempt.predicates;
        var d = self.client.login_attempt.Delete();
        defer d.deinit();
        _ = try d.Where(.{preds.updated_atLT(.{ .int = now - max_age })});
        return try d.Exec();
    }

    /// Total user count (dashboard stats).
    pub fn countAll(self: *UserStore) !i64 {
        return @intCast(try crud.count(self.client.user, .{}));
    }

    /// Users registered in [start, end) — dashboard daily trend buckets.
    pub fn countRegisteredBetween(self: *UserStore, start: i64, end: i64) !i64 {
        const preds = self.client.user.predicates;
        return @intCast(try crud.count(self.client.user, .{
            preds.created_atGTE(.{ .int = start }),
            preds.created_atLT(.{ .int = end }),
        }));
    }

    /// Atomically update password hash and bump token_version so a committed
    /// password change always invalidates previously issued JWTs.
    pub fn setPasswordAndBumpVersion(self: *UserStore, id: i64, password_hash: []const u8, now: i64) !bool {
        var tx = try zent.codegen.beginTx(schema.infos, self.client);
        defer tx.deinit();
        {
            const upreds = tx.client.user.predicates;
            var upd = tx.client.user.Update();
            defer upd.deinit();
            try upd.setFields(.{ .password = password_hash, .updated_at = now });
            _ = try upd.Where(.{upreds.idEQ(.{ .int = id })});
            if ((try upd.Save()) == 0) return false;
        }
        {
            const upreds = tx.client.user.predicates;
            var upd = tx.client.user.Update();
            defer upd.deinit();
            _ = try upd.setExprArgs("token_version", "token_version + ?", &.{.{ .int = 1 }});
            _ = try upd.setFieldValue("updated_at", now);
            _ = try upd.Where(.{upreds.idEQ(.{ .int = id })});
            if ((try upd.Save()) == 0) return false;
        }
        try tx.commit();
        if (self.cache) |c| {
            var kbuf: [32]u8 = undefined;
            _ = c.remove(tokenVersionCacheKey(&kbuf, id));
        }
        return true;
    }

    /// 递增凭证版本(改密/踢下线),使之前签发的 JWT 全部失效。
    /// 单条 UPDATE:`SET token_version = token_version + 1`(原子,无读-改-写竞态)。
    pub fn bumpTokenVersion(self: *UserStore, id: i64, now: i64) !void {
        const preds = self.client.user.predicates;
        var upd = self.client.user.Update();
        defer upd.deinit();
        _ = try upd.setExprArgs("token_version", "token_version + ?", &.{.{ .int = 1 }});
        _ = try upd.setFieldValue("updated_at", now);
        _ = try upd.Where(.{preds.idEQ(.{ .int = id })});
        const n = try upd.Save();
        if (n == 0) return error.UserNotFound;
        if (self.cache) |c| {
            var kbuf: [32]u8 = undefined;
            _ = c.remove(tokenVersionCacheKey(&kbuf, id));
        }
    }

    /// 列投影:只取 token_version,供 JWT 守卫逐请求校验(不读 password 哈希全行)。
    /// 挂载 CacheService 时优先走内存 LRU 缓存,bumpTokenVersion 时主动失效。
    pub fn getTokenVersion(self: *UserStore, id: i64) !?i64 {
        var kbuf: [32]u8 = undefined;
        const cache_key = tokenVersionCacheKey(&kbuf, id);
        if (self.cache) |c| {
            if (c.getCopy(self.allocator, cache_key)) |raw| {
                defer self.allocator.free(raw);
                if (std.fmt.parseInt(i64, raw, 10)) |v| {
                    return v;
                } else |_| {
                    _ = c.remove(cache_key);
                }
            }
        }
        var q = self.client.user.Query();
        defer q.deinit();
        const preds = self.client.user.predicates;
        _ = try q.Where(.{preds.idEQ(.{ .int = id })});
        _ = q.Select(&.{"token_version"});
        var entity = (try q.First()) orelse return null;
        defer zent.codegen.deinitEntity(infos, UserInfo, &entity, self.allocator);
        if (self.cache) |c| {
            var vbuf: [32]u8 = undefined;
            if (std.fmt.bufPrint(&vbuf, "{d}", .{entity.token_version})) |val| {
                c.set(cache_key, val) catch {};
            } else |_| {}
        }
        return entity.token_version;
    }
};
