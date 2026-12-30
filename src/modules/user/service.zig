//! Service layer for the user domain — validation, password hashing,
//! JWT issue, password-reset token lifecycle. No HTTP/SQL leakage.

const std = @import("std");
const zmodu = @import("zmodu");
const persist = @import("persistence.zig");
const event_svc_mod = @import("../eventstore/service.zig");
const command_bus_mod = @import("../eventstore/service_command.zig");
const password_hash = @import("../../services/password_hash.zig");

pub const UserRow = persist.UserRow;
/// Public persistence handles/aliases re-exported for module tests and the
/// composition root without exposing `persistence.zig` as a public surface.
pub const UserStore = persist.UserStore;
pub const infos = persist.infos;

pub const CreateError = error{
    InvalidName,
    InvalidEmail,
    /// Retained for backward compatibility; new code returns the specific
    /// policy errors below.
    InvalidPassword,
    PasswordTooShort,
    PasswordTooLong,
    PasswordTooCommon,
    PasswordContainsIdentity,
    EmailTaken,
    Unexpected,
};

pub const LoginError = error{
    InvalidCredentials,
    /// Too many consecutive failures: the account (or the attempted email)
    /// is temporarily locked out.
    AccountLocked,
    /// Server-side failure (e.g. a stored password hash that cannot be
    /// decoded); the API maps it to 500 instead of "wrong password".
    Unexpected,
};

pub const ResetTokenError = error{
    InvalidToken,
    TokenExpired,
    /// The account is federated (no local password); reset is refused.
    FederatedAccount,
    InvalidPassword,
    PasswordTooShort,
    PasswordTooLong,
    PasswordTooCommon,
    PasswordContainsIdentity,
    Unexpected,
};

pub const VerificationError = error{
    InvalidToken,
    TokenExpired,
    Unexpected,
};

pub const ChangePasswordError = error{
    InvalidCredentials,
    InvalidPassword,
    PasswordTooShort,
    PasswordTooLong,
    PasswordTooCommon,
    PasswordContainsIdentity,
    TokenInvalidationFailed,
    Unexpected,
};

/// Outcome of writing a password: policy violations plus storage failures.
pub const SetPasswordError = error{
    InvalidPassword,
    PasswordTooShort,
    PasswordTooLong,
    PasswordTooCommon,
    PasswordContainsIdentity,
    UserNotFound,
    Unexpected,
};

/// Raw reset token plus the owning user id (for the reset link).
pub const PasswordResetInfo = struct {
    user_id: i64,
    raw: []const u8,
};

/// Raw email-verification token plus the owning user id (for the link).
pub const VerificationInfo = struct {
    user_id: i64,
    raw: []const u8,
};

/// Request metadata recorded on a newly-created Session row.
pub const SessionContext = struct {
    device_id: []const u8 = "",
    ip: []const u8 = "",
    user_agent: []const u8 = "",
};

/// A signed-in identity: user row plus a fresh JWT.
///
/// Always release through `UserService.freeSession`: the row is produced by the
/// store allocator and the token by the security-module allocator, so each must
/// go back to its producer (a request-arena free is a silent no-op / leak).
pub const Session = struct {
    row: UserRow,
    token: []const u8,
    /// Id of the persisted IAM session row, when session recording is bound
    /// and the insert succeeded. Zero when no session row was created.
    session_id: i64 = 0,
};

// ── Password policy ──────────────────────────────────────────────

/// Distinct reasons a chosen password fails the shared policy. All entry
/// points (register / change-password / reset-password) map these to the same
/// user-facing 400 messages so the rules never drift apart.
pub const PasswordPolicyError = error{
    PasswordTooShort,
    PasswordTooLong,
    PasswordTooCommon,
    PasswordContainsIdentity,
};

/// Tunable password policy. Defaults are defined here (env-var wiring is a
/// follow-up that would touch config.zig).
///
/// The single shared validate entry point is called from register and
/// setPassword; the latter is the choke point for change-password,
/// reset-password and the zasdoor-admin bootstrap path.
pub const PasswordPolicy = struct {
    /// Minimum length in bytes (default 10).
    min_length: usize = 10,
    /// Maximum length in bytes (default 128) to bound hashing cost.
    max_length: usize = 128,
    /// Identity fragments shorter than this are ignored so one-letter email
    /// local-parts (e.g. "t@example.com") do not reject every password.
    min_identity_length: usize = 3,

    pub fn validate(self: PasswordPolicy, password: []const u8, email: []const u8, name: []const u8) PasswordPolicyError!void {
        if (password.len < self.min_length) return error.PasswordTooShort;
        if (password.len > self.max_length) return error.PasswordTooLong;
        if (isCommonPassword(password)) return error.PasswordTooCommon;
        if (self.containsIdentity(password, email, name)) return error.PasswordContainsIdentity;
    }

    fn containsIdentity(self: PasswordPolicy, password: []const u8, email: []const u8, name: []const u8) bool {
        const at = std.mem.indexOfScalar(u8, email, '@') orelse email.len;
        const local = email[0..at];
        if (local.len >= self.min_identity_length and containsIgnoreCase(password, local)) return true;
        const trimmed = std.mem.trim(u8, name, " \t");
        if (trimmed.len >= self.min_identity_length and containsIgnoreCase(password, trimmed)) return true;
        return false;
    }
};

/// Case-insensitive substring test (std.ascii only provides eqlIgnoreCase).
fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0 or needle.len > haystack.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
    }
    return false;
}

/// Built-in denylist of very common passwords (exact, case-insensitive
/// match). Intentionally small and compiled in; a credential-stuffing defense
/// only needs to stop the top-of-the-list guesses before the length bound and
/// lockout take over.
const common_passwords = [_][]const u8{
    "123456",      "password",     "12345678",    "qwerty",       "123456789",
    "12345",       "1234",         "111111",      "1234567",      "dragon",
    "123123",      "baseball",     "abc123",      "football",     "monkey",
    "letmein",     "696969",       "shadow",      "master",       "666666",
    "qwertyuiop",  "123321",       "mustang",     "1234567890",   "michael",
    "654321",      "superman",     "1qaz2wsx",    "7777777",      "121212",
    "000000",      "qazwsx",       "123qwe",      "killer",       "trustno1",
    "jordan",      "jennifer",     "zxcvbnm",     "asdfgh",       "hunter",
    "buster",      "soccer",       "harley",      "batman",       "andrew",
    "tigger",      "sunshine",     "iloveyou",    "welcome",      "admin",
    "qwerty12345", "1qaz2wsx3edc", "q1w2e3r4t5",  "letmein123",   "iloveyou123",
    "password12",  "123456789a",   "password123", "password1234", "p@ssw0rd",
    "passw0rd",    "admin123",     "root123",     "changeme",     "secret123",
};

fn isCommonPassword(password: []const u8) bool {
    for (common_passwords) |weak| {
        if (std.ascii.eqlIgnoreCase(password, weak)) return true;
    }
    return false;
}

// ── Account lockout ──────────────────────────────────────────────

/// Tunables for the in-process login lockout: lock after max_failures
/// attempts within window_seconds, for lockout_seconds.
pub const LockoutConfig = struct {
    max_failures: u32 = 5,
    window_seconds: i64 = 15 * 60,
    lockout_seconds: i64 = 15 * 60,
};

/// One account's failed-login state.
const LockoutEntry = struct {
    failures: u32,
    window_start: i64,
    locked_until: i64,
};

/// Per-process, in-memory failed-login tracker keyed by normalized email.
///
/// NOTE: this lockout is per-process (single-instance). A multi-instance
/// deployment would need shared storage (Redis/DB) so counters and cooldowns
/// stay consistent across nodes; that is deliberately out of scope here.
pub const LoginLockout = struct {
    config: LockoutConfig = .{},
    mutex: std.Io.Mutex = std.Io.Mutex.init,
    entries: std.StringHashMapUnmanaged(LockoutEntry) = .empty,
    allocator: ?std.mem.Allocator = null,

    /// True when the key is inside its cooldown at now. Expired entries are
    /// dropped so the failure window restarts cleanly.
    pub fn isLocked(self: *LoginLockout, io: std.Io, key: []const u8, now: i64) bool {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const entry = self.entries.getPtr(key) orelse return false;
        if (entry.locked_until == 0) return false;
        if (now >= entry.locked_until) {
            self.removeEntryLocked(key);
            return false;
        }
        return true;
    }

    /// Record one failed attempt, locking the key once it crosses the
    /// threshold within the rolling window.
    pub fn recordFailure(self: *LoginLockout, io: std.Io, key: []const u8, now: i64) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const allocator = self.allocator orelse return;

        if (self.entries.getPtr(key)) |entry| {
            if (entry.locked_until > now) return; // already locked
            if (now - entry.window_start > self.config.window_seconds) {
                entry.failures = 1;
                entry.window_start = now;
                entry.locked_until = 0;
                return;
            }
            entry.failures += 1;
            if (entry.failures >= self.config.max_failures) {
                entry.locked_until = now + self.config.lockout_seconds;
            }
            return;
        }

        const key_copy = allocator.dupe(u8, key) catch return;
        self.entries.put(allocator, key_copy, .{
            .failures = 1,
            .window_start = now,
            .locked_until = if (self.config.max_failures <= 1) now + self.config.lockout_seconds else 0,
        }) catch {
            allocator.free(key_copy);
        };
    }

    /// Clear failure state after a successful login.
    pub fn clear(self: *LoginLockout, io: std.Io, key: []const u8) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.removeEntryLocked(key);
    }

    /// Caller must hold the mutex.
    fn removeEntryLocked(self: *LoginLockout, key: []const u8) void {
        const allocator = self.allocator orelse return;
        if (self.entries.fetchRemove(key)) |kv| allocator.free(kv.key);
    }

    /// Free every tracked key (tests / process teardown).
    pub fn reset(self: *LoginLockout, io: std.Io) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const allocator = self.allocator orelse return;
        var it = self.entries.iterator();
        while (it.next()) |kv| allocator.free(kv.key_ptr.*);
        self.entries.deinit(allocator);
        self.entries = .empty;
    }
};

/// Process-wide lockout store. The page allocator is used so the map lives as
/// long as the process (it is intentionally never torn down in production);
/// tests reset it explicitly with resetLoginLockout.
pub var login_lockout: LoginLockout = .{ .allocator = std.heap.page_allocator };

/// Clear the process-wide lockout store (used by tests).
pub fn resetLoginLockout(io: std.Io) void {
    login_lockout.reset(io);
}

/// Type-erased IAM session hooks so the user module does not import the IAM
/// service (which would create a module dependency cycle: iam -> user).
pub const IamSessionHooks = struct {
    ctx: *anyopaque,
    create: *const fn (ctx: *anyopaque, tenant_id: i64, user_id: i64, client_id: i64, device_id: []const u8, ip: []const u8, user_agent: []const u8, auth_method: []const u8, ttl_seconds: i64) anyerror!i64,
    revoke: *const fn (ctx: *anyopaque, session_id: i64) anyerror!void,
};

pub const UserService = struct {
    store: *persist.UserStore,
    sec: *zmodu.security.AppSecurity,
    io: std.Io,
    password_token_expiration_seconds: i64,
    verification_token_expiration_seconds: i64,
    /// Password policy enforced on register and every password write.
    policy: PasswordPolicy = .{},
    /// Failed-login lockout thresholds (persisted per email; shared storage).
    lockout_config: LockoutConfig = .{},
    /// Optional IAM hooks used to persist real Session rows on successful
    /// authentication. Kept optional so unit tests and legacy `init` callers
    /// keep working without constructing an IamService.
    iam_hooks: ?IamSessionHooks = null,
    /// Request metadata recorded on created sessions. Populated by the HTTP
    /// layer via `setSessionContext`; empty values are allowed (e.g. unit tests).
    session_context: SessionContext = .{},
    /// Optional event store: domain writes are also appended as immutable
    /// facts so projections can build independent query models.
    event_svc: ?*event_svc_mod.EventService = null,
    /// Use Argon2id (PHC) for new password hashes. Legacy PBKDF2 hashes remain
    /// verifiable either way; opt in at startup after capacity planning.
    argon2id: bool = false,

    pub fn init(
        store: *persist.UserStore,
        sec: *zmodu.security.AppSecurity,
        io: std.Io,
        password_token_expiration_seconds: i64,
        verification_token_expiration_seconds: i64,
    ) UserService {
        return .{
            .store = store,
            .sec = sec,
            .io = io,
            .password_token_expiration_seconds = password_token_expiration_seconds,
            .verification_token_expiration_seconds = verification_token_expiration_seconds,
        };
    }

    /// Bind the IAM service used to persist Session rows. Called once at
    /// startup; every later successful authentication records a session.
    /// Hash a user password with the configured algorithm.
    fn hashUserPassword(self: *UserService, password: []const u8) ![]const u8 {
        if (self.argon2id) {
            return password_hash.hash(self.storeAllocator(), self.io, password, .{}) catch return error.Unexpected;
        }
        return self.sec.module.hashPassword(password) catch return error.Unexpected;
    }

    /// Verify a user password: Argon2id PHC strings are checked natively, while
    /// legacy $pbkdf2$ records go through SecurityModule (same error mapping).
    pub fn verifyUserPassword(self: *UserService, password: []const u8, stored: []const u8) error{ MalformedStoredHash, OutOfMemory, Unexpected }!bool {
        if (std.mem.startsWith(u8, stored, "$argon2id$")) {
            return password_hash.verify(self.storeAllocator(), self.io, password, stored) catch |err| switch (err) {
                error.MalformedStoredHash, error.UnsupportedAlgorithm => return error.Unexpected,
                error.OutOfMemory, error.EntropyUnavailable, error.Unexpected => return error.Unexpected,
            };
        }
        return self.sec.module.verifyPassword(password, stored) catch |err| switch (err) {
            error.MalformedStoredHash => return error.Unexpected,
            error.OutOfMemory => return error.Unexpected,
        };
    }

    fn storeAllocator(self: *UserService) std.mem.Allocator {
        return self.store.allocator;
    }

    /// Bind the event store used to record domain facts. Called once at startup.
    pub fn bindEventService(self: *UserService, svc: *event_svc_mod.EventService) void {
        self.event_svc = svc;
    }

    /// Best-effort domain event append; a store fault never fails the write.
    fn emit(self: *UserService, tenant_id: i64, aggregate_id: i64, event_type: []const u8, payload: []const u8, actor_id: i64) void {
        if (self.event_svc) |svc| {
            var buf: [64]u8 = undefined;
            const id = std.fmt.bufPrint(&buf, "{d}", .{aggregate_id}) catch return;
            var bus = command_bus_mod.CommandBus{};
            _ = bus.dispatch(svc, tenant_id, "user", id, event_type, payload, actor_id) catch {
                std.log.warn("[user] event dispatch failed ({s}) for user {d}", .{ event_type, aggregate_id });
            };
        }
    }

    pub fn bindIamService(self: *UserService, iam_svc: anytype) void {
        const Ptr = @TypeOf(iam_svc);
        const Impl = struct {
            fn create(raw: *anyopaque, tenant_id: i64, user_id: i64, client_id: i64, device_id: []const u8, ip: []const u8, user_agent: []const u8, auth_method: []const u8, ttl_seconds: i64) anyerror!i64 {
                const p: Ptr = @ptrCast(@alignCast(raw));
                return p.createSession(tenant_id, user_id, client_id, device_id, ip, user_agent, auth_method, ttl_seconds);
            }
            fn revoke(raw: *anyopaque, session_id: i64) anyerror!void {
                const p: Ptr = @ptrCast(@alignCast(raw));
                return p.revokeSession(session_id);
            }
        };
        self.iam_hooks = .{
            .ctx = @ptrCast(iam_svc),
            .create = Impl.create,
            .revoke = Impl.revoke,
        };
    }

    /// Set device/ip/user-agent metadata for sessions created from the current
    /// request. The HTTP layer calls this before login/register.
    pub fn setSessionContext(self: *UserService, ctx: SessionContext) void {
        self.session_context = ctx;
    }

    /// Best-effort creation of a real IAM Session row after a successful
    /// password authentication. Returns 0 when IAM is not bound or the insert
    /// fails (auth must not break because of session bookkeeping).
    pub fn recordSession(self: *UserService, user_id: i64, tenant_id: i64, auth_method: []const u8) i64 {
        const hooks = self.iam_hooks orelse return 0;
        const meta = self.session_context;
        const id = hooks.create(
            hooks.ctx,
            tenant_id,
            user_id,
            0,
            meta.device_id,
            meta.ip,
            meta.user_agent,
            auth_method,
            self.password_token_expiration_seconds,
        ) catch |err| {
            std.log.warn("[user] session record failed for user {d}: {s}", .{ user_id, @errorName(err) });
            return 0;
        };
        return id;
    }

    fn normalizeEmail(allocator: std.mem.Allocator, email: []const u8) ![]const u8 {
        return std.ascii.allocLowerString(allocator, email);
    }

    fn validateEmail(email: []const u8) bool {
        if (email.len == 0) return false;
        return std.mem.indexOfScalar(u8, email, '@') != null;
    }

    /// Register a new user. The password must satisfy the shared
    /// PasswordPolicy. On success a session JWT is issued (roles derived from
    /// the admin flag).
    pub fn register(
        self: *UserService,
        allocator: std.mem.Allocator,
        name: []const u8,
        email: []const u8,
        password: []const u8,
        admin: bool,
        tenant_id: i64,
    ) CreateError!Session {
        const trimmed_name = std.mem.trim(u8, name, " \t");
        if (trimmed_name.len == 0) return error.InvalidName;
        if (!validateEmail(email)) return error.InvalidEmail;
        try self.policy.validate(password, email, trimmed_name);

        const norm_email = normalizeEmail(allocator, email) catch return error.InvalidEmail;
        defer allocator.free(norm_email);

        // A DB error must not be folded into 409 "email taken" (a store fault
        // would look like a conflict).
        const existing_opt = self.store.getUserByEmail(norm_email) catch return error.Unexpected;
        if (existing_opt) |existing| {
            existing.free(self.store.allocator);
            return error.EmailTaken;
        }

        const hash = self.hashUserPassword(password) catch return error.InvalidPassword;
        defer self.sec.module.allocator.free(hash);

        const now = zmodu.time.wallClockSeconds(self.io);
        // A prior `getUserByEmail` guard makes a create failure most likely
        // a unique-constraint race; re-check before blaming the DB.
        const user_id = self.store.createUser(trimmed_name, norm_email, hash, false, admin, tenant_id, now) catch {
            const raced_opt = self.store.getUserByEmail(norm_email) catch return error.Unexpected;
            if (raced_opt) |existing| {
                existing.free(self.store.allocator);
                return error.EmailTaken;
            }
            return error.Unexpected;
        };

        self.emit(tenant_id, user_id, "user.registered", "{\"source\":\"password\"}", 0);
        return self.issueSession(allocator, norm_email, admin, tenant_id) catch return error.Unexpected;
    }

    /// Authenticate email+password. Returns null on wrong credentials and
    /// error.AccountLocked while the per-process lockout is active.
    pub fn login(self: *UserService, allocator: std.mem.Allocator, email: []const u8, password: []const u8) LoginError!?Session {
        return self.loginAt(allocator, email, password, zmodu.time.wallClockSeconds(self.io));
    }

    /// login with an injected clock: keeps the lockout window/cooldown logic
    /// deterministically testable without sleeping.
    pub fn loginAt(self: *UserService, allocator: std.mem.Allocator, email: []const u8, password: []const u8, now: i64) LoginError!?Session {
        const norm_email = normalizeEmail(allocator, email) catch return error.InvalidCredentials;
        defer allocator.free(norm_email);

        // Check the lockout before touching the DB and regardless of whether
        // the account exists, so unknown and known emails behave identically
        // (the lockout must not become a user-enumeration oracle).
        if (self.lockoutLocked(norm_email, now)) return error.AccountLocked;

        const row_opt = self.store.getUserByEmail(norm_email) catch {
            self.lockoutRecord(norm_email, now);
            return error.InvalidCredentials;
        };
        const row = row_opt orelse {
            self.lockoutRecord(norm_email, now);
            return null;
        };
        var row_handed_off = false;
        defer if (!row_handed_off) row.free(self.store.allocator);

        const hash_opt = self.store.getPasswordHashById(row.id) catch {
            self.lockoutRecord(norm_email, now);
            return error.InvalidCredentials;
        };
        const hash = hash_opt orelse {
            self.lockoutRecord(norm_email, now);
            return null;
        };
        // The hash is duped by the store's allocator, not the request arena.
        defer self.store.allocator.free(hash);

        // zmodu v0.33.4+ returns `PasswordError!bool`: a stored hash we
        // cannot decode (or an allocation failure while decoding it) is a
        // server-side fault, not a wrong password. Surface it as 500 so the
        // failed-login counter is not fed a lie.
        const password_ok = self.verifyUserPassword(password, hash) catch |err| switch (err) {
            error.MalformedStoredHash => {
                std.log.err("[user] unusable stored password hash for user id {d}", .{row.id});
                return error.Unexpected;
            },
            error.OutOfMemory => return error.Unexpected,
            error.Unexpected => return error.Unexpected,
        };
        if (!password_ok) {
            self.lockoutRecord(norm_email, now);
            return null;
        }
        self.lockoutClear(norm_email);
        row_handed_off = true;
        return self.issueSessionRow(allocator, row, row.admin, row.tenant_id) catch return error.InvalidCredentials;
    }

    pub fn issueSession(self: *UserService, allocator: std.mem.Allocator, email: []const u8, admin: bool, tenant_id: i64) !Session {
        const row_opt = try self.store.getUserByEmail(email);
        const row = row_opt orelse return error.InvalidCredentials;
        return self.issueSessionRow(allocator, row, admin, tenant_id);
    }

    /// Takes ownership of `row` (allocated with the store allocator): frees it
    /// on error and transfers it into the returned `Session` on success.
    fn issueSessionRow(self: *UserService, allocator: std.mem.Allocator, row: UserRow, admin: bool, tenant_id: i64) !Session {
        errdefer row.free(self.store.allocator);

        const id_str = try std.fmt.allocPrint(allocator, "{d}", .{row.id});
        defer allocator.free(id_str);
        const tenant_str = try std.fmt.allocPrint(allocator, "{d}", .{tenant_id});
        defer allocator.free(tenant_str);

        const roles = if (admin) &[_][]const u8{"admin"} else &[_][]const u8{"user"};
        const token = try self.sec.module.generateTokenWithTenantAndVersion(id_str, roles, tenant_str, row.token_version);
        // Best-effort: a successful password authentication always leaves a
        // durable Session row when IAM is bound; bookkeeping failures never
        // turn a valid login into an error.
        const session_id = self.recordSession(row.id, tenant_id, "password");
        return .{ .row = row, .token = token, .session_id = session_id };
    }

    /// True when the key is inside its cooldown. Persisted state is shared
    /// across instances; a store error fails open (availability) with a log.
    fn lockoutLocked(self: *UserService, key: []const u8, now: i64) bool {
        const row = self.store.getLoginAttempt(key) catch |err| {
            std.log.err("[user] lockout read failed, failing open: {s}", .{@errorName(err)});
            return false;
        };
        const r = row orelse return false;
        defer self.store.allocator.free(r.lock_key);
        if (r.locked_until == 0 or now >= r.locked_until) return false;
        return true;
    }

    fn lockoutRecord(self: *UserService, key: []const u8, now: i64) void {
        self.store.recordLoginFailure(key, now, self.lockout_config.window_seconds, self.lockout_config.max_failures, self.lockout_config.lockout_seconds) catch |err| {
            std.log.err("[user] lockout record failed, failing open: {s}", .{@errorName(err)});
        };
    }

    fn lockoutClear(self: *UserService, key: []const u8) void {
        self.store.clearLoginFailure(key) catch |err| {
            std.log.warn("[user] lockout clear failed: {s}", .{@errorName(err)});
        };
    }

    /// Contact fields for the OIDC phone / address scopes. Values are kept
    /// JSON-safe (no quote/backslash/control bytes) so they can be embedded in
    /// ID-token claims without escaping surprises.
    pub const ContactError = error{ InvalidPhone, InvalidAddress, UserNotFound, Unexpected };

    pub fn updateContact(self: *UserService, id: i64, phone: []const u8, address: []const u8) ContactError!void {
        if (phone.len > 32) return error.InvalidPhone;
        for (phone) |c| {
            if (c == '"' or c == '\\' or c < 0x20) return error.InvalidPhone;
        }
        if (address.len > 256) return error.InvalidAddress;
        for (address) |c| {
            if (c == '"' or c == '\\' or c < 0x20) return error.InvalidAddress;
        }
        const row_opt = self.store.getUserById(id) catch return error.Unexpected;
        const row = row_opt orelse return error.UserNotFound;
        defer row.free(self.store.allocator);
        self.store.updateContact(id, phone, address, zmodu.time.wallClockSeconds(self.io)) catch return error.Unexpected;
        const payload = std.fmt.allocPrint(self.store.allocator, "{{\"phone\":\"{s}\",\"address\":\"{s}\"}}", .{ phone, address }) catch return;
        defer self.store.allocator.free(payload);
        self.emit(row.tenant_id, id, "user.contact.updated", payload, 0);
    }

    /// Free a session, returning each allocation to its producer (see Session).
    pub fn freeSession(self: *UserService, s: Session) void {
        self.sec.module.allocator.free(s.token);
        s.row.free(self.store.allocator);
    }

    /// Revoke any persisted IAM session row created for `s` and free `s`.
    /// Used when a first-factor login is aborted (e.g. MFA required or failed).
    pub fn discardSession(self: *UserService, s: Session) void {
        if (s.session_id > 0) {
            if (self.iam_hooks) |hooks| {
                hooks.revoke(hooks.ctx, s.session_id) catch |err| {
                    std.log.warn("[user] failed to revoke aborted session {d}: {s}", .{ s.session_id, @errorName(err) });
                };
            }
        }
        self.freeSession(s);
    }

    /// Issue a session for an already-authenticated user (e.g. after a
    /// successful WebAuthn assertion). Loads the row for admin/tenant claims.
    pub fn issueSessionForUser(self: *UserService, allocator: std.mem.Allocator, id: i64) !Session {
        const row_opt = try self.store.getUserById(id);
        const row = row_opt orelse return error.InvalidCredentials;
        return self.issueSessionRow(allocator, row, row.admin, row.tenant_id);
    }

    pub fn getUserById(self: *UserService, id: i64) !?UserRow {
        return try self.store.getUserById(id);
    }

    pub fn getUserByEmail(self: *UserService, allocator: std.mem.Allocator, email: []const u8) !?UserRow {
        const norm = normalizeEmail(allocator, email) catch return null;
        defer allocator.free(norm);
        return try self.store.getUserByEmail(norm);
    }

    /// Exact-email lookup scoped to tenant (used by federated login/SAML).
    pub fn findUserIdByEmail(self: *UserService, email: []const u8, tenant_id: i64) !?i64 {
        const row_opt = try self.store.getUserByEmail(email);
        const row = row_opt orelse return null;
        defer row.free(self.store.allocator);
        if (row.tenant_id != tenant_id) return null;
        return row.id;
    }

    /// Create a password-less account for a federated identity. `verified`
    /// mirrors the provider's email verification assertion.
    pub fn createFederatedUser(self: *UserService, name: []const u8, email: []const u8, tenant_id: i64, verified: bool, now: i64) !i64 {
        return self.createFederatedUserWithTokenVersion(name, email, tenant_id, verified, 0, now);
    }

    /// Federated account insert with explicit initial `token_version` (used by
    /// SCIM to persist an initially inactive account atomically in one INSERT).
    pub fn createFederatedUserWithTokenVersion(self: *UserService, name: []const u8, email: []const u8, tenant_id: i64, verified: bool, token_version: i64, now: i64) !i64 {
        return self.store.createUserWithTokenVersion(name, email, persist.FEDERATED_PASSWORD_MARKER, verified, false, tenant_id, token_version, now);
    }

    /// Invalidate every existing JWT for a user by bumping token_version.
    pub fn bumpTokenVersion(self: *UserService, id: i64, now: i64) !void {
        return self.store.bumpTokenVersion(id, now);
    }

    pub fn countAll(self: *UserService) !i64 {
        return self.store.countAll();
    }

    pub fn countRegisteredBetween(self: *UserService, start: i64, end: i64) !i64 {
        return self.store.countRegisteredBetween(start, end);
    }

    pub fn listUsers(self: *UserService, page: usize, page_size: usize, keyword: ?[]const u8, tenant_id: ?i64, sort_col: ?[]const u8, sort_desc: bool) !persist.UserListResult {
        return try self.store.listUsers(page, page_size, keyword, tenant_id, sort_col, sort_desc);
    }

    pub fn freeList(self: *UserService, result: *persist.UserListResult) void {
        self.store.freeList(result);
    }

    pub fn updateProfile(self: *UserService, id: i64, name: []const u8, email: []const u8) !void {
        if (std.mem.trim(u8, name, " \t").len == 0) return error.InvalidName;
        const allocator = self.store.allocator;
        const norm_email = normalizeEmail(allocator, email) catch return error.InvalidEmail;
        defer allocator.free(norm_email);
        if (!validateEmail(norm_email)) return error.InvalidEmail;
        const now = zmodu.time.wallClockSeconds(self.io);
        try self.store.updateProfile(id, name, norm_email, now);
    }

    /// True when another user (not `id`) already holds `email`.
    pub fn emailTakenByOther(self: *UserService, allocator: std.mem.Allocator, id: i64, email: []const u8) !bool {
        const norm = normalizeEmail(allocator, email) catch return false;
        defer allocator.free(norm);
        const row_opt = try self.store.getUserByEmail(norm);
        const row = row_opt orelse return false;
        defer row.free(self.store.allocator);
        return row.id != id;
    }

    pub fn setVerified(self: *UserService, id: i64, verified: bool) !void {
        const now = zmodu.time.wallClockSeconds(self.io);
        try self.store.setVerified(id, verified, now);
    }

    pub fn setAdmin(self: *UserService, id: i64, admin: bool) !void {
        const now = zmodu.time.wallClockSeconds(self.io);
        try self.store.setAdmin(id, admin, now);
    }

    /// Admin update of profile, verified and admin fields in a single write.
    pub fn updateAdminUser(self: *UserService, id: i64, name: ?[]const u8, email: ?[]const u8, verified: ?bool, admin: ?bool) !void {
        var norm_email: ?[]const u8 = null;
        defer if (norm_email) |e| self.store.allocator.free(e);
        if (name) |n| {
            if (std.mem.trim(u8, n, " \t").len == 0) return error.InvalidName;
        }
        if (email) |e| {
            const norm = normalizeEmail(self.store.allocator, e) catch return error.InvalidEmail;
            if (!validateEmail(norm)) {
                self.store.allocator.free(norm);
                return error.InvalidEmail;
            }
            norm_email = norm;
        }
        const now = zmodu.time.wallClockSeconds(self.io);
        try self.store.updateAdminUser(id, name, norm_email, verified, admin, now);
    }

    /// Single write path for passwords (change, reset and the admin CLI
    /// bootstrap). Enforces the shared PasswordPolicy against the stored
    /// name/email before hashing.
    pub fn setPassword(self: *UserService, id: i64, password: []const u8) SetPasswordError!void {
        const row_opt = self.store.getUserById(id) catch return error.Unexpected;
        const row = row_opt orelse return error.UserNotFound;
        defer row.free(self.store.allocator);
        try self.policy.validate(password, row.email, row.name);
        const hash = self.sec.module.hashPassword(password) catch return error.Unexpected;
        defer self.sec.module.allocator.free(hash);
        const now = zmodu.time.wallClockSeconds(self.io);
        self.store.setPasswordHash(id, hash, now) catch return error.Unexpected;
    }

    pub fn deleteUser(self: *UserService, id: i64) !void {
        try self.store.deleteUser(id);
    }

    // ── Password reset tokens ──────────────────────────────────────

    /// Create a reset token for the user and return the raw token (the store
    /// keeps only its hash). Returns null if the user does not exist.
    pub fn createPasswordResetToken(self: *UserService, allocator: std.mem.Allocator, email: []const u8) !?PasswordResetInfo {
        const norm = try normalizeEmail(allocator, email);
        defer allocator.free(norm);
        const row_opt = try self.store.getUserByEmail(norm);
        const row = row_opt orelse return null;
        defer row.free(self.store.allocator);

        // Federated/SSO accounts have no local password; never mint a reset
        // token for them (the request still returns a generic success).
        const stored_opt = try self.store.getPasswordHashById(row.id);
        const stored = stored_opt orelse return null;
        defer self.store.allocator.free(stored);
        if (std.mem.eql(u8, stored, persist.FEDERATED_PASSWORD_MARKER)) return null;

        const raw = try randomToken(allocator, self.io, 32);
        errdefer allocator.free(raw);
        const hash = try self.sec.module.hashPassword(raw);
        defer self.sec.module.allocator.free(hash);
        const now = zmodu.time.wallClockSeconds(self.io);
        // Housekeeping: drop this user's stale tokens before inserting a new
        // one so the table does not grow without bound.
        self.store.deleteExpiredPasswordTokens(row.id, now, self.password_token_expiration_seconds) catch |err| {
            std.log.warn("[user] expired password-token cleanup failed (user {d}): {s}", .{ row.id, @errorName(err) });
        };
        _ = try self.store.createPasswordToken(row.id, hash, now);
        return .{ .user_id = row.id, .raw = raw };
    }

    /// Validate a raw reset token against the user's stored (hashed) token
    /// and its age. Returns the user id on success.
    pub fn validatePasswordResetToken(self: *UserService, user_id: i64, raw_token: []const u8) ResetTokenError!void {
        const tok_opt = self.store.getLatestPasswordToken(user_id) catch return error.Unexpected;
        const tok = tok_opt orelse return error.InvalidToken;
        defer tok.free(self.store.allocator);

        const now = zmodu.time.wallClockSeconds(self.io);
        if (now - tok.created_at > self.password_token_expiration_seconds) {
            // The token is dead — purge it (and any older siblings) now.
            self.store.deleteTokensForUser(user_id) catch |err| {
                std.log.warn("[user] expired token delete failed (user {d}); tokens.cleanup will sweep: {s}", .{ user_id, @errorName(err) });
            };
            return error.TokenExpired;
        }
        const token_ok = self.sec.module.verifyPassword(raw_token, tok.token) catch |err| switch (err) {
            error.MalformedStoredHash => {
                std.log.err("[user] unusable stored password-reset token hash for user id {d}", .{user_id});
                return error.Unexpected;
            },
            error.OutOfMemory => return error.Unexpected,
        };
        if (!token_ok) return error.InvalidToken;
    }

    /// Reset a password after a valid token; clears all their tokens.
    pub fn resetPassword(self: *UserService, user_id: i64, raw_token: []const u8, new_password: []const u8) ResetTokenError!void {
        // Token first so an invalid link never leaks policy details; the shared
        // policy then runs against the stored identity before hashing.
        try self.validatePasswordResetToken(user_id, raw_token);

        const row_opt = self.store.getUserById(user_id) catch return error.Unexpected;
        const row = row_opt orelse return error.InvalidToken;
        defer row.free(self.store.allocator);

        // A federated account must never acquire a local password through the
        // reset flow, even if a token was minted before the account was linked.
        const stored_opt = self.store.getPasswordHashById(user_id) catch return error.Unexpected;
        const stored = stored_opt orelse return error.InvalidToken;
        defer self.store.allocator.free(stored);
        if (std.mem.eql(u8, stored, persist.FEDERATED_PASSWORD_MARKER)) return error.FederatedAccount;

        self.policy.validate(new_password, row.email, row.name) catch |err| switch (err) {
            error.PasswordTooShort => return error.PasswordTooShort,
            error.PasswordTooLong => return error.PasswordTooLong,
            error.PasswordTooCommon => return error.PasswordTooCommon,
            error.PasswordContainsIdentity => return error.PasswordContainsIdentity,
        };

        const hash = self.hashUserPassword(new_password) catch return error.Unexpected;
        defer self.sec.module.allocator.free(hash);
        const now = zmodu.time.wallClockSeconds(self.io);
        // Hash update + token clear commit in one transaction: no window where
        // the old reset link still replays against the new password.
        self.store.resetPasswordAtomic(user_id, hash, now) catch |err| switch (err) {
            error.UserNotFound => return error.InvalidToken,
            else => return error.Unexpected, // DB fault surfaces as 500, not "invalid link"
        };
    }

    // ── Email verification ────────────────────────────────────────

    /// Create a verification token for the user and return the raw token
    /// (only its hash is stored). Returns null if the user does not exist.
    pub fn createEmailVerification(self: *UserService, allocator: std.mem.Allocator, user_id: i64) !?VerificationInfo {
        const row_opt = try self.store.getUserById(user_id);
        const row = row_opt orelse return null;
        defer row.free(self.store.allocator);
        if (row.verified) return null;

        const raw = try randomToken(allocator, self.io, 32);
        errdefer allocator.free(raw);
        const hash = try self.sec.module.hashPassword(raw);
        defer self.sec.module.allocator.free(hash);
        const now = zmodu.time.wallClockSeconds(self.io);
        // Housekeeping: drop this user's stale tokens before inserting a new one.
        self.store.deleteExpiredEmailVerifications(user_id, now, self.verification_token_expiration_seconds) catch |err| {
            std.log.warn("[user] expired verification cleanup failed (user {d}): {s}", .{ user_id, @errorName(err) });
        };
        _ = try self.store.createEmailVerification(user_id, hash, now);
        return .{ .user_id = user_id, .raw = raw };
    }

    /// Validate a raw verification token and mark the user verified.
    pub fn verifyEmail(self: *UserService, user_id: i64, raw_token: []const u8) VerificationError!void {
        const tok_opt = self.store.getLatestEmailVerification(user_id) catch return error.Unexpected;
        const tok = tok_opt orelse return error.InvalidToken;
        defer tok.free(self.store.allocator);

        const now = zmodu.time.wallClockSeconds(self.io);
        if (now - tok.created_at > self.verification_token_expiration_seconds) {
            self.store.deleteEmailVerificationsForUser(user_id) catch |err| {
                std.log.warn("[user] expired verification delete failed (user {d}); tokens.cleanup will sweep: {s}", .{ user_id, @errorName(err) });
            };
            return error.TokenExpired;
        }
        const token_ok = self.sec.module.verifyPassword(raw_token, tok.token) catch |err| switch (err) {
            error.MalformedStoredHash => {
                std.log.err("[user] unusable stored email-verification token hash for user id {d}", .{user_id});
                return error.Unexpected;
            },
            error.OutOfMemory => return error.Unexpected,
        };
        if (!token_ok) return error.InvalidToken;

        const consumed = self.store.verifyEmailAndConsume(user_id, tok.id, now) catch return error.Unexpected;
        if (!consumed) return error.InvalidToken;
    }

    /// Self-service password change: verify the current password, then apply
    /// the shared PasswordPolicy to the new one.
    pub fn changePassword(self: *UserService, id: i64, old_password: []const u8, new_password: []const u8) ChangePasswordError!void {
        if (new_password.len < 8) return error.InvalidPassword;
        const hash_opt = self.store.getPasswordHashById(id) catch return error.Unexpected;
        const hash = hash_opt orelse return error.InvalidCredentials;
        defer self.store.allocator.free(hash);
        const password_ok = self.verifyUserPassword(old_password, hash) catch |err| switch (err) {
            error.MalformedStoredHash => {
                std.log.err("[user] unusable stored password hash for user id {d}", .{id});
                return error.Unexpected;
            },
            error.OutOfMemory => return error.Unexpected,
            error.Unexpected => return error.Unexpected,
        };
        if (!password_ok) return error.InvalidCredentials;

        const row_opt = self.store.getUserById(id) catch return error.Unexpected;
        const row = row_opt orelse return error.InvalidPassword;
        defer row.free(self.store.allocator);
        try self.policy.validate(new_password, row.email, row.name);

        const new_hash = self.sec.module.hashPassword(new_password) catch return error.Unexpected;
        defer self.sec.module.allocator.free(new_hash);
        const now_s = zmodu.time.wallClockSeconds(self.io);
        // 密码哈希与 token_version 同事务提交:旧 JWT 随改密原子失效;失败不能静默吞掉。
        const updated = self.store.setPasswordAndBumpVersion(id, new_hash, now_s) catch return error.TokenInvalidationFailed;
        if (!updated) return error.TokenInvalidationFailed;
    }
};

/// Random hex token (cryptographically secure).
///
/// Entropy is drawn from the OS (`/dev/urandom`) rather than a seeded
/// CSPRNG, so two processes can never generate the same token stream.
fn randomToken(allocator: std.mem.Allocator, io: std.Io, nbytes: usize) ![]const u8 {
    var buf: [64]u8 = undefined;
    if (nbytes > buf.len) return error.BufferTooSmall;
    try fillFromSystemEntropy(io, buf[0..nbytes]);
    return hexEncode(allocator, buf[0..nbytes]);
}

/// Fill `buf` with bytes from the operating system CSPRNG.
fn fillFromSystemEntropy(io: std.Io, buf: []u8) !void {
    var file = try std.Io.Dir.cwd().openFile(io, "/dev/urandom", .{});
    errdefer file.close(io);
    const read = try file.readPositionalAll(io, buf, 0);
    if (read != buf.len) return error.Unexpected;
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
