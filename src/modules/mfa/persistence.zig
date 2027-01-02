//! Persistence over the zent Client for the MFA / account-security domain.

const std = @import("std");
const zent = @import("zent");
const crud = zent.crud_helpers;
const model = @import("model.zig");
const schema = @import("../../schema.zig");

const graph = zent.codegen.graph.buildGraph(&.{
    model.TotpCredential,
    model.RecoveryCode,
    model.IdentityProvider,
    model.MfaPolicy,
    model.IdentityLink,
    model.FederatedState,
    model.WebauthnCredential,
    model.WebauthnChallenge,
});
pub const infos = graph.types;
pub const Client = schema.Client;
pub const TotpInfo = infos[0];
pub const RecoveryInfo = infos[1];
pub const IdpInfo = infos[2];
pub const PolicyInfo = infos[3];
pub const LinkInfo = infos[4];
pub const StateInfo = infos[5];
pub const WebauthnCredentialInfo = infos[6];
pub const WebauthnChallengeInfo = infos[7];
/// The user table belongs to another module but shares the one typed
/// client; federated provisioning reads/writes it through the same store.
/// Marker stored in `User.password` for accounts with no local password.
/// It is not a valid PBKDF2 string, so `verifyPassword` always fails.
/// Canonical definition lives in the user domain.
pub const MfaStore = struct {
    allocator: std.mem.Allocator,
    client: Client,

    pub fn init(allocator: std.mem.Allocator, client: Client) MfaStore {
        return .{ .allocator = allocator, .client = client };
    }

    fn ts(e: anytype) i64 {
        return @as(?i64, e) orelse 0;
    }

    // ---- TOTP credential ----

    pub fn saveTotpSecret(self: *MfaStore, tenant_id: i64, user_id: i64, secret: []const u8, now: i64) !void {
        const preds = self.client.totp_credential.predicates;
        var existing = try crud.first(self.client.totp_credential, .{preds.user_idEQ(.{ .int = user_id })});
        if (existing) |*e| {
            defer self.client.totp_credential.deinitRow(e);
            const id = e.id;
            _ = try crud.update(self.client.totp_credential, .{
                .secret = secret,
                .enabled = false,
                .created_at = now,
                .updated_at = now,
            }, .{preds.idEQ(.{ .int = id })});
            return;
        }
        var row = try crud.create(self.client.totp_credential, .{
            .tenant_id = tenant_id,
            .user_id = user_id,
            .secret = secret,
            .enabled = false,
            .created_at = now,
            .verified_at = 0,
        });
        defer self.client.totp_credential.deinitRow(&row);
    }

    pub fn getTotpSecret(self: *MfaStore, user_id: i64) !?[]const u8 {
        const preds = self.client.totp_credential.predicates;
        var e = (try crud.first(self.client.totp_credential, .{preds.user_idEQ(.{ .int = user_id })})) orelse return null;
        defer self.client.totp_credential.deinitRow(&e);
        return try self.allocator.dupe(u8, e.secret);
    }

    pub fn getTotpEnabled(self: *MfaStore, user_id: i64) !bool {
        const preds = self.client.totp_credential.predicates;
        var e = (try crud.first(self.client.totp_credential, .{preds.user_idEQ(.{ .int = user_id })})) orelse return false;
        defer self.client.totp_credential.deinitRow(&e);
        return e.enabled;
    }

    pub fn getEnabledTotpSecret(self: *MfaStore, user_id: i64) !?[]const u8 {
        var q = self.client.totp_credential.Query();
        defer q.deinit();
        const preds = self.client.totp_credential.predicates;
        _ = try q.Where(.{preds.user_idEQ(.{ .int = user_id })});
        _ = q.Select(&.{ "secret", "enabled" });
        var e = (try q.First()) orelse return null;
        defer self.client.totp_credential.deinitRow(&e);
        if (!e.enabled) return null;
        return try self.allocator.dupe(u8, e.secret);
    }

    pub fn setTotpEnabled(self: *MfaStore, user_id: i64, enabled: bool, now: i64) !void {
        const preds = self.client.totp_credential.predicates;
        _ = try crud.update(self.client.totp_credential, .{ .enabled = enabled, .verified_at = now, .updated_at = now }, .{preds.user_idEQ(.{ .int = user_id })});
    }

    // ---- Recovery codes ----

    /// Atomically replace a user's unused recovery codes with a fresh set.
    /// Used codes are kept as consumed history; all unused codes are deleted
    /// in the same transaction before the new batch is inserted.
    pub fn replaceRecoveryCodesBatch(self: *MfaStore, tenant_id: i64, user_id: i64, code_hashes: []const []const u8, now: i64) !usize {
        var tx = try zent.codegen.beginTx(schema.infos, self.client);
        defer tx.deinit();
        {
            const preds = tx.client.recovery_code.predicates;
            _ = try crud.delete(tx.client.recovery_code, .{
                preds.tenant_idEQ(.{ .int = tenant_id }),
                preds.user_idEQ(.{ .int = user_id }),
                preds.usedEQ(.{ .bool = false }),
            });
        }
        var inserted: usize = 0;
        if (code_hashes.len > 0) {
            var b = try tx.client.recovery_code.BulkInsert();
            defer b.deinit();
            for (code_hashes, 0..) |hash, i| {
                if (i > 0) _ = try b.Next();
                try b.setFields(.{
                    .tenant_id = tenant_id,
                    .user_id = user_id,
                    .code_hash = hash,
                    .used = false,
                    .expires_at = 0,
                    .created_at = now,
                    .updated_at = now,
                });
            }
            inserted = try b.SaveExec();
        }
        try tx.commit();
        return inserted;
    }

    pub fn consumeRecoveryCode(self: *MfaStore, user_id: i64, code_hash: []const u8, now: i64) !bool {
        const preds = self.client.recovery_code.predicates;
        return (try crud.update(self.client.recovery_code, .{ .used = true, .updated_at = now }, .{
            preds.user_idEQ(.{ .int = user_id }),
            preds.code_hashEQ(.{ .string = code_hash }),
            preds.usedEQ(.{ .bool = false }),
        })) > 0;
    }

    // ---- Identity providers ----

    pub fn createIdp(self: *MfaStore, tenant_id: i64, name: []const u8, provider_type: []const u8, config: []const u8, now: i64) !i64 {
        _ = now;
        var row = try crud.create(self.client.identity_provider, .{
            .tenant_id = tenant_id,
            .name = name,
            .provider_type = provider_type,
            .config = config,
            .enabled = true,
        });
        defer self.client.identity_provider.deinitRow(&row);
        return row.id;
    }

    pub fn listIdps(self: *MfaStore, tenant_id: i64) ![]IdentityProviderRow {
        const preds = self.client.identity_provider.predicates;
        var rows = try crud.all(self.client.identity_provider, .{preds.tenant_idEQ(.{ .int = tenant_id })});
        defer self.client.identity_provider.deinitRows(&rows);
        var out = try self.allocator.alloc(IdentityProviderRow, rows.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (rows.items) |e| {
            out[i] = .{
                .id = e.id,
                .name = try self.allocator.dupe(u8, e.name),
                .provider_type = try self.allocator.dupe(u8, e.provider_type),
                .enabled = e.enabled,
            };
            i += 1;
        }
        return out;
    }

    /// Fetch a provider's stored JSON config (owned copy), if it exists.
    pub fn getIdpConfig(self: *MfaStore, provider_id: i64) !?[]const u8 {
        var q = self.client.identity_provider.Query();
        defer q.deinit();
        const preds = self.client.identity_provider.predicates;
        _ = try q.Where(.{preds.idEQ(.{ .int = provider_id })});
        _ = q.Select(&.{"config"});
        var e = (try q.First()) orelse return null;
        defer self.client.identity_provider.deinitRow(&e);
        return try self.allocator.dupe(u8, e.config);
    }

    pub fn getIdp(self: *MfaStore, provider_id: i64) !?IdentityProviderDetailRow {
        var e = (try crud.get(self.client.identity_provider, provider_id)) orelse return null;
        defer self.client.identity_provider.deinitRow(&e);
        const name_dup = try self.allocator.dupe(u8, e.name);
        errdefer self.allocator.free(name_dup);
        const type_dup = try self.allocator.dupe(u8, e.provider_type);
        errdefer self.allocator.free(type_dup);
        const cfg_dup = try self.allocator.dupe(u8, e.config);
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .name = name_dup,
            .provider_type = type_dup,
            .config = cfg_dup,
            .enabled = e.enabled,
        };
    }

    pub fn listEnabledIdps(self: *MfaStore, tenant_id: i64) ![]IdentityProviderRow {
        const preds = self.client.identity_provider.predicates;
        const t_q = preds.tenant_idEQ(.{ .int = tenant_id });
        const en_q = preds.enabledEQ(.{ .bool = true });
        var rows = try crud.all(self.client.identity_provider, .{zent.sql.And(&t_q, &en_q)});
        defer self.client.identity_provider.deinitRows(&rows);
        var out = try self.allocator.alloc(IdentityProviderRow, rows.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (rows.items) |e| {
            out[i] = .{
                .id = e.id,
                .name = try self.allocator.dupe(u8, e.name),
                .provider_type = try self.allocator.dupe(u8, e.provider_type),
                .enabled = e.enabled,
            };
            i += 1;
        }
        return out;
    }

    pub fn updateIdp(
        self: *MfaStore,
        id: i64,
        tenant_id: i64,
        name: ?[]const u8,
        provider_type: ?[]const u8,
        config: ?[]const u8,
        enabled: ?bool,
        now: i64,
    ) !bool {
        const preds = self.client.identity_provider.predicates;
        var u = self.client.identity_provider.Update();
        defer u.deinit();
        if (name) |v| _ = try u.set("name", .{ .string = v });
        if (provider_type) |v| _ = try u.set("provider_type", .{ .string = v });
        if (config) |v| _ = try u.set("config", .{ .string = v });
        if (enabled) |v| _ = try u.setFieldValue("enabled", v);
        try u.setFields(.{ .updated_at = now });
        const id_q = preds.idEQ(.{ .int = id });
        const t_q = preds.tenant_idEQ(.{ .int = tenant_id });
        _ = try u.Where(.{zent.sql.And(&id_q, &t_q)});
        return (try u.Save()) > 0;
    }

    pub fn deleteIdp(self: *MfaStore, id: i64, tenant_id: i64) !bool {
        const preds = self.client.identity_provider.predicates;
        const id_q = preds.idEQ(.{ .int = id });
        const t_q = preds.tenant_idEQ(.{ .int = tenant_id });
        return (try crud.delete(self.client.identity_provider, .{zent.sql.And(&id_q, &t_q)})) > 0;
    }

    // ---- Federated identity links ----

    pub fn createIdentityLink(
        self: *MfaStore,
        tenant_id: i64,
        provider_id: i64,
        user_id: i64,
        subject: []const u8,
        email: []const u8,
        now: i64,
    ) !i64 {
        var row = try crud.create(self.client.identity_link, .{
            .tenant_id = tenant_id,
            .provider_id = provider_id,
            .user_id = user_id,
            .subject = subject,
            .email = email,
            .created_at = now,
            .updated_at = now,
        });
        defer self.client.identity_link.deinitRow(&row);
        return row.id;
    }

    /// Look up the local user bound to (provider_id, subject).
    pub fn findIdentityLink(self: *MfaStore, provider_id: i64, subject: []const u8) !?IdentityLinkRow {
        const preds = self.client.identity_link.predicates;
        var e = (try crud.first(self.client.identity_link, .{
            preds.provider_idEQ(.{ .int = provider_id }),
            preds.subjectEQ(.{ .string = subject }),
        })) orelse return null;
        defer self.client.identity_link.deinitRow(&e);
        const subject_dup = try self.allocator.dupe(u8, e.subject);
        errdefer self.allocator.free(subject_dup);
        const email_dup = try self.allocator.dupe(u8, e.email);
        return .{
            .id = e.id,
            .provider_id = e.provider_id,
            .user_id = e.user_id,
            .subject = subject_dup,
            .email = email_dup,
        };
    }

    /// All federated identities bound to a local user.
    pub fn listIdentityLinksByUser(self: *MfaStore, user_id: i64) ![]IdentityLinkRow {
        const preds = self.client.identity_link.predicates;
        var rows = try crud.all(self.client.identity_link, .{preds.user_idEQ(.{ .int = user_id })});
        defer self.client.identity_link.deinitRows(&rows);
        var out = try self.allocator.alloc(IdentityLinkRow, rows.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |row| row.free(self.allocator);
            self.allocator.free(out);
        }
        for (rows.items) |e| {
            out[i] = .{
                .id = e.id,
                .provider_id = e.provider_id,
                .user_id = e.user_id,
                .subject = try self.allocator.dupe(u8, e.subject),
                .email = try self.allocator.dupe(u8, e.email),
            };
            i += 1;
        }
        return out;
    }

    // ---- Federated login state (single-use anti-CSRF) ----

    pub fn createFederatedState(
        self: *MfaStore,
        tenant_id: i64,
        provider_id: i64,
        state: []const u8,
        redirect_to: []const u8,
        expires_at: i64,
        now: i64,
    ) !i64 {
        var row = try crud.create(self.client.federated_state, .{
            .tenant_id = tenant_id,
            .provider_id = provider_id,
            .state = state,
            .redirect_to = redirect_to,
            .expires_at = expires_at,
            .used = false,
            .created_at = now,
            .updated_at = now,
        });
        defer self.client.federated_state.deinitRow(&row);
        return row.id;
    }

    pub fn findFederatedState(self: *MfaStore, state: []const u8) !?FederatedStateRow {
        const preds = self.client.federated_state.predicates;
        var e = (try crud.first(self.client.federated_state, .{preds.stateEQ(.{ .string = state })})) orelse return null;
        defer self.client.federated_state.deinitRow(&e);
        const state_dup = try self.allocator.dupe(u8, e.state);
        errdefer self.allocator.free(state_dup);
        const redirect_dup = try self.allocator.dupe(u8, e.redirect_to);
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .provider_id = e.provider_id,
            .state = state_dup,
            .redirect_to = redirect_dup,
            .expires_at = e.expires_at,
            .used = e.used,
        };
    }

    /// CAS-consume a federated state. Returns false when already used.
    pub fn markFederatedStateUsed(self: *MfaStore, id: i64, now: i64) !bool {
        const preds = self.client.federated_state.predicates;
        return (try crud.update(self.client.federated_state, .{ .used = true, .updated_at = now }, .{
            preds.idEQ(.{ .int = id }),
            preds.usedEQ(.{ .bool = false }),
        })) > 0;
    }

    /// Housekeeping: drop states that expired before `now`.
    pub fn deleteExpiredFederatedStates(self: *MfaStore, now: i64) !void {
        const preds = self.client.federated_state.predicates;
        _ = try crud.delete(self.client.federated_state, .{preds.expires_atLT(.{ .int = now })});
    }

    // ---- MFA policy ----

    pub fn getPolicy(self: *MfaStore, tenant_id: i64) !MfaPolicyRow {
        const preds = self.client.mfa_policy.predicates;
        var e = (try crud.first(self.client.mfa_policy, .{preds.tenant_idEQ(.{ .int = tenant_id })})) orelse
            return .{ .tenant_id = tenant_id, .require_mfa = false, .allow_recovery_codes = true, .allow_totp = true };
        defer self.client.mfa_policy.deinitRow(&e);
        return .{
            .tenant_id = e.tenant_id,
            .require_mfa = e.require_mfa,
            .allow_recovery_codes = e.allow_recovery_codes,
            .allow_totp = e.allow_totp,
        };
    }

    pub fn upsertPolicy(self: *MfaStore, tenant_id: i64, require_mfa: bool, allow_recovery_codes: bool, allow_totp: bool, now: i64) !void {
        const preds = self.client.mfa_policy.predicates;
        var existing = try crud.first(self.client.mfa_policy, .{preds.tenant_idEQ(.{ .int = tenant_id })});
        if (existing) |*e| {
            defer self.client.mfa_policy.deinitRow(e);
            const id = e.id;
            _ = try crud.update(self.client.mfa_policy, .{
                .require_mfa = require_mfa,
                .allow_recovery_codes = allow_recovery_codes,
                .allow_totp = allow_totp,
                .updated_at = now,
            }, .{preds.idEQ(.{ .int = id })});
            return;
        }
        var row = try crud.create(self.client.mfa_policy, .{
            .tenant_id = tenant_id,
            .require_mfa = require_mfa,
            .allow_recovery_codes = allow_recovery_codes,
            .allow_totp = allow_totp,
        });
        defer self.client.mfa_policy.deinitRow(&row);
    }

    // ---- WebAuthn credentials ----

    fn dupWebauthnCredential(self: *MfaStore, e: anytype) !WebauthnCredentialRow {
        return .{
            .id = e.id,
            .user_id = e.user_id,
            .credential_id = try self.allocator.dupe(u8, e.credential_id),
            .public_key = try self.allocator.dupe(u8, e.public_key),
            .sign_count = e.sign_count,
            .name = try self.allocator.dupe(u8, e.name),
            .transports = try self.allocator.dupe(u8, e.transports),
            .aaguid = try self.allocator.dupe(u8, e.aaguid),
            .last_used_at = e.last_used_at,
        };
    }

    pub fn createWebauthnCredential(
        self: *MfaStore,
        tenant_id: i64,
        user_id: i64,
        credential_id: []const u8,
        public_key: []const u8,
        name: []const u8,
        transports: []const u8,
        aaguid: []const u8,
        now: i64,
    ) !i64 {
        var row = try crud.create(self.client.webauthn_credential, .{
            .tenant_id = tenant_id,
            .user_id = user_id,
            .credential_id = credential_id,
            .public_key = public_key,
            .sign_count = 0,
            .name = name,
            .transports = transports,
            .aaguid = aaguid,
            .last_used_at = 0,
            .created_at = now,
            .updated_at = now,
        });
        defer self.client.webauthn_credential.deinitRow(&row);
        return row.id;
    }

    pub fn listWebauthnCredentials(self: *MfaStore, user_id: i64) ![]WebauthnCredentialRow {
        const preds = self.client.webauthn_credential.predicates;
        var rows = try crud.all(self.client.webauthn_credential, .{preds.user_idEQ(.{ .int = user_id })});
        defer self.client.webauthn_credential.deinitRows(&rows);
        var out = try self.allocator.alloc(WebauthnCredentialRow, rows.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (rows.items) |e| {
            out[i] = try self.dupWebauthnCredential(e);
            i += 1;
        }
        return out;
    }

    pub fn getWebauthnCredentialByCredentialId(self: *MfaStore, credential_id: []const u8) !?WebauthnCredentialRow {
        const preds = self.client.webauthn_credential.predicates;
        var e = (try crud.first(self.client.webauthn_credential, .{preds.credential_idEQ(.{ .string = credential_id })})) orelse return null;
        defer self.client.webauthn_credential.deinitRow(&e);
        return try self.dupWebauthnCredential(e);
    }

    pub fn updateWebauthnSignCount(self: *MfaStore, id: i64, sign_count: i64, now: i64) !void {
        const preds = self.client.webauthn_credential.predicates;
        _ = try crud.update(self.client.webauthn_credential, .{
            .sign_count = sign_count,
            .last_used_at = now,
            .updated_at = now,
        }, .{preds.idEQ(.{ .int = id })});
    }

    pub fn deleteWebauthnCredential(self: *MfaStore, id: i64, user_id: i64) !bool {
        const preds = self.client.webauthn_credential.predicates;
        return (try crud.delete(self.client.webauthn_credential, .{
            preds.idEQ(.{ .int = id }),
            preds.user_idEQ(.{ .int = user_id }),
        })) > 0;
    }

    // ---- WebAuthn challenges ----

    pub fn createWebauthnChallenge(
        self: *MfaStore,
        tenant_id: i64,
        user_id: i64,
        challenge: []const u8,
        kind: []const u8,
        login_email: []const u8,
        expires_at: i64,
        now: i64,
    ) !void {
        var row = try crud.create(self.client.webauthn_challenge, .{
            .tenant_id = tenant_id,
            .user_id = user_id,
            .challenge = challenge,
            .kind = kind,
            .login_email = login_email,
            .expires_at = expires_at,
            .used = false,
            .created_at = now,
            .updated_at = now,
        });
        defer self.client.webauthn_challenge.deinitRow(&row);
    }

    /// Fetch and consume a challenge exactly once. Null when unknown, used,
    /// expired, or of a different ceremony kind.
    pub fn consumeWebauthnChallenge(self: *MfaStore, challenge: []const u8, kind: []const u8, now: i64) !?WebauthnChallengeRow {
        const preds = self.client.webauthn_challenge.predicates;
        var e = (try crud.first(self.client.webauthn_challenge, .{preds.challengeEQ(.{ .string = challenge })})) orelse return null;
        defer self.client.webauthn_challenge.deinitRow(&e);
        if (e.used or e.expires_at < now or !std.mem.eql(u8, e.kind, kind)) return null;
        if ((try crud.update(self.client.webauthn_challenge, .{ .used = true, .updated_at = now }, .{
            preds.idEQ(.{ .int = e.id }),
            preds.usedEQ(.{ .bool = false }),
        })) == 0) return null;
        return .{
            .id = e.id,
            .user_id = e.user_id,
            .challenge = try self.allocator.dupe(u8, e.challenge),
            .kind = try self.allocator.dupe(u8, e.kind),
            .login_email = try self.allocator.dupe(u8, e.login_email),
            .expires_at = e.expires_at,
        };
    }

    pub fn purgeExpiredWebauthnChallenges(self: *MfaStore, now: i64) !usize {
        const preds = self.client.webauthn_challenge.predicates;
        return try crud.delete(self.client.webauthn_challenge, .{preds.expires_atLT(.{ .int = now })});
    }
};

pub const IdentityProviderRow = struct {
    id: i64,
    name: []const u8,
    provider_type: []const u8,
    enabled: bool,

    pub fn free(self: IdentityProviderRow, a: std.mem.Allocator) void {
        a.free(self.name);
        a.free(self.provider_type);
    }
};

pub const IdentityProviderDetailRow = struct {
    id: i64,
    tenant_id: i64,
    name: []const u8,
    provider_type: []const u8,
    config: []const u8,
    enabled: bool,

    pub fn free(self: IdentityProviderDetailRow, a: std.mem.Allocator) void {
        a.free(self.name);
        a.free(self.provider_type);
        a.free(self.config);
    }
};

pub const IdentityLinkRow = struct {
    id: i64,
    provider_id: i64,
    user_id: i64,
    subject: []const u8,
    email: []const u8,

    pub fn free(self: IdentityLinkRow, a: std.mem.Allocator) void {
        a.free(self.subject);
        a.free(self.email);
    }
};

pub const FederatedStateRow = struct {
    id: i64,
    tenant_id: i64,
    provider_id: i64,
    state: []const u8,
    redirect_to: []const u8,
    expires_at: i64,
    used: bool,

    pub fn free(self: FederatedStateRow, a: std.mem.Allocator) void {
        a.free(self.state);
        a.free(self.redirect_to);
    }
};

pub const MfaPolicyRow = struct {
    tenant_id: i64,
    require_mfa: bool,
    allow_recovery_codes: bool,
    allow_totp: bool,
};

pub const WebauthnCredentialRow = struct {
    id: i64,
    user_id: i64,
    credential_id: []const u8,
    public_key: []const u8,
    sign_count: i64,
    name: []const u8,
    transports: []const u8,
    aaguid: []const u8,
    last_used_at: i64,

    pub fn free(self: WebauthnCredentialRow, a: std.mem.Allocator) void {
        a.free(self.credential_id);
        a.free(self.public_key);
        a.free(self.name);
        a.free(self.transports);
        a.free(self.aaguid);
    }
};

pub const WebauthnChallengeRow = struct {
    id: i64,
    user_id: i64,
    challenge: []const u8,
    kind: []const u8,
    login_email: []const u8,
    expires_at: i64,

    pub fn free(self: WebauthnChallengeRow, a: std.mem.Allocator) void {
        a.free(self.challenge);
        a.free(self.kind);
        a.free(self.login_email);
    }
};
