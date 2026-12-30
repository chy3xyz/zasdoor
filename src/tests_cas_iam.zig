//! CAS and batched-role lookup tests for the IAM store and its OAuth callers.

const std = @import("std");
const zmodu = @import("zmodu");
const tests = @import("tests.zig");
const user = @import("modules/user/root.zig");
const iam = @import("modules/iam/root.zig");
const oauth = @import("modules/oauth/root.zig");

const openMemory = tests.openMemory;

test "iam cas: refresh token rotation is atomic and single-use" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var store = iam.persistence.IamStore.init(a, env.client);
    const now = zmodu.time.wallClockSeconds(std.testing.io);

    const id = try store.createRefreshToken(1, 10, 7, 0, "hash-rt-cas-1", "fam-cas-1", "openid", now + 3600, now);
    try std.testing.expect(try store.rotateRefreshToken(id, now + 1));
    try std.testing.expect(!(try store.rotateRefreshToken(id, now + 2)));

    const row = (try store.findRefreshTokenByHash("hash-rt-cas-1")).?;
    defer row.free(a);
    try std.testing.expectEqual(now + 1, row.rotated_at);
    try std.testing.expectEqual(now + 1, row.revoked_at);

    const revoked_id = try store.createRefreshToken(1, 10, 7, 0, "hash-rt-cas-2", "fam-cas-2", "openid", now + 3600, now);
    try store.revokeRefreshToken(revoked_id, now + 1);
    try std.testing.expect(!(try store.rotateRefreshToken(revoked_id, now + 3)));
}

test "iam cas: device code resolve and consume check prior state" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var store = iam.persistence.IamStore.init(a, env.client);
    const now = zmodu.time.wallClockSeconds(std.testing.io);

    const id = try store.createDeviceCode(1, 10, "dc-cas-1", "AAAA-BBBB", "openid", now + 600, now);
    try std.testing.expect(!(try store.consumeDeviceCode(id, now)));

    try std.testing.expect(try store.resolveDeviceCode(id, "approved", 7, now + 1));
    try std.testing.expect(!(try store.resolveDeviceCode(id, "approved", 8, now + 2)));
    try std.testing.expect(!(try store.resolveDeviceCode(id, "denied", 0, now + 2)));

    var row = (try store.getDeviceCodeByHash("dc-cas-1")).?;
    try std.testing.expectEqual(@as(i64, 7), row.user_id);
    row.free(a);

    try std.testing.expect(try store.consumeDeviceCode(id, now + 3));
    try std.testing.expect(!(try store.consumeDeviceCode(id, now + 3)));
    try std.testing.expect(!(try store.resolveDeviceCode(id, "approved", 7, now + 4)));

    row = (try store.getDeviceCodeByHash("dc-cas-1")).?;
    defer row.free(a);
    try std.testing.expectEqualStrings("used", row.status);

    const denied_id = try store.createDeviceCode(1, 10, "dc-cas-2", "CCCC-DDDD", "openid", now + 600, now);
    try std.testing.expect(try store.resolveDeviceCode(denied_id, "denied", 0, now + 1));
    try std.testing.expect(!(try store.consumeDeviceCode(denied_id, now + 2)));
}

test "iam roles: projected role ids and batched role lookup respect tenant scope" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var store = iam.persistence.IamStore.init(a, env.client);
    var sec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "iam-cas-secret" });
    var svc = iam.service.IamService.init(a, std.testing.io, &store, &sec);

    const r1 = try svc.createRole(1, 1, "admin", "Admin", "[]");
    const r2 = try svc.createRole(1, 2, "editor", "Editor", "[]");
    const r3 = try svc.createRole(2, 1, "foreign", "Foreign", "[]");
    _ = try svc.createRole(1, 1, "unassigned", "Unassigned", "[]");

    _ = try svc.assignRole(1, 7, r1, 1);
    _ = try svc.assignRole(1, 7, r2, 2);
    _ = try svc.assignRole(2, 7, r3, 1);
    _ = try svc.assignRole(2, 7, r1, 1);

    const t1_ids = try store.listRoleIdsForUserForTenant(7, null, 1);
    defer a.free(t1_ids);
    try std.testing.expectEqual(@as(usize, 2), t1_ids.len);

    const p1_ids = try store.listRoleIdsForUserForTenant(7, 1, 1);
    defer a.free(p1_ids);
    try std.testing.expectEqual(@as(usize, 1), p1_ids.len);
    try std.testing.expectEqual(r1, p1_ids[0]);

    const unknown_ids = try store.listRoleIdsForUserForTenant(999, null, 1);
    defer a.free(unknown_ids);
    try std.testing.expectEqual(@as(usize, 0), unknown_ids.len);

    const t1_roles = try store.listRolesByIds(&.{ r1, r2, r3 }, 1);
    defer {
        for (t1_roles) |r| r.free(a);
        a.free(t1_roles);
    }
    try std.testing.expectEqual(@as(usize, 2), t1_roles.len);

    const all_roles = try store.listRolesByIds(&.{ r1, r3 }, null);
    defer {
        for (all_roles) |r| r.free(a);
        a.free(all_roles);
    }
    try std.testing.expectEqual(@as(usize, 2), all_roles.len);

    const empty_roles = try store.listRolesByIds(&.{}, 1);
    defer a.free(empty_roles);
    try std.testing.expectEqual(@as(usize, 0), empty_roles.len);

    const unscoped_keys = try svc.roleKeysForUser(7, 2);
    defer {
        for (unscoped_keys) |k| a.free(k);
        a.free(unscoped_keys);
    }
    try std.testing.expectEqual(@as(usize, 1), unscoped_keys.len);
    try std.testing.expectEqualStrings("editor", unscoped_keys[0]);

    const t1_keys = try svc.roleKeysForUserForTenant(7, null, 1);
    defer {
        for (t1_keys) |k| a.free(k);
        a.free(t1_keys);
    }
    try std.testing.expectEqual(@as(usize, 2), t1_keys.len);

    const t2_keys = try svc.roleKeysForUserForTenant(7, null, 2);
    defer {
        for (t2_keys) |k| a.free(k);
        a.free(t2_keys);
    }
    try std.testing.expectEqual(@as(usize, 1), t2_keys.len);
    try std.testing.expectEqualStrings("foreign", t2_keys[0]);
}

test "oauth service: refresh rotation and device grant reject double use" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var iam_store = iam.persistence.IamStore.init(a, env.client);
    var user_store = user.persistence.UserStore.init(a, env.client);
    var sec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "oauth-cas-secret" });
    var iam_svc = iam.service.IamService.init(a, std.testing.io, &iam_store, &sec);
    var user_svc = user.service.UserService.init(&user_store, &sec, std.testing.io, 3600, 86400);
    const uid = try user_store.createUser("Cara", "cara@example.com", "hash", false, true, 1, 100);

    const pid = try iam_svc.createProject(1, 0, "P", "");
    var creds = try iam_svc.createApplication(1, pid, "Web", "web", "[\"https://app.example/cb\"]", "[]", "[]", "[\"authorization_code\",\"refresh_token\"]", "[\"code\"]", "openid profile email offline_access", 3600, 0, false);
    defer creds.deinit(a);
    var oauth_svc = oauth.service.OAuthService.init(a, std.testing.io, &iam_svc, &user_svc, &sec, "http://localhost:8080");

    const verifier = "cas-verifier-string-1234567890";
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(verifier, &digest, .{});
    const enc = std.base64.url_safe_no_pad.Encoder;
    const n = enc.calcSize(32);
    var challenge_buf: [64]u8 = undefined;
    _ = enc.encode(challenge_buf[0..n], &digest);

    const authz = try oauth_svc.authorize(creds.client_id, "https://app.example/cb", "code", "openid profile email offline_access", null, null, challenge_buf[0..n], "S256", uid);
    defer a.free(authz.code);
    defer a.free(authz.redirect_uri);
    if (authz.state) |st| a.free(st);

    const first = try oauth_svc.token("authorization_code", creds.client_id, creds.client_secret, authz.code, "https://app.example/cb", verifier, null, null, null);
    defer a.free(first.access_token);
    defer a.free(first.scope);
    defer if (first.id_token) |it| a.free(it);
    const rt1 = first.refresh_token orelse return error.TestUnexpectedResult;
    defer a.free(rt1);

    const second = try oauth_svc.token("refresh_token", creds.client_id, creds.client_secret, null, null, null, null, rt1, null);
    defer a.free(second.access_token);
    defer a.free(second.scope);
    defer if (second.id_token) |it| a.free(it);
    const rt2 = second.refresh_token orelse return error.TestUnexpectedResult;
    defer a.free(rt2);

    try std.testing.expectError(error.InvalidGrant, oauth_svc.token("refresh_token", creds.client_id, creds.client_secret, null, null, null, null, rt1, null));
    try std.testing.expectError(error.InvalidGrant, oauth_svc.token("refresh_token", creds.client_id, creds.client_secret, null, null, null, null, rt2, null));

    var tv_creds = try iam_svc.createApplication(1, pid, "TV", "native", "[]", "[]", "[]", "[\"urn:ietf:params:oauth:grant-type:device_code\"]", "[\"code\"]", "openid profile offline_access", 3600, 0, false);
    defer tv_creds.deinit(a);
    var tv_oauth = oauth.service.OAuthService.init(a, std.testing.io, &iam_svc, &user_svc, &sec, "http://localhost:8080");
    const da = try tv_oauth.deviceAuthorization(tv_creds.client_id, "openid profile offline_access");
    defer tv_oauth.freeDeviceAuthorization(da);

    try tv_oauth.deviceResolve(da.user_code, uid, true);
    try std.testing.expectError(error.InvalidGrant, tv_oauth.deviceResolve(da.user_code, uid, true));
    try std.testing.expectError(error.InvalidGrant, tv_oauth.deviceResolve(da.user_code, uid, false));

    const grant = "urn:ietf:params:oauth:grant-type:device_code";
    const d_issue = try tv_oauth.token(grant, tv_creds.client_id, "", null, null, null, null, null, da.device_code);
    defer a.free(d_issue.access_token);
    defer a.free(d_issue.scope);
    defer if (d_issue.id_token) |it| a.free(it);
    defer if (d_issue.refresh_token) |rt| a.free(rt);
    try std.testing.expectError(error.InvalidGrant, tv_oauth.token(grant, tv_creds.client_id, "", null, null, null, null, null, da.device_code));
}
