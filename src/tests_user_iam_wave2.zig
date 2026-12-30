const std = @import("std");
const zmodu = @import("zmodu");
const db_mod = @import("db.zig");
const schema = @import("schema.zig");
const tests = @import("tests.zig");
const user = @import("modules/user/root.zig");
const iam = @import("modules/iam/root.zig");
const scim = @import("modules/scim/root.zig");
const audit = @import("modules/audit/root.zig");

const openMemory = tests.openMemory;
const Testkit = zmodu.http.Testkit;

test {
    _ = @import("modules/scim/tests.zig");
}

fn bearerHeader(buf: []u8, token: []const u8) !zmodu.http.Testkit.AttrPair {
    return .{ "authorization", try std.fmt.bufPrint(buf, "Bearer {s}", .{token}) };
}

test "user wave2: listUsers single-round-trip pagination, sort and filters" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var store = user.persistence.UserStore.init(a, env.client);
    const now = zmodu.time.wallClockSeconds(std.testing.io);
    const base_total = try store.countAll();

    var i: usize = 1;
    while (i <= 20) : (i += 1) {
        var ebuf: [64]u8 = undefined;
        var nbuf: [64]u8 = undefined;
        const email = try std.fmt.bufPrint(&ebuf, "u{d:0>2}@example.com", .{i});
        const name = try std.fmt.bufPrint(&nbuf, "User {d:0>2}", .{i});
        _ = try store.createUser(name, email, "hash", false, false, 701, @intCast(now + @as(i64, @intCast(i))));
    }
    i = 1;
    while (i <= 5) : (i += 1) {
        var ebuf: [64]u8 = undefined;
        var nbuf: [64]u8 = undefined;
        const email = try std.fmt.bufPrint(&ebuf, "v{d:0>2}@example.com", .{i});
        const name = try std.fmt.bufPrint(&nbuf, "Other {d:0>2}", .{i});
        _ = try store.createUser(name, email, "hash", false, false, 702, now);
    }

    var p1 = try store.listUsers(1, 10, null, 701, null, false);
    defer p1.free(a);
    try std.testing.expectEqual(@as(i64, 20), p1.total);
    try std.testing.expectEqual(@as(usize, 10), p1.items.len);
    try std.testing.expectEqualStrings("u01@example.com", p1.items[0].email);

    var p2 = try store.listUsers(2, 10, null, 701, null, false);
    defer p2.free(a);
    try std.testing.expectEqual(@as(i64, 20), p2.total);
    try std.testing.expectEqual(@as(usize, 10), p2.items.len);
    try std.testing.expectEqualStrings("u11@example.com", p2.items[0].email);

    var desc = try store.listUsers(1, 5, null, 701, "email", true);
    defer desc.free(a);
    try std.testing.expectEqual(@as(i64, 20), desc.total);
    try std.testing.expectEqualStrings("u20@example.com", desc.items[0].email);
    try std.testing.expectEqualStrings("u16@example.com", desc.items[4].email);

    var name_desc = try store.listUsers(1, 3, null, 701, "name", true);
    defer name_desc.free(a);
    try std.testing.expectEqualStrings("User 20", name_desc.items[0].name);

    var bad_sort = try store.listUsers(1, 5, null, 701, "password; DROP TABLE user", true);
    defer bad_sort.free(a);
    try std.testing.expectEqualStrings("u01@example.com", bad_sort.items[0].email);

    var kw = try store.listUsers(1, 10, "u0", 701, null, false);
    defer kw.free(a);
    try std.testing.expectEqual(@as(i64, 9), kw.total);
    try std.testing.expectEqual(@as(usize, 9), kw.items.len);

    var kw_escaped = try store.listUsers(1, 10, "%", 701, null, false);
    defer kw_escaped.free(a);
    try std.testing.expectEqual(@as(i64, 0), kw_escaped.total);
    try std.testing.expectEqual(@as(usize, 0), kw_escaped.items.len);

    var zero_size = try store.listUsers(1, 0, null, 701, null, false);
    defer zero_size.free(a);
    try std.testing.expectEqual(@as(usize, 10), zero_size.items.len);
    try std.testing.expectEqual(@as(i64, 20), zero_size.total);

    var t2 = try store.listUsers(1, 10, null, 702, null, false);
    defer t2.free(a);
    try std.testing.expectEqual(@as(i64, 5), t2.total);

    var all = try store.listUsers(1, 50, null, null, null, false);
    defer all.free(a);
    try std.testing.expectEqual(base_total + 25, all.total);
}

test "user wave2: verifyEmail marks verified, consumes atomically and keeps errors" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var store = user.persistence.UserStore.init(a, env.client);
    var sec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "wave2-verify-secret" });
    var svc = user.service.UserService.init(&store, &sec, std.testing.io, 3600, 3600);

    const uid = try store.createUser("Verify Me", "verifyme@example.com", "hash", false, false, 1, 1000);
    const info = (try svc.createEmailVerification(a, uid)).?;
    defer a.free(info.raw);

    try std.testing.expectError(error.InvalidToken, svc.verifyEmail(uid, "0000000000000000000000000000000000000000000000000000000000000000"));
    const mid = (try store.getUserById(uid)).?;
    defer mid.free(a);
    try std.testing.expect(!mid.verified);

    try svc.verifyEmail(uid, info.raw);
    const after = (try store.getUserById(uid)).?;
    defer after.free(a);
    try std.testing.expect(after.verified);

    // Replay of consumed token is rejected and tokens are gone.
    try std.testing.expectError(error.InvalidToken, svc.verifyEmail(uid, info.raw));
    try std.testing.expect((try store.getLatestEmailVerification(uid)) == null);
    try std.testing.expect((try svc.createEmailVerification(a, uid)) == null);

    // Already-verified user with a valid manually minted token still succeeds.
    const raw2 = "second-valid-token-raw";
    const hash2 = try sec.module.hashPassword(raw2);
    defer sec.module.allocator.free(hash2);
    _ = try store.createEmailVerification(uid, hash2, zmodu.time.wallClockSeconds(std.testing.io));
    try svc.verifyEmail(uid, raw2);
    try std.testing.expect((try store.getLatestEmailVerification(uid)) == null);

    // Expired token returns TokenExpired and does not verify the user.
    const uid_exp = try store.createUser("Expired", "expired-verify@example.com", "hash", false, false, 1, 1000);
    const old_hash = try sec.module.hashPassword("expired-raw");
    defer sec.module.allocator.free(old_hash);
    const now = zmodu.time.wallClockSeconds(std.testing.io);
    _ = try store.createEmailVerification(uid_exp, old_hash, now - 100000);
    try std.testing.expectError(error.TokenExpired, svc.verifyEmail(uid_exp, "expired-raw"));
    const exp_row = (try store.getUserById(uid_exp)).?;
    defer exp_row.free(a);
    try std.testing.expect(!exp_row.verified);
}

test "user wave2: reset token validation and changePassword error mapping" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var store = user.persistence.UserStore.init(a, env.client);
    var sec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "wave2-pw-secret" });
    var svc = user.service.UserService.init(&store, &sec, std.testing.io, 3600, 86400);

    const s = try svc.register(a, "Alice", "alice-pw@example.com", "Str0ng-Passw0rd!23", false, 1);
    defer svc.freeSession(s);
    const uid = s.row.id;

    try std.testing.expectError(error.InvalidToken, svc.validatePasswordResetToken(uid, "missing"));
    const info = (try svc.createPasswordResetToken(a, "alice-pw@example.com")).?;
    defer a.free(info.raw);
    try svc.validatePasswordResetToken(uid, info.raw);
    try std.testing.expectError(error.InvalidToken, svc.validatePasswordResetToken(uid, "wrong-raw-token"));

    const now = zmodu.time.wallClockSeconds(std.testing.io);
    const old_hash = try sec.module.hashPassword("expired-reset-raw");
    defer sec.module.allocator.free(old_hash);
    const uid2 = try store.createUser("OldTok", "oldtok@example.com", "hash", false, false, 1, now);
    _ = try store.createPasswordToken(uid2, old_hash, now - 100000);
    try std.testing.expectError(error.TokenExpired, svc.validatePasswordResetToken(uid2, "expired-reset-raw"));

    try std.testing.expectError(error.InvalidCredentials, svc.changePassword(uid, "WrongOldPassword!1", "N3w-Str0ng-Passw0rd!45"));
    try std.testing.expectError(error.PasswordTooShort, svc.changePassword(uid, "Str0ng-Passw0rd!23", "short1234"));

    const before_ver = (try store.getTokenVersion(uid)).?;
    try svc.changePassword(uid, "Str0ng-Passw0rd!23", "N3w-Str0ng-Passw0rd!45");
    try std.testing.expectEqual(before_ver + 1, (try store.getTokenVersion(uid)).?);
    const new_hash = (try store.getPasswordHashById(uid)).?;
    defer store.allocator.free(new_hash);
    try std.testing.expect(try svc.verifyUserPassword("N3w-Str0ng-Passw0rd!45", new_hash));
}

test "user wave2: admin updateUser HTTP atomic update and partial-update guards" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var server_arena = std.heap.ArenaAllocator.init(a);
    defer server_arena.deinit();
    const sa = server_arena.allocator();

    var store = user.persistence.UserStore.init(a, env.client);
    var sec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "wave2-user-api" });
    var svc = user.service.UserService.init(&store, &sec, std.testing.io, 3600, 86400);
    var audit_store = audit.persistence.AuditStore.init(a, env.client);
    var audit_svc = audit.service.AuditService.init(a, std.testing.io, &audit_store);
    var api = user.api.UserApi(@TypeOf(svc)).init(&svc, 1, &audit_svc);

    const admin_id = try store.createUser("Boss", "boss-wave2@example.com", "hash", true, true, 1, 100);
    const target_id = try store.createUser("Target", "target-wave2@example.com", "hash", false, false, 1, 100);
    _ = try store.createUser("Other", "taken-wave2@example.com", "hash", true, false, 1, 100);

    var idbuf: [32]u8 = undefined;
    const admin_token = try sec.module.generateTokenWithTenantAndVersion(try std.fmt.bufPrint(&idbuf, "{d}", .{admin_id}), &.{"admin"}, "1", 0);
    defer a.free(admin_token);
    var auth_buf: [512]u8 = undefined;
    const hdr = try bearerHeader(&auth_buf, admin_token);

    var server = zmodu.http.Server.init(std.testing.io, sa, 0);
    defer server.deinit();
    var router_state: void = {};
    var router = zmodu.http.Router(void).init(std.testing.io, sa, &server, &router_state);
    defer router.deinit();
    var g = router.scope("/api/v1");
    try api.registerRoutes(&g);

    var path_buf: [64]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "/api/v1/users/{d}", .{target_id});

    var ok = try Testkit.dispatchOpts(&server, .PUT, path, .{
        .body = "{\"name\":\"Updated Name\",\"email\":\"NewAddr@Example.com\",\"verified\":true,\"admin\":true}",
        .headers = &.{hdr},
    });
    defer ok.deinit(sa);
    try std.testing.expectEqual(@as(u16, 200), ok.status_code);
    {
        const r = (try store.getUserById(target_id)).?;
        defer r.free(a);
        try std.testing.expectEqualStrings("Updated Name", r.name);
        try std.testing.expectEqualStrings("newaddr@example.com", r.email);
        try std.testing.expect(r.verified);
        try std.testing.expect(r.admin);
    }

    // Validation failure on name must leave verified/admin untouched too.
    var bad = try Testkit.dispatchOpts(&server, .PUT, path, .{
        .body = "{\"name\":\"   \",\"verified\":false,\"admin\":false}",
        .headers = &.{hdr},
    });
    defer bad.deinit(sa);
    try std.testing.expectEqual(@as(u16, 400), bad.status_code);
    {
        const r = (try store.getUserById(target_id)).?;
        defer r.free(a);
        try std.testing.expectEqualStrings("Updated Name", r.name);
        try std.testing.expect(r.verified);
        try std.testing.expect(r.admin);
    }

    // 409 conflict must not partially apply the new name.
    var conflict = try Testkit.dispatchOpts(&server, .PUT, path, .{
        .body = "{\"name\":\"ShouldNotStick\",\"email\":\"taken-wave2@example.com\"}",
        .headers = &.{hdr},
    });
    defer conflict.deinit(sa);
    try std.testing.expectEqual(@as(u16, 409), conflict.status_code);
    {
        const r = (try store.getUserById(target_id)).?;
        defer r.free(a);
        try std.testing.expectEqualStrings("Updated Name", r.name);
        try std.testing.expectEqualStrings("newaddr@example.com", r.email);
    }

    var ver_only = try Testkit.dispatchOpts(&server, .PUT, path, .{
        .body = "{\"verified\":false}",
        .headers = &.{hdr},
    });
    defer ver_only.deinit(sa);
    try std.testing.expectEqual(@as(u16, 200), ver_only.status_code);
    {
        const r = (try store.getUserById(target_id)).?;
        defer r.free(a);
        try std.testing.expect(!r.verified);
        try std.testing.expect(r.admin);
        try std.testing.expectEqualStrings("Updated Name", r.name);
    }
}

test "iam wave2: deleteRole and deleteApplication clean child rows in transaction" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var store = iam.persistence.IamStore.init(a, env.client);
    var sec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "wave2-iam-secret" });
    var svc = iam.service.IamService.init(a, std.testing.io, &store, &sec);
    const now = zmodu.time.wallClockSeconds(std.testing.io);

    const pid = try store.createProject(1, 0, "Wave2Proj", "", now);
    const rid1 = try svc.createRole(1, pid, "editor", "Editor", "[]");
    const rid2 = try svc.createRole(1, pid, "viewer", "Viewer", "[]");
    _ = try store.assignRole(1, 555, rid1, pid, now);
    _ = try store.assignRole(1, 555, rid2, pid, now);

    try svc.deleteRole(rid1);
    try std.testing.expect((try store.getRole(rid1)) == null);
    {
        const ids = try store.listRoleIdsForUserForTenant(555, null, 1);
        defer a.free(ids);
        try std.testing.expectEqual(@as(usize, 1), ids.len);
        try std.testing.expectEqual(rid2, ids[0]);
    }
    {
        const ids = try store.listRoleIdsForUser(555, null);
        defer a.free(ids);
        try std.testing.expectEqual(@as(usize, 1), ids.len);
        try std.testing.expectEqual(rid2, ids[0]);
    }

    const app1 = try store.createApplication(1, pid, "App1", "web", "wave2-client-1", "shash1", "[]", "[]", "[]", "[]", "[]", "openid", 3600, 0, true, now);
    const app2 = try store.createApplication(1, pid, "App2", "web", "wave2-client-2", "shash2", "[]", "[]", "[]", "[]", "[]", "openid", 3600, 0, true, now);
    _ = try store.upsertConsent(1, app1, 555, "openid", now);
    _ = try store.upsertConsent(1, app2, 555, "openid", now);
    _ = try store.createRefreshToken(1, app1, 555, 0, "rt-hash-app1", "fam1", "openid", now + 3600, now);
    _ = try store.createRefreshToken(1, app2, 555, 0, "rt-hash-app2", "fam2", "openid", now + 3600, now);

    try svc.deleteApplication(app1);
    try std.testing.expect((try store.getApplication(app1)) == null);
    try std.testing.expect((try store.getConsent(app1, 555)) == null);
    try std.testing.expect((try store.findRefreshTokenByHash("rt-hash-app1")) == null);

    // Sibling application child rows are untouched.
    const rt2 = (try store.findRefreshTokenByHash("rt-hash-app2")).?;
    rt2.free(a);
    const c2 = (try store.getConsent(app2, 555)).?;
    c2.free(a);
}

test "iam wave2: assignRole HTTP rejects cross-tenant user and allows same tenant" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var server_arena = std.heap.ArenaAllocator.init(a);
    defer server_arena.deinit();
    const sa = server_arena.allocator();

    var user_store = user.persistence.UserStore.init(a, env.client);
    var sec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "wave2-iam-api" });
    var user_svc = user.service.UserService.init(&user_store, &sec, std.testing.io, 3600, 86400);
    var iam_store = iam.persistence.IamStore.init(a, env.client);
    var iam_svc = iam.service.IamService.init(a, std.testing.io, &iam_store, &sec);
    var audit_store = audit.persistence.AuditStore.init(a, env.client);
    var audit_svc = audit.service.AuditService.init(a, std.testing.io, &audit_store);
    var api = iam.api.IamApi(iam.service.IamService, user.service.UserService).init(&iam_svc, &user_svc, &audit_svc, 1);

    const now = zmodu.time.wallClockSeconds(std.testing.io);
    const pid = try iam_store.createProject(1, 0, "RoleProj", "", now);
    const role_id = try iam_svc.createRole(1, pid, "member", "Member", "[]");

    const admin_id = try user_store.createUser("Admin1", "iam-admin@example.com", "hash", true, true, 1, now);
    const ua = try user_store.createUser("TenantA", "ua@example.com", "hash", true, false, 1, now);
    const ub = try user_store.createUser("TenantB", "ub@example.com", "hash", true, false, 2, now);

    var idbuf: [32]u8 = undefined;
    const admin_token = try sec.module.generateTokenWithTenantAndVersion(try std.fmt.bufPrint(&idbuf, "{d}", .{admin_id}), &.{"admin"}, "1", 0);
    defer a.free(admin_token);
    var auth_buf: [512]u8 = undefined;
    const hdr = try bearerHeader(&auth_buf, admin_token);

    var server = zmodu.http.Server.init(std.testing.io, sa, 0);
    defer server.deinit();
    var router_state: void = {};
    var router = zmodu.http.Router(void).init(std.testing.io, sa, &server, &router_state);
    defer router.deinit();
    var g = router.scope("/api/v1");
    try api.registerRoutes(&g);

    var path_buf: [96]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "/api/v1/iam/roles/{d}/assign", .{role_id});

    var cross_body: [64]u8 = undefined;
    var cross = try Testkit.dispatchOpts(&server, .POST, path, .{
        .body = try std.fmt.bufPrint(&cross_body, "{{\"user_id\":{d}}}", .{ub}),
        .headers = &.{hdr},
    });
    defer cross.deinit(sa);
    try std.testing.expect(cross.status_code >= 400 and cross.status_code < 500);
    {
        const ids = try iam_store.listRoleIdsForUser(ub, null);
        defer a.free(ids);
        try std.testing.expectEqual(@as(usize, 0), ids.len);
    }

    var missing = try Testkit.dispatchOpts(&server, .POST, path, .{
        .body = "{\"user_id\":99999999}",
        .headers = &.{hdr},
    });
    defer missing.deinit(sa);
    try std.testing.expect(missing.status_code >= 400 and missing.status_code < 500);

    var same_body: [64]u8 = undefined;
    var same = try Testkit.dispatchOpts(&server, .POST, path, .{
        .body = try std.fmt.bufPrint(&same_body, "{{\"user_id\":{d}}}", .{ua}),
        .headers = &.{hdr},
    });
    defer same.deinit(sa);
    try std.testing.expectEqual(@as(u16, 201), same.status_code);
    {
        const ids = try iam_store.listRoleIdsForUserForTenant(ua, pid, 1);
        defer a.free(ids);
        try std.testing.expectEqual(@as(usize, 1), ids.len);
        try std.testing.expectEqual(role_id, ids[0]);
    }
}

test "scim wave2: createUser with active=false persists token_version=1 atomically" {
    const a = std.testing.allocator;
    var env = try db_mod.StoreEnv(schema.infos, .{
        user.persistence.infos,
        iam.persistence.infos,
        scim.persistence.infos,
    }).open(a, .sqlite, ":memory:");
    defer env.deinit();

    var store = user.persistence.UserStore.init(a, env.client);
    var scim_store = scim.persistence.ScimStore.init(a, env.client);
    var iam_store = iam.persistence.IamStore.init(a, env.client);
    var sec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "wave2-scim-secret" });
    var users = user.service.UserService.init(&store, &sec, std.testing.io, 3600, 3600);
    var iam_svc = iam.service.IamService.init(a, std.testing.io, &iam_store, &sec);
    var svc = scim.service.ScimService.init(a, std.testing.io, &scim_store, &users, 7);
    svc.iam = &iam_svc;

    const inactive_id = try svc.createUser(.{
        .user_name = "Inactive@Example.COM",
        .display_name = "Inactive User",
        .active = false,
    }, 7);
    const inact_row = (try store.getUserById(inactive_id)).?;
    defer inact_row.free(a);
    try std.testing.expectEqualStrings("inactive@example.com", inact_row.email);
    try std.testing.expectEqual(@as(i64, 1), inact_row.token_version);
    try std.testing.expectEqual(@as(i64, 7), inact_row.tenant_id);

    // Compare against active create followed by patchActive(false): same DB row shape.
    const active_id = try svc.createUser(.{
        .user_name = "active-start@example.com",
        .display_name = "Active Start",
        .active = true,
    }, 7);
    const act_row = (try store.getUserById(active_id)).?;
    defer act_row.free(a);
    try std.testing.expectEqual(@as(i64, 0), act_row.token_version);

    try svc.patchActive(active_id, false, 7);
    const patched = (try store.getUserById(active_id)).?;
    defer patched.free(a);
    try std.testing.expectEqual(patched.token_version, inact_row.token_version);
}
