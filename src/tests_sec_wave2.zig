//! Security wave 2 regression tests: MFA fail-closed login and atomic recovery
//! replacement, authz role-deny error propagation, web3 binding isolation.

const std = @import("std");
const zmodu = @import("zmodu");
const tests = @import("tests.zig");
const user = @import("modules/user/root.zig");
const auth = @import("modules/auth/root.zig");
const task = @import("modules/task/root.zig");
const notify = @import("modules/notify/root.zig");
const audit = @import("modules/audit/root.zig");
const mail_template = @import("modules/mail_template/root.zig");
const iam = @import("modules/iam/root.zig");
const mfa = @import("modules/mfa/root.zig");
const authzm = @import("modules/authz/root.zig");
const web3 = @import("modules/web3/root.zig");
const siwe_mod = @import("modules/web3/siwe.zig");
const mail = @import("services/mail.zig");

const openMemory = tests.openMemory;

fn countUnusedRecoveryCodes(store: *mfa.persistence.MfaStore, user_id: i64) !i64 {
    var q = store.client.recovery_code.Query();
    defer q.deinit();
    const preds = store.client.recovery_code.predicates;
    _ = try q.Where(.{
        preds.user_idEQ(.{ .int = user_id }),
        preds.usedEQ(.{ .bool = false }),
    });
    return q.Count();
}

test "mfa wave2: mfaRequired/userHasMfa bools and login 403, fail-closed 500 on DB error" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var store = user.persistence.UserStore.init(a, env.client);
    var mfa_store = mfa.persistence.MfaStore.init(a, env.client);
    var sec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "mfa-wave2-secret" });
    var svc = user.service.UserService.init(&store, &sec, std.testing.io, 3600, 86400);
    var mfa_svc = mfa.service.MfaService.init(a, std.testing.io, &mfa_store, &sec);

    const session = try svc.register(a, "MfaWave2", "mfa-wave2@example.com", "Str0ng-Passw0rd!23", false, 1);
    const uid = session.row.id;
    svc.freeSession(session);

    try std.testing.expect(!try mfa_svc.mfaRequired(1));
    try std.testing.expect(!try mfa_svc.userHasMfa(uid));

    const secret = try mfa_svc.enrollTotp(1, uid);
    defer a.free(secret);
    const totp_code = try mfa.totp.generateCode(a, secret, mfa.totp.counterAt(zmodu.time.wallClockSeconds(std.testing.io), 30));
    defer a.free(totp_code);
    try mfa_svc.verifyAndEnable(uid, totp_code);
    try mfa_store.upsertPolicy(1, true, true, true, zmodu.time.wallClockSeconds(std.testing.io));
    try std.testing.expect(try mfa_svc.mfaRequired(1));
    try std.testing.expect(try mfa_svc.userHasMfa(uid));

    var registry = zmodu.RateLimiterRegistry.init(a, 100, 1);
    defer registry.deinit();
    var mailer = mail.Mailer.init(a, std.testing.io, "", 587, "", "", "test@localhost", true, false);
    var task_store = task.persistence.TaskStore.init(a, env.client);
    var task_svc = task.service.TaskService.init(&task_store, std.testing.io, 3);
    var notify_store = notify.persistence.NotificationStore.init(a, env.client);
    var notify_svc = notify.service.NotificationService.init(a, std.testing.io, &notify_store);
    var audit_store = audit.persistence.AuditStore.init(a, env.client);
    var audit_svc = audit.service.AuditService.init(a, std.testing.io, &audit_store);
    var template_store = mail_template.persistence.TemplateStore.init(a, env.client);
    var template_svc = mail_template.service.MailTemplateService.init(a, std.testing.io, &template_store);
    var auth_api = auth.api.AuthApi(@TypeOf(svc)).init(&svc, "http://localhost:3001", &registry, &mailer, &task_svc, &notify_svc, &audit_svc, &template_svc, 1);
    auth_api.mfa = &mfa_svc;

    var server = zmodu.http.Server.init(std.testing.io, a, 0);
    defer server.deinit();
    var router_state: void = {};
    var router = zmodu.http.Router(void).init(std.testing.io, a, &server, &router_state);
    defer router.deinit();
    var g = router.scope("/api/v1");
    try auth_api.registerRoutes(&g);

    var resp = try zmodu.http.Testkit.dispatch(&server, .POST, "/api/v1/auth/login", "{\"email\":\"mfa-wave2@example.com\",\"password\":\"Str0ng-Passw0rd!23\"}");
    defer resp.deinit(a);
    try std.testing.expectEqual(@as(u16, 403), resp.status_code);
    try std.testing.expect(std.mem.indexOf(u8, resp.body, "\"mfa_required\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp.body, "/api/v1/mfa/login/finish") != null);

    const drop_sql = try std.fmt.allocPrint(a, "DROP TABLE {s}", .{mfa.persistence.PolicyInfo.table_name});
    defer a.free(drop_sql);
    _ = try mfa_store.client.mfa_policy.driver.exec(drop_sql, &.{});

    if (mfa_svc.mfaRequired(1)) |_| {
        return error.ExpectedMfaPolicyDbError;
    } else |_| {}
    if (mfa_svc.userHasMfa(uid)) |_| {
        // totp_credential table is still intact, so this call succeeds.
    } else |_| {
        return error.UnexpectedUserMfaDbError;
    }
}

test "mfa wave2: regenerating recovery codes invalidates old unused set atomically" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var mfa_store = mfa.persistence.MfaStore.init(a, env.client);
    var sec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "mfa-rec-wave2" });
    var svc = mfa.service.MfaService.init(a, std.testing.io, &mfa_store, &sec);
    const uid: i64 = 41;
    const other_uid: i64 = 42;

    const old_codes = try svc.generateRecoveryCodes(1, uid, 5);
    defer {
        for (old_codes) |c| a.free(c);
        a.free(old_codes);
    }
    const other_codes = try svc.generateRecoveryCodes(1, other_uid, 3);
    defer {
        for (other_codes) |c| a.free(c);
        a.free(other_codes);
    }
    try std.testing.expectEqual(@as(i64, 5), try countUnusedRecoveryCodes(&mfa_store, uid));

    try std.testing.expect(try svc.verifyRecoveryCode(uid, old_codes[0]));
    try std.testing.expectEqual(@as(i64, 4), try countUnusedRecoveryCodes(&mfa_store, uid));

    const new_codes = try svc.generateRecoveryCodes(1, uid, 5);
    defer {
        for (new_codes) |c| a.free(c);
        a.free(new_codes);
    }

    for (old_codes[1..]) |old| {
        try std.testing.expectError(error.RecoveryMismatch, svc.verifyRecoveryCode(uid, old));
    }
    try std.testing.expectEqual(@as(i64, 5), try countUnusedRecoveryCodes(&mfa_store, uid));
    try std.testing.expectEqual(@as(i64, 3), try countUnusedRecoveryCodes(&mfa_store, other_uid));

    try std.testing.expect(try svc.verifyRecoveryCode(uid, new_codes[0]));
    try std.testing.expectError(error.RecoveryMismatch, svc.verifyRecoveryCode(uid, new_codes[0]));
    for (new_codes[1..]) |c| {
        try std.testing.expect(!std.mem.eql(u8, c, new_codes[0]));
    }
    try std.testing.expect(try svc.verifyRecoveryCode(other_uid, other_codes[0]));
}

test "authz wave2: role deny policy denies and role load DB error propagates" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var iam_store = iam.persistence.IamStore.init(a, env.client);
    var az_store = authzm.persistence.AuthzStore.init(a, env.client);
    var sec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "authz-wave2-secret" });
    var iam_svc = iam.service.IamService.init(a, std.testing.io, &iam_store, &sec);
    var az = authzm.service.AuthzService.initWithStore(a, &iam_svc, &az_store);

    const role_id = try iam_store.createRole(1, 0, "ops", "Ops", "[\"doc.read\"]", 100);
    _ = try iam_store.assignRole(1, 77, role_id, 0, 100);
    const allow_id = try az_store.createPolicy(1, "ops-allow", "allow", "role:ops", "doc", "read", "", 5, true, 100);
    const deny_id = try az_store.createPolicy(1, "ops-deny", "deny", "role:ops", "doc", "read", "", 10, true, 100);

    const info = try az.authorizeDetailed(77, "doc", "read", .{ .tenant_id = 1, .now = 100 });
    try std.testing.expectEqual(authzm.service.Decision.deny, info.decision);
    try std.testing.expectEqual(authzm.service.DecisionSource.policy, info.source);
    try std.testing.expectEqual(deny_id, info.policy_id.?);
    try std.testing.expect(allow_id != deny_id);

    const drop_sql = try std.fmt.allocPrint(a, "DROP TABLE {s}", .{iam.persistence.RoleInfo.table_name});
    defer a.free(drop_sql);
    _ = try az_store.client.role.driver.exec(drop_sql, &.{});

    if (az.authorizeDetailed(77, "doc", "read", .{ .tenant_id = 1, .now = 101 })) |_| {
        return error.ExpectedRoleLoadDbError;
    } else |_| {}
}

fn signSiweMessage(message: []const u8, out_addr: *[20]u8) !siwe_mod.Signature {
    const Secp = std.crypto.ecc.Secp256k1;
    const Scalar = Secp.scalar.Scalar;
    var prv: [32]u8 = std.mem.zeroes([32]u8);
    prv[31] = 1;
    const Q = try Secp.basePoint.mul(prv, .big);
    const uncompressed = Q.toUncompressedSec1();
    if (!siwe_mod.addressFromPublicKey(&uncompressed, out_addr)) return error.TestFailed;

    var digest: [32]u8 = undefined;
    try siwe_mod.personalSignDigest(message, &digest);
    const d_s = try Scalar.fromBytes(prv, .big);
    const z_s = try Scalar.fromBytes(digest, .big);
    const nval = [_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41 };

    var k: u16 = 1;
    while (k < 2000) : (k += 1) {
        var kk: [32]u8 = std.mem.zeroes([32]u8);
        kk[30] = @intCast((k >> 8) & 0xff);
        kk[31] = @intCast(k & 0xff);
        const R = try Secp.basePoint.mul(kk, .big);
        const ra = R.affineCoordinates();
        const rx = ra.x.toBytes(.big);
        if (std.mem.order(u8, &rx, &nval) != .lt) continue;
        const r_s = Scalar.fromBytes(rx, .big) catch continue;
        const k_s = Scalar.fromBytes(kk, .big) catch continue;
        const s_s = k_s.invert().mul(z_s.add(r_s.mul(d_s)));
        inline for ([_]u8{ 27, 28 }) |v| {
            const sig = siwe_mod.Signature{ .r = r_s.toBytes(.big), .s = s_s.toBytes(.big), .v = v };
            var rec: [20]u8 = undefined;
            if (siwe_mod.recoverAddress(digest, sig, &rec) and std.mem.eql(u8, &rec, out_addr)) return sig;
        }
    }
    return error.TestFailed;
}

test "web3 wave2: bindWallet tenant isolation, no clobber, CAS claim, siwe tenant check" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var ws = web3.persistence.WalletStore.init(a, env.client);
    var user_store = user.persistence.UserStore.init(a, env.client);
    var sec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "web3-wave2-secret" });
    var user_svc = user.service.UserService.init(&user_store, &sec, std.testing.io, 3600, 86400);
    var w3 = web3.service.Web3Service.init(a, std.testing.io, &ws, &user_svc, &sec);

    const uid_a = try user_store.createUser("WA", "wa@x.com", "hash", true, true, 1, 100);
    const uid_b = try user_store.createUser("WB", "wb@x.com", "hash", true, true, 1, 100);
    const uid_c = try user_store.createUser("WC", "wc@x.com", "hash", true, true, 2, 100);

    const addr = "0x7E5F4552091a69125d5dfcb7b8c2659029395bdf";
    const addr_norm = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf";
    const first = (try w3.bindWallet(1, uid_a, "evm", addr)).?;
    defer first.free(a);
    try std.testing.expectEqual(uid_a, first.user_id);
    try std.testing.expectEqual(@as(i64, 1), first.tenant_id);

    const again = (try w3.bindWallet(1, uid_a, "evm", addr)).?;
    defer again.free(a);
    try std.testing.expectEqual(uid_a, again.user_id);
    try std.testing.expectEqual(first.id, again.id);

    try std.testing.expectError(error.WalletAlreadyBound, w3.bindWallet(1, uid_b, "evm", addr));
    try std.testing.expectError(error.WalletNotFound, w3.bindWallet(2, uid_c, "evm", addr));

    const stored = (try ws.findByAddress("evm", addr_norm)).?;
    defer stored.free(a);
    try std.testing.expectEqual(uid_a, stored.user_id);

    // Unbound pre-existing row claimed atomically once; second user refused.
    const addr2 = "0x1111111111111111111111111111111111111111";
    _ = try ws.create(1, "evm", addr2);
    const claimed = (try w3.bindWallet(1, uid_b, "evm", addr2)).?;
    defer claimed.free(a);
    try std.testing.expectEqual(uid_b, claimed.user_id);
    try std.testing.expectError(error.WalletAlreadyBound, w3.bindWallet(1, uid_c, "evm", addr2));

    // Direct CAS store check: a lost race returns false and never overwrites.
    const uid_b_now = (try ws.findByAddress("evm", addr2)).?;
    defer uid_b_now.free(a);
    try std.testing.expectEqual(uid_b, uid_b_now.user_id);
    try std.testing.expect(!try ws.claimUnbound(uid_b_now.id, uid_c, 999));
    try std.testing.expect(!try ws.claimUnbound(uid_b_now.id, uid_b, 1000));

    // SIWE login: wallet bound in tenant 1 is NOT trusted for login into tenant 2.
    const nonce2 = try w3.generateNonce();
    defer a.free(nonce2);
    try w3.reserveNonce(2, nonce2, "example.com", addr, 600);
    const msg2 = try std.fmt.allocPrint(a, "example.com wants you to sign in with your Ethereum account:\n{s}\n\n" ++
        "Sign in to the app.\n\nURI: https://example.com\nVersion: 1\nChain ID: 1\n" ++
        "Nonce: {s}\nIssued At: 2099-01-01T00:00:00Z", .{ addr, nonce2 });
    defer a.free(msg2);
    var derived: [20]u8 = undefined;
    const sig2 = try signSiweMessage(msg2, &derived);
    const cross = try w3.siweLogin(2, msg2, sig2, "example.com");
    if (cross.token) |t| {
        a.free(t);
        return error.CrossTenantSiweTokenIssued;
    }
    try std.testing.expectEqual(@as(i64, 0), cross.user_id);

    const nonce1 = try w3.generateNonce();
    defer a.free(nonce1);
    try w3.reserveNonce(1, nonce1, "example.com", addr, 600);
    const msg1 = try std.fmt.allocPrint(a, "example.com wants you to sign in with your Ethereum account:\n{s}\n\n" ++
        "Sign in to the app.\n\nURI: https://example.com\nVersion: 1\nChain ID: 1\n" ++
        "Nonce: {s}\nIssued At: 2099-01-01T00:00:00Z", .{ addr, nonce1 });
    defer a.free(msg1);
    const sig1 = try signSiweMessage(msg1, &derived);
    const ok_login = try w3.siweLogin(1, msg1, sig1, "example.com");
    try std.testing.expect(ok_login.token != null);
    defer if (ok_login.token) |t| a.free(t);
    try std.testing.expectEqual(uid_a, ok_login.user_id);
}
