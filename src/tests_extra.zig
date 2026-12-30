//! Additional unit tests split out from `tests.zig` to stay under the
//! per-file line budget (`zig build lint-size`).

const std = @import("std");
const zmodu = @import("zmodu");
const tests = @import("tests.zig");
const user = @import("modules/user/root.zig");
const iam = @import("modules/iam/root.zig");
const oauth = @import("modules/oauth/root.zig");
const eventstore = @import("modules/eventstore/root.zig");
const mfa = @import("modules/mfa/root.zig");
const mfa_totp = @import("modules/mfa/totp.zig");
const web3 = @import("modules/web3/root.zig");
const siwe_mod = @import("modules/web3/siwe.zig");
const agent = @import("modules/agent/root.zig");
const saml = @import("modules/saml/root.zig");
const authzm = @import("modules/authz/root.zig");
const cache_svc = @import("services/cache.zig");
const otlp = @import("services/otlp.zig");
const authorize_mw = @import("middleware/authorize.zig");

const openMemory = tests.openMemory;

test "saml: login ticket is single-use and assertion replay is rejected" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var store = saml.persistence.SamlStore.init(a, env.client);
    const now = zmodu.time.wallClockSeconds(std.testing.io);
    try store.createTicket(1, 7, "deadbeef", 42, "/", now + 60, now);
    const first = (try store.consumeTicket("deadbeef", now + 1)).?;
    defer first.free(a);
    try std.testing.expectEqual(@as(i64, 42), first.user_id);
    try std.testing.expect((try store.consumeTicket("deadbeef", now + 2)) == null);
    try store.createTicket(1, 7, "expired", 42, "/", now - 1, now);
    try std.testing.expect((try store.consumeTicket("expired", now)) == null);
    try std.testing.expect(try store.claimAssertion(1, 7, "_assert-1", now + 60, now));
    try std.testing.expect(!(try store.claimAssertion(1, 7, "_assert-1", now + 60, now)));
}

test "eventstore: user facts append and projection produces read model" {
    const allocator = std.testing.allocator;
    var env = try openMemory(allocator);
    defer env.deinit();
    var store = user.persistence.UserStore.init(allocator, env.client);
    var event_store = eventstore.persistence.EventStore.init(allocator, env.client);
    var sec = zmodu.security.AppSecurity.init(allocator, std.testing.io, .{ .jwt_secret = "event-test" });
    var svc = user.service.UserService.init(&store, &sec, std.testing.io, 3600, 86400);
    const projs = [_]eventstore.service.Projection{.{
        .name = "users_activity",
        .run = eventstore.user_projection.project,
    }};
    var event_svc = eventstore.service.EventService.init(allocator, std.testing.io, &event_store, &projs);
    svc.bindEventService(&event_svc);

    const session = try svc.register(allocator, "Evt", "evt@example.com", "Str0ng-Passw0rd!23", false, 1);
    defer svc.freeSession(session);
    try std.testing.expectEqual(@as(i64, 1), try event_store.allCount());

    try event_svc.project();
    const pos = try event_store.getPosition("users_activity");
    try std.testing.expect(pos >= 1);
    const stream = try event_store.streamOf("user", "1");
    defer {
        for (stream) |r| r.free(allocator);
        allocator.free(stream);
    }
    try std.testing.expectEqual(@as(usize, 1), stream.len);
    try std.testing.expectEqualStrings("user.registered", stream[0].event_type);
}

test "authz: middleware maps HTTP methods to actions" {
    try std.testing.expectEqualStrings("read", authorize_mw.actionFor(.GET));
    try std.testing.expectEqualStrings("read", authorize_mw.actionFor(.HEAD));
    try std.testing.expectEqualStrings("browse", authorize_mw.actionFor(.OPTIONS));
    try std.testing.expectEqualStrings("write", authorize_mw.actionFor(.POST));
    try std.testing.expectEqualStrings("write", authorize_mw.actionFor(.PUT));
    try std.testing.expectEqualStrings("write", authorize_mw.actionFor(.DELETE));
}

test "session: password login records an IAM session row" {
    const allocator = std.testing.allocator;
    var env = try openMemory(allocator);
    defer env.deinit();
    var store = user.persistence.UserStore.init(allocator, env.client);
    var iam_store = iam.persistence.IamStore.init(allocator, env.client);
    var sec = zmodu.security.AppSecurity.init(allocator, std.testing.io, .{ .jwt_secret = "session-test" });
    var user_svc = user.service.UserService.init(&store, &sec, std.testing.io, 3600, 86400);
    var iam_svc = iam.service.IamService.init(allocator, std.testing.io, &iam_store, &sec);
    user_svc.bindIamService(&iam_svc);
    user_svc.setSessionContext(.{ .device_id = "dev-1", .ip = "127.0.0.1", .user_agent = "test" });

    const session = try user_svc.register(allocator, "Sess", "sess@example.com", "Str0ng-Passw0rd!23", false, 1);
    defer user_svc.freeSession(session);
    try std.testing.expect(session.session_id > 0);
    const row = (try iam_svc.getSession(session.session_id)).?;
    defer row.free(allocator);
    try std.testing.expectEqualStrings("dev-1", row.device_id);
    try std.testing.expectEqualStrings("password", row.auth_method);
}

test "iam: organization create + project scoping" {
    const allocator = std.testing.allocator;
    var env = try openMemory(allocator);
    defer env.deinit();
    var iam_store = iam.persistence.IamStore.init(allocator, env.client);
    var sec = zmodu.security.AppSecurity.init(allocator, std.testing.io, .{ .jwt_secret = "secret" });
    var iam_svc = iam.service.IamService.init(allocator, std.testing.io, &iam_store, &sec);

    const org = try iam_svc.createOrganization(1, "Life++", "community", "life.plus");
    const p1 = try iam_svc.createProject(1, org, "LifeApp", "");
    const proj = (try iam_svc.getProject(p1)).?;
    proj.free(allocator);
    try std.testing.expectEqual(org, proj.org_id);

    var list = try iam_svc.listOrganizations(1, 50, 1);
    defer list.free(allocator);
    try std.testing.expectEqual(@as(i64, 1), list.total);
    try std.testing.expectEqualStrings("Life++", list.items[0].name);
}

test "mfa: totp generate + verify round-trip" {
    const allocator = std.testing.allocator;
    // RFC 4648 base32 round-trip: "Hello" -> "JBSWY3DP"
    const enc = try mfa_totp.base32Encode(allocator, "Hello");
    defer allocator.free(enc);
    try std.testing.expectEqualStrings("JBSWY3DP", enc);
    const dec = try mfa_totp.base32Decode(allocator, "JBSWY3DP");
    defer allocator.free(dec);
    try std.testing.expectEqualStrings("Hello", dec);

    // Generate a code at a fixed counter and verify it (window 0).
    const counter: u64 = 12345;
    const code = try mfa_totp.generateCode(allocator, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", counter);
    defer allocator.free(code);
    try std.testing.expect(code.len == 6);
    try std.testing.expect(try mfa_totp.verify(allocator, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", code, counter, 0));
    try std.testing.expect(!try mfa_totp.verify(allocator, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "000000", counter + 1000, 0));
}

test "mfa: enroll -> verify -> enable -> second-factor login" {
    const allocator = std.testing.allocator;
    var env = try openMemory(allocator);
    defer env.deinit();
    var mfa_store = mfa.persistence.MfaStore.init(allocator, env.client);
    var sec = zmodu.security.AppSecurity.init(allocator, std.testing.io, .{ .jwt_secret = "mfa-secret" });
    var svc = mfa.service.MfaService.init(allocator, std.testing.io, &mfa_store, &sec);
    const user_id: i64 = 7;

    const secret = try svc.enrollTotp(1, user_id);
    defer allocator.free(secret);
    try std.testing.expect(secret.len > 0);

    // Generate a valid code for the current time step and enable TOTP.
    const now = zmodu.time.wallClockSeconds(std.testing.io);
    const counter = mfa.totp.counterAt(now, 30);
    const code = try mfa.totp.generateCode(allocator, secret, counter);
    defer allocator.free(code);

    try svc.verifyAndEnable(user_id, code);
    try std.testing.expect(try svc.userHasMfa(user_id));

    // A fresh code at login time verifies as a second factor.
    const now2 = zmodu.time.wallClockSeconds(std.testing.io);
    const c2 = mfa.totp.counterAt(now2, 30);
    const code2 = try mfa.totp.generateCode(allocator, secret, c2);
    defer allocator.free(code2);
    try std.testing.expect(try svc.verifyTotp(user_id, code2));
    try std.testing.expect(!try svc.verifyTotp(user_id, "999999"));
}

test "mfa: recovery codes issue, verify, single-use" {
    const allocator = std.testing.allocator;
    var env = try openMemory(allocator);
    defer env.deinit();
    var mfa_store = mfa.persistence.MfaStore.init(allocator, env.client);
    var sec = zmodu.security.AppSecurity.init(allocator, std.testing.io, .{ .jwt_secret = "mfa-secret" });
    var svc = mfa.service.MfaService.init(allocator, std.testing.io, &mfa_store, &sec);
    const user_id: i64 = 9;

    const codes = try svc.generateRecoveryCodes(1, user_id, 5);
    defer {
        for (codes) |c| allocator.free(c);
        allocator.free(codes);
    }
    try std.testing.expectEqual(@as(usize, 5), codes.len);
    try std.testing.expect(codes[0].len > 0);

    // The first code verifies and is consumed.
    try std.testing.expect(try svc.verifyRecoveryCode(user_id, codes[0]));
    // Reusing it fails (single use).
    try std.testing.expectError(error.RecoveryMismatch, svc.verifyRecoveryCode(user_id, codes[0]));
    // Every code is distinct.
    try std.testing.expect(!std.mem.eql(u8, codes[0], codes[1]));
}

test "mfa: idp config parse + build authorize link" {
    const allocator = std.testing.allocator;
    var env = try openMemory(allocator);
    defer env.deinit();
    var mfa_store = mfa.persistence.MfaStore.init(allocator, env.client);
    var idp_svc = mfa.idp.IdpService.init(allocator, &mfa_store);

    const config_json = "{\"name\":\"Google\",\"type\":\"oidc\",\"authorize_url\":\"https://accounts.google.com/o/oauth2/v2/auth\",\"client_id\":\"abc123\",\"redirect_uri\":\"https://idp.local/cb\",\"scope\":\"openid profile email\"}";
    const url = try idp_svc.buildAuthorizeUrl(config_json, "st1", null);
    defer allocator.free(url);
    try std.testing.expect(std.mem.indexOf(u8, url, "accounts.google.com") != null);
    try std.testing.expect(std.mem.indexOf(u8, url, "client_id=abc123") != null);
    try std.testing.expect(std.mem.indexOf(u8, url, "state=st1") != null);

    // Persist + list round-trip.
    _ = try idp_svc.create(1, "Google", "oidc", config_json, 0);
    const rows = try idp_svc.list(1);
    defer {
        for (rows) |r| r.free(allocator);
        allocator.free(rows);
    }
    try std.testing.expectEqual(@as(usize, 1), rows.len);
    try std.testing.expectEqualStrings("Google", rows[0].name);
}

test "mfa: policy require_mfa + user capability" {
    const allocator = std.testing.allocator;
    var env = try openMemory(allocator);
    defer env.deinit();
    var mfa_store = mfa.persistence.MfaStore.init(allocator, env.client);
    var sec = zmodu.security.AppSecurity.init(allocator, std.testing.io, .{ .jwt_secret = "mfa-secret" });
    var svc = mfa.service.MfaService.init(allocator, std.testing.io, &mfa_store, &sec);

    // Default: MFA not required.
    try std.testing.expect(!try svc.mfaRequired(1));

    // Enable require_mfa via policy upsert.
    try mfa_store.upsertPolicy(1, true, true, true, zmodu.time.wallClockSeconds(std.testing.io));
    try std.testing.expect(try svc.mfaRequired(1));
    try std.testing.expect(!try svc.userHasMfa(5));

    // Enrolling + enabling TOTP makes the user MFA-capable.
    const secret = try svc.enrollTotp(1, 5);
    defer allocator.free(secret);
    const counter = mfa.totp.counterAt(zmodu.time.wallClockSeconds(std.testing.io), 30);
    const code = try mfa.totp.generateCode(allocator, secret, counter);
    defer allocator.free(code);
    try svc.verifyAndEnable(5, code);
    try std.testing.expect(try svc.userHasMfa(5));
}

test "web3: siwe address derivation (privkey 1 -> known address)" {
    _ = std.testing.allocator;
    const Secp = std.crypto.ecc.Secp256k1;

    var prv: [32]u8 = std.mem.zeroes([32]u8);
    prv[31] = 1;
    const Q = try Secp.basePoint.mul(prv, .big);
    const uncompressed = Q.toUncompressedSec1();
    var addr: [20]u8 = undefined;
    try std.testing.expect(siwe_mod.addressFromPublicKey(&uncompressed, &addr));

    // The well-known address for private key 1.
    const expected_hex = "7e5f4552091a69125d5dfcb7b8c2659029395bdf";
    const hex = "0123456789abcdef";
    var b: [41]u8 = undefined;
    for (addr, 0..) |bb, i| {
        b[i * 2] = hex[bb >> 4];
        b[i * 2 + 1] = hex[bb & 0xf];
    }
    try std.testing.expectEqualStrings(expected_hex, b[0..40]);
}

test "web3: ecdsa sign -> recover round-trip matches wallet address" {
    _ = std.testing.allocator;
    const Secp = std.crypto.ecc.Secp256k1;

    var prv: [32]u8 = std.mem.zeroes([32]u8);
    prv[31] = 1;
    // The signer's true address.
    const Q = try Secp.basePoint.mul(prv, .big);
    var true_addr: [20]u8 = undefined;
    _ = siwe_mod.addressFromPublicKey(&(Q.toUncompressedSec1()), &true_addr);

    // Pick an ephemeral k whose R.x < n so recovery is unambiguous.
    const nval = [_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41 };
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha3.Keccak256.hash("web3 siwe test message", &digest, .{});

    var matched = false;
    var k: u16 = 1;
    while (k < 200 and !matched) : (k += 1) {
        var kk: [32]u8 = std.mem.zeroes([32]u8);
        kk[30] = @intCast((k >> 8) & 0xff);
        kk[31] = @intCast(k & 0xff);
        const R = try Secp.basePoint.mul(kk, .big);
        const ra = R.affineCoordinates();
        const rx = ra.x.toBytes(.big);
        if (std.mem.order(u8, &rx, &nval) != .lt) continue;
        // Sign: r = x (mod n, no reduction), s = k^-1(z + r*d)
        const r_scalar = Secp.scalar.Scalar.fromBytes(rx, .big) catch continue;
        const d_scalar = (Secp.scalar.Scalar.fromBytes(digest, .big) catch continue);
        const k_scalar = (Secp.scalar.Scalar.fromBytes(kk, .big) catch continue);
        const kinv = k_scalar.invert();
        const prv_s = (Secp.scalar.Scalar.fromBytes(prv, .big) catch continue);
        const s_val = kinv.mul(d_scalar.add(r_scalar.mul(prv_s)));
        const odd = (ra.y.toBytes(.big)[31] & 1) == 1;
        const sig = siwe_mod.Signature{ .r = r_scalar.toBytes(.big), .s = s_val.toBytes(.big), .v = if (odd) @as(u8, 28) else 27 };
        var rec: [20]u8 = undefined;
        if (siwe_mod.recoverAddress(digest, sig, &rec)) {
            if (std.mem.eql(u8, &rec, &true_addr)) matched = true;
        }
    }
    try std.testing.expect(matched);
}

test "web3: wallet store create/find/bind" {
    const allocator = std.testing.allocator;
    var env = try openMemory(allocator);
    defer env.deinit();
    var ws = web3.persistence.WalletStore.init(allocator, env.client);
    const id = try ws.create(1, "evm", "0xabc123");
    const row_opt = try ws.findByAddress("evm", "0xabc123");
    const row = row_opt orelse return error.TestFailed;
    row.free(allocator);
    try std.testing.expectEqual(id, row.id);
    try std.testing.expectEqual(@as(i64, 0), row.user_id);
    try ws.bindUser(id, 7, 200);
    const bound = (try ws.findByAddress("evm", "0xabc123")).?;
    bound.free(allocator);
    try std.testing.expectEqual(@as(i64, 7), bound.user_id);
}

test "agent: create, capability check, expire, token issuance" {
    const allocator = std.testing.allocator;
    var env = try openMemory(allocator);
    defer env.deinit();
    var a_store = agent.persistence.AgentStore.init(allocator, env.client);
    var user_store = user.persistence.UserStore.init(allocator, env.client);
    var sec = zmodu.security.AppSecurity.init(allocator, std.testing.io, .{ .jwt_secret = "agent-secret" });
    var user_svc = user.service.UserService.init(&user_store, &sec, std.testing.io, 3600, 86400);
    _ = try user_store.createUser("Owner", "o@x.com", "hash", false, true, 1, 100);
    var a_svc = agent.service.AgentService.init(allocator, std.testing.io, &a_store, &user_svc, &sec, "http://iam.local");
    const now = zmodu.time.wallClockSeconds(std.testing.io);

    const aid = try a_svc.createAgent(1, 1, "treasury-bot", "reads balances", "[\"wallet.balance\",\"swap.execute\"]", "[\"read:wallet\",\"write:swap\"]", 500, 86400, now + 3600);

    const row = (try a_svc.getAgent(aid)).?;
    defer row.free(allocator);
    try std.testing.expect(a_svc.isUsable(row, now));
    try std.testing.expect(a_svc.hasCapability(row, "wallet.balance"));
    try std.testing.expect(!a_svc.hasCapability(row, "admin.delete"));

    // Expired agent is unusable and yields no token.
    try std.testing.expect(!a_svc.isUsable(row, now + 7200));

    // Token issuance for the active agent carries sub=agent_<id> and actor=owner.
    const token_opt = try a_svc.issueAgentToken(aid, 60);
    const token = token_opt orelse return error.TestFailed;
    defer allocator.free(token);
    const payload = try oauth.jwt.verify(allocator, sec.module.jwt_secret, token);
    defer allocator.free(payload);
    try std.testing.expect(std.mem.indexOf(u8, payload, "\"sub\":\"agent_") != null);
    try std.testing.expect(std.mem.indexOf(u8, payload, "\"actor\":\"1\"") != null);
}

test "agent: session revocation after agent deactivated" {
    const allocator = std.testing.allocator;
    var env = try openMemory(allocator);
    defer env.deinit();
    var a_store = agent.persistence.AgentStore.init(allocator, env.client);
    var user_store = user.persistence.UserStore.init(allocator, env.client);
    var sec = zmodu.security.AppSecurity.init(allocator, std.testing.io, .{ .jwt_secret = "agent-secret" });
    var user_svc = user.service.UserService.init(&user_store, &sec, std.testing.io, 3600, 86400);
    var a_svc = agent.service.AgentService.init(allocator, std.testing.io, &a_store, &user_svc, &sec, "http://iam.local");

    const aid = try a_svc.createAgent(1, 2, "bot", "", "[]", "[]", 0, 86400, 0);
    const tok = (try a_svc.issueAgentToken(aid, 60)).?;
    defer allocator.free(tok);
    // Deactivating makes the agent unusable, so no future tokens are issued.
    const now = zmodu.time.wallClockSeconds(std.testing.io);
    try a_store.setActive(aid, false, now);
    const row = (try a_svc.getAgent(aid)).?;
    row.free(allocator);
    try std.testing.expect(!a_svc.isUsable(row, now));
    try std.testing.expect((try a_svc.issueAgentToken(aid, 60)) == null);
}

test "web3: EIP-4361 message parsing extracts domain/address/nonce" {
    const a = std.testing.allocator;
    const message = "example.com wants you to sign in with your Ethereum account:\n0xAbCdEf0123456789aBcDeF0123456789AbCdEf01\n\nI am a statement.\nURI: https://example.com/login\nVersion: 1\nChain ID: 1\nNonce: abc123def\nIssued At: 2024-01-15T10:00:00Z\nExpiration Time: 2099-01-15T10:00:00Z\nNot Before: 2024-01-01T00:00:00Z\nResources:\n- https://example.com/api\n- https://example.com/data";
    const m = web3.siwe_message.parse(a, message) catch return error.TestFailed;
    defer m.free(a);
    try std.testing.expectEqualStrings("example.com", m.domain);
    try std.testing.expectEqualStrings("0xAbCdEf0123456789aBcDeF0123456789AbCdEf01", m.address);
    try std.testing.expectEqualStrings("abc123def", m.nonce);
    try std.testing.expectEqualStrings("https://example.com/login", m.uri);
    try std.testing.expectEqual(@as(u8, 1), m.version);
    try std.testing.expectEqual(@as(i64, 1), m.chain_id);
    try std.testing.expect(m.statement != null);
    try std.testing.expect(m.expiration_time != null);
    try std.testing.expectEqual(@as(usize, 2), m.resources.len);
}

test "web3: SIWE nonce single-use reserve + consume" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var ws = web3.persistence.WalletStore.init(a, env.client);
    _ = try ws.reserveNonce(1, "nonce-xyz", "example.com", "0xabc", 0, 100);
    const r1 = try ws.consumeNonce(1, "nonce-xyz", "example.com", "0xabc", 100);
    try std.testing.expect(r1 != null);
    defer if (r1) |row| row.free(a);
    const r2 = try ws.consumeNonce(1, "nonce-xyz", "example.com", "0xabc", 100);
    try std.testing.expect(r2 == null);
}

test "agent: budget ledger consume/resume/remaining" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var a_store = agent.persistence.AgentStore.init(a, env.client);
    var user_store = user.persistence.UserStore.init(a, env.client);
    var sec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "agent-budget" });
    var user_svc = user.service.UserService.init(&user_store, &sec, std.testing.io, 3600, 86400);
    _ = try user_store.createUser("Owner", "o@x.com", "hash", false, true, 1, 100);
    var a_svc = agent.service.AgentService.init(a, std.testing.io, &a_store, &user_svc, &sec, "http://iam.local");
    const now = zmodu.time.wallClockSeconds(std.testing.io);
    const aid = try a_svc.createAgent(1, 1, "budget-bot", "", "[]", "[]", 100, 86400, 0);
    const row = (try a_svc.getAgent(aid)).?;
    defer row.free(a);
    try std.testing.expectEqual(@as(i64, 100), try a_svc.remainingBudget(row, now));
    try std.testing.expectEqual(@as(i64, 60), try a_svc.consumeBudget(row, 40, now));
    try std.testing.expectError(error.InsufficientBudget, a_svc.consumeBudget(row, 70, now));
    try a_svc.resumeBudget(row, 10, now);
    try std.testing.expectEqual(@as(i64, 70), try a_svc.remainingBudget(row, now));
}

test "agent: token includes budget_remaining claim" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var a_store = agent.persistence.AgentStore.init(a, env.client);
    var user_store = user.persistence.UserStore.init(a, env.client);
    var sec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "agent-budget" });
    var user_svc = user.service.UserService.init(&user_store, &sec, std.testing.io, 3600, 86400);
    _ = try user_store.createUser("Owner", "o@x.com", "hash", false, true, 1, 100);
    var a_svc = agent.service.AgentService.init(a, std.testing.io, &a_store, &user_svc, &sec, "http://iam.local");
    const aid = try a_svc.createAgent(1, 1, "budget-bot", "", "[]", "[]", 100, 86400, 0);
    const tok = (try a_svc.issueAgentToken(aid, 60)).?;
    defer a.free(tok);
    const payload = try oauth.jwt.verify(a, sec.module.jwt_secret, tok);
    defer a.free(payload);
    try std.testing.expect(std.mem.indexOf(u8, payload, "\"budget_remaining\":100") != null);
}

test "web3: personalSignDigest uses the 0x19 EIP-191 prefix byte" {
    var digest: [32]u8 = undefined;
    try siwe_mod.personalSignDigest("test", &digest);
    // Independent: keccak256(0x19 ++ "Ethereum Signed Message:\n" ++ "4" ++ "test")
    const header = "Ethereum Signed Message:\n";
    var buf: [128]u8 = undefined;
    var off: usize = 0;
    buf[off] = 0x19;
    off += 1;
    @memcpy(buf[off..][0..header.len], header);
    off += header.len;
    buf[off] = '4';
    off += 1;
    const msg = "test";
    @memcpy(buf[off..][0..msg.len], msg);
    off += msg.len;
    var expect: [32]u8 = undefined;
    std.crypto.hash.sha3.Keccak256.hash(buf[0..off], &expect, .{});
    try std.testing.expectEqualSlices(u8, &expect, &digest);
}

test "user: Argon2id hashes verify and legacy PBKDF2 stays readable" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var store = user.persistence.UserStore.init(a, env.client);
    var sec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "argon-user" });
    var svc = user.service.UserService.init(&store, &sec, std.testing.io, 3600, 86400);

    // Legacy PBKDF2 hash (what hashPassword produced) still verifies.
    const legacy = try sec.module.hashPassword("Legacy-Passw0rd!23");
    defer sec.module.allocator.free(legacy);
    try std.testing.expect(try svc.verifyUserPassword("Legacy-Passw0rd!23", legacy));

    // Opt in: new user password is Argon2id PHC and verifies through the service.
    svc.argon2id = true;
    const session = try svc.register(a, "Argon", "argon@example.com", "Unrelated-Passw0rd!23", false, 1);
    defer svc.freeSession(session);
    const stored = (try store.getPasswordHashById(session.row.id)).?;
    defer a.free(stored);
    try std.testing.expect(std.mem.startsWith(u8, stored, "$argon2id$v=19$"));
    try std.testing.expect(try svc.verifyUserPassword("Unrelated-Passw0rd!23", stored));
    try std.testing.expect(!try svc.verifyUserPassword("wrong", stored));
}

test "web3: DID derivation and multi-chain address validation" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var wallet_store = web3.persistence.WalletStore.init(a, env.client);
    var user_store = user.persistence.UserStore.init(a, env.client);
    var sec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "did-secret" });
    var user_svc = user.service.UserService.init(&user_store, &sec, std.testing.io, 3600, 86400);
    var w3 = web3.service.Web3Service.init(a, std.testing.io, &wallet_store, &user_svc, &sec);

    const evm = "0x1234567890abcdef1234567890abcdef12345678";
    try std.testing.expect(web3.service.Web3Service.validAddress("evm", evm));
    try std.testing.expect(!web3.service.Web3Service.validAddress("evm", "0xzz"));
    try std.testing.expect(web3.service.Web3Service.validAddress("solana", "So11111111111111111111111111111111111111112"));
    try std.testing.expect(!web3.service.Web3Service.validAddress("solana", "0OIl"));
    try std.testing.expect(web3.service.Web3Service.validAddress("btc", "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"));

    const did = try w3.didForWallet("evm", evm);
    defer a.free(did);
    try std.testing.expectEqualStrings("did:zasdoor:evm:0x1234567890abcdef1234567890abcdef12345678", did);

    const uid = try user_store.createUser("DidUser", "did@x.com", "hash", false, false, 1, 100);
    const bound = (try w3.bindWallet(1, uid, "evm", evm)).?;
    defer bound.free(a);
    const wallets = try wallet_store.listForUser(uid);
    defer {
        for (wallets) |r| r.free(a);
        a.free(wallets);
    }
    try std.testing.expectEqual(@as(usize, 1), wallets.len);
}

test "web3: siweLogin binds wallet then issues JWT (full flow)" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var wallet_store = web3.persistence.WalletStore.init(a, env.client);
    var user_store = user.persistence.UserStore.init(a, env.client);
    var sec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "siwe-secret" });
    var user_svc = user.service.UserService.init(&user_store, &sec, std.testing.io, 3600, 86400);
    const uid = try user_store.createUser("WalletUser", "w@x.com", "hash", true, true, 1, 100);
    var w3 = web3.service.Web3Service.init(a, std.testing.io, &wallet_store, &user_svc, &sec);

    // Privkey 1 -> known address (stored normalized lowercase).
    const addr = "0x7E5F4552091a69125d5dfcb7b8c2659029395bdf";
    const bound = (try w3.bindWallet(1, uid, "evm", addr)).?;
    bound.free(a);
    const stored = (try wallet_store.findByAddress("evm", "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf")).?;
    stored.free(a);
    try std.testing.expectEqual(uid, stored.user_id);

    // Nonce + message.
    const nonce = try w3.generateNonce();
    defer a.free(nonce);
    try w3.reserveNonce(1, nonce, "example.com", addr, 600);
    const message = try std.fmt.allocPrint(a, "example.com wants you to sign in with your Ethereum account:\n{s}\n\n" ++
        "Sign in to the app.\n\nURI: https://example.com\nVersion: 1\nChain ID: 1\n" ++
        "Nonce: {s}\nIssued At: 2099-01-01T00:00:00Z", .{ addr, nonce });
    defer a.free(message);

    // EIP-191 digest + sign with privkey 1.
    var digest: [32]u8 = undefined;
    siwe_mod.personalSignDigest(message, &digest) catch return error.TestFailed;
    const Secp = std.crypto.ecc.Secp256k1;
    var prv: [32]u8 = std.mem.zeroes([32]u8);
    prv[31] = 1;
    const nval = [_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41 };
    const true_addr = [_]u8{ 0x7e, 0x5f, 0x45, 0x52, 0x09, 0x1a, 0x69, 0x12, 0x5d, 0x5d, 0xfc, 0xb7, 0xb8, 0xc2, 0x65, 0x90, 0x29, 0x39, 0x5b, 0xdf };
    var sig: web3.service.Signature = undefined;
    var found = false;
    var k: u16 = 1;
    while (k < 2000 and !found) : (k += 1) {
        var kk: [32]u8 = std.mem.zeroes([32]u8);
        kk[30] = @intCast((k >> 8) & 0xff);
        kk[31] = @intCast(k & 0xff);
        const R = try Secp.basePoint.mul(kk, .big);
        const ra = R.affineCoordinates();
        const rx = ra.x.toBytes(.big);
        if (std.mem.order(u8, &rx, &nval) != .lt) continue;
        const r_scalar = Secp.scalar.Scalar.fromBytes(rx, .big) catch continue;
        const d_scalar = Secp.scalar.Scalar.fromBytes(digest, .big) catch continue;
        const k_scalar = Secp.scalar.Scalar.fromBytes(kk, .big) catch continue;
        const s_val = k_scalar.invert().mul(d_scalar.add(r_scalar.mul((Secp.scalar.Scalar.fromBytes(prv, .big) catch continue))));
        const odd = (ra.y.toBytes(.big)[31] & 1) == 1;
        const r_fe = Secp.Fe.fromBytes(rx, .big) catch continue;
        const r_y = Secp.recoverY(r_fe, odd) catch continue;
        const Rp = Secp.fromAffineCoordinates(.{ .x = r_fe, .y = r_y }) catch continue;
        const sR = Rp.mul(s_val.toBytes(.big), .big) catch continue;
        const eG = Secp.basePoint.mul(digest, .big) catch continue;
        const Q = sR.sub(eG).mul(r_scalar.invert().toBytes(.big), .big) catch continue;
        const qa = Q.affineCoordinates();
        var qx: [32]u8 = undefined;
        var qy: [32]u8 = undefined;
        qx = qa.x.toBytes(.big);
        qy = qa.y.toBytes(.big);
        var qbuf: [64]u8 = undefined;
        @memcpy(qbuf[0..32], &qx);
        @memcpy(qbuf[32..64], &qy);
        var qhash: [32]u8 = undefined;
        std.crypto.hash.sha3.Keccak256.hash(&qbuf, &qhash, .{});
        if (!std.mem.eql(u8, qhash[12..32], &true_addr)) continue;
        sig = .{ .r = r_scalar.toBytes(.big), .s = s_val.toBytes(.big), .v = if (odd) @as(u8, 28) else 27 };
        found = true;
    }
    try std.testing.expect(found);

    // siweLogin: verify + nonce consume + wallet lookup + JWT.
    const login = try w3.siweLogin(1, message, sig, "example.com");
    try std.testing.expect(login.token != null);
    defer if (login.token) |t| a.free(t);
    try std.testing.expectEqual(uid, login.user_id);
    // Nonce is single-use: a second login attempt fails on the nonce.
    try std.testing.expectError(error.NonceUnavailable, w3.siweLogin(1, message, sig, "example.com"));
}

test "authz: auth code and federated state are CAS-consumed once" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var iam_store = iam.persistence.IamStore.init(a, env.client);
    var mfa_store = mfa.persistence.MfaStore.init(a, env.client);
    const now: i64 = 1_000;
    const id = try iam_store.createAuthCode(1, 7, 42, "hash", "https://app/cb", "openid", "", "", "", now + 60, now);
    try std.testing.expect(try iam_store.consumeAuthCode(id, now));
    try std.testing.expect(!(try iam_store.consumeAuthCode(id, now + 1)));
    const state_id = try mfa_store.createFederatedState(1, 7, "cas-state", "/", now + 60, now);
    _ = state_id;
    const row = (try mfa_store.findFederatedState("cas-state")).?;
    defer row.free(a);
    try std.testing.expect(try mfa_store.markFederatedStateUsed(row.id, now));
    try std.testing.expect(!(try mfa_store.markFederatedStateUsed(row.id, now + 1)));
}

test "perf & security: tokenVersion cache invalidates on bump and authz cache/tenant isolation works" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var cache = cache_svc.CacheService.init(a, std.testing.io, 128, 300);
    defer cache.deinit();

    // 1. UserStore token_version caches on read and invalidates immediately on bump.
    var ustore = user.persistence.UserStore.init(a, env.client);
    ustore.cache = &cache;
    const uid = try ustore.createUser("Cached", "cached@example.com", "hash", true, false, 1, 100);
    try std.testing.expectEqual(@as(?i64, 0), try ustore.getTokenVersion(uid));
    try std.testing.expect(cache.count() >= 1);
    try ustore.bumpTokenVersion(uid, 200);
    try std.testing.expectEqual(@as(?i64, 1), try ustore.getTokenVersion(uid));

    // 2. AuthzStore caches enabled policies, invalidates on write, and enforces tenant scoping.
    var az_store = authzm.persistence.AuthzStore.init(a, env.client);
    az_store.cache = &cache;
    const p1 = try az_store.createPolicy(1, "t1-deny", "deny", "*", "/secret", "read", "", 10, true, 100);
    const p2 = try az_store.createPolicy(2, "t2-allow", "allow", "*", "/secret", "read", "", 10, true, 100);
    const enabled1 = try az_store.listEnabledPolicies();
    defer {
        for (enabled1) |p| p.free(a);
        a.free(enabled1);
    }
    try std.testing.expectEqual(@as(usize, 2), enabled1.len);

    // Tenant 1 cannot update or delete Tenant 2's policy.
    try std.testing.expect(!(try az_store.updatePolicyForTenant(p2, 1, .{ .enabled = false }, 101)));
    try std.testing.expect(!(try az_store.deletePolicyForTenant(p2, 1)));
    const t1_list = try az_store.listPoliciesForTenant(1);
    defer {
        for (t1_list) |p| p.free(a);
        a.free(t1_list);
    }
    try std.testing.expectEqual(@as(usize, 1), t1_list.len);
    try std.testing.expectEqual(p1, t1_list[0].id);

    // Deleting p1 invalidates the cached enabled policy list.
    try std.testing.expect(try az_store.deletePolicyForTenant(p1, 1));
    const enabled2 = try az_store.listEnabledPolicies();
    defer {
        for (enabled2) |p| p.free(a);
        a.free(enabled2);
    }
    try std.testing.expectEqual(@as(usize, 1), enabled2.len);
    try std.testing.expectEqual(p2, enabled2[0].id);

    // 3. Hot-path record_unknown=false skips DB write for unpolicied unknown decisions.
    var iam_store = iam.persistence.IamStore.init(a, env.client);
    var sec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "az-test" });
    var iam_svc = iam.service.IamService.init(a, std.testing.io, &iam_store, &sec);
    var az_svc = authzm.service.AuthzService.initWithStore(a, &iam_svc, &az_store);
    const unk = try az_svc.authorizeDetailed(uid, "/unmatched", "read", .{ .tenant_id = 1, .now = 102, .record_unknown = false });
    try std.testing.expectEqual(authzm.service.Decision.unknown, unk.decision);
    const decs0 = try az_store.listDecisionsForTenant(1, 10);
    defer {
        for (decs0) |d| d.free(a);
        a.free(decs0);
    }
    try std.testing.expectEqual(@as(usize, 0), decs0.len);

    // Matched policy is still recorded even when record_unknown=false.
    const hit = try az_svc.authorizeDetailed(uid, "/secret", "read", .{ .tenant_id = 2, .now = 103, .record_unknown = false });
    try std.testing.expectEqual(authzm.service.Decision.allow, hit.decision);
    const decs2 = try az_store.listDecisionsForTenant(2, 10);
    defer {
        for (decs2) |d| d.free(a);
        a.free(decs2);
    }
    try std.testing.expectEqual(@as(usize, 1), decs2.len);

    // 4. SAML URL encoding + OTLP payload escaping smoke checks.
    const enc = try saml.api.urlEncodeComponent(a, "a+b/c=");
    defer a.free(enc);
    try std.testing.expectEqualStrings("a%2Bb%2Fc%3D", enc);
    const payload = try otlp.buildPayload(a, "svc", "tid", "GET", "/x\"y", 200, 99);
    defer a.free(payload);
    try std.testing.expect(std.mem.indexOf(u8, payload, "\\\"y") != null);
}
