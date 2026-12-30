//! CAS / single-use and cross-tenant persistence tests.

const std = @import("std");
const zmodu = @import("zmodu");
const tests = @import("tests.zig");
const mfa = @import("modules/mfa/root.zig");
const orgstruct = @import("modules/orgstruct/root.zig");
const saml = @import("modules/saml/root.zig");
const web3 = @import("modules/web3/root.zig");

const openMemory = tests.openMemory;

test "mfa cas: batch recovery codes are distinct and single-use" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var store = mfa.persistence.MfaStore.init(a, env.client);
    var sec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "mfa-cas-test" });
    var svc = mfa.service.MfaService.init(a, std.testing.io, &store, &sec);

    const codes = try svc.generateRecoveryCodes(1, 101, 8);
    defer {
        for (codes) |c| a.free(c);
        a.free(codes);
    }
    try std.testing.expectEqual(@as(usize, 8), codes.len);
    for (codes, 0..) |c, i| {
        try std.testing.expect(c.len > 0);
        for (codes[i + 1 ..]) |other| try std.testing.expect(!std.mem.eql(u8, c, other));
    }

    for (codes) |c| {
        try std.testing.expect(try svc.verifyRecoveryCode(101, c));
        try std.testing.expectError(error.RecoveryMismatch, svc.verifyRecoveryCode(101, c));
        try std.testing.expectError(error.RecoveryMismatch, svc.verifyRecoveryCode(202, c));
    }
    try std.testing.expectError(error.RecoveryMismatch, svc.verifyRecoveryCode(101, "not-a-code"));
}

test "mfa cas: webauthn challenge is consumed exactly once" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var store = mfa.persistence.MfaStore.init(a, env.client);
    const now: i64 = 1000;

    try store.createWebauthnChallenge(1, 42, "chal-ok", "login", "u@example.com", now + 60, now);
    const first = (try store.consumeWebauthnChallenge("chal-ok", "login", now + 1)).?;
    defer first.free(a);
    try std.testing.expectEqual(@as(i64, 42), first.user_id);
    try std.testing.expectEqualStrings("u@example.com", first.login_email);
    try std.testing.expect((try store.consumeWebauthnChallenge("chal-ok", "login", now + 2)) == null);

    try store.createWebauthnChallenge(1, 42, "chal-kind", "login", "", now + 60, now);
    try std.testing.expect((try store.consumeWebauthnChallenge("chal-kind", "register", now + 1)) == null);
    try store.createWebauthnChallenge(1, 42, "chal-exp", "login", "", now - 1, now);
    try std.testing.expect((try store.consumeWebauthnChallenge("chal-exp", "login", now)) == null);
}

test "mfa cas: setTotpEnabled toggles state and verifyTotp reads one row" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var store = mfa.persistence.MfaStore.init(a, env.client);
    var sec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "mfa-totp-cas" });
    var svc = mfa.service.MfaService.init(a, std.testing.io, &store, &sec);

    const secret = try svc.enrollTotp(1, 55);
    defer a.free(secret);
    const now = zmodu.time.wallClockSeconds(std.testing.io);
    const counter = mfa.totp.counterAt(now, svc.time_step_seconds);
    const code = try mfa.totp.generateCode(a, secret, counter);
    defer a.free(code);

    try std.testing.expectError(error.NotConfigured, svc.verifyTotp(55, code));
    try std.testing.expectError(error.NotConfigured, svc.verifyTotp(999, code));

    try store.setTotpEnabled(55, true, now);
    try std.testing.expect(try svc.verifyTotp(55, code));
    try std.testing.expect(!(try svc.verifyTotp(55, "000000")));

    try store.setTotpEnabled(55, false, now + 1);
    try std.testing.expectError(error.NotConfigured, svc.verifyTotp(55, code));
}

test "orgstruct: cross-tenant deleteGroup cannot wipe victim group or members" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var store = orgstruct.persistence.OrgStructStore.init(a, env.client);
    const now: i64 = 100;

    const gid = try store.createGroup(1, 10, "victim-group", "desc", now);
    _ = try store.addGroupMember(1, 10, gid, 7, now);
    _ = try store.addGroupMember(1, 10, gid, 8, now);

    try store.deleteGroup(gid, 2);
    {
        const g = (try store.getGroup(gid)).?;
        defer g.free(a);
        try std.testing.expectEqual(@as(i64, 1), g.tenant_id);
    }
    {
        var members = try store.listGroupMembers(1, gid);
        defer members.free(a);
        try std.testing.expectEqual(@as(usize, 2), members.items.len);
        try std.testing.expectEqual(@as(i64, 2), members.total);
    }

    try store.deleteGroup(gid, 1);
    try std.testing.expect((try store.getGroup(gid)) == null);
    {
        var members = try store.listGroupMembers(1, gid);
        defer members.free(a);
        try std.testing.expectEqual(@as(usize, 0), members.items.len);
    }
}

test "saml + web3: assertion replay and nonce stay single-use" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    const now = zmodu.time.wallClockSeconds(std.testing.io);

    var ss = saml.persistence.SamlStore.init(a, env.client);
    try std.testing.expect(try ss.claimAssertion(1, 7, "_assert-cas-1", now + 60, now));
    try std.testing.expect(!(try ss.claimAssertion(1, 7, "_assert-cas-1", now + 60, now)));
    try std.testing.expect(!(try ss.claimAssertion(2, 7, "_assert-cas-1", now + 60, now)));
    try std.testing.expect(try ss.claimAssertion(1, 7, "_assert-cas-2", now + 60, now));

    var ws = web3.persistence.WalletStore.init(a, env.client);
    _ = try ws.reserveNonce(1, "nonce-cas", "example.com", "0xabc", now + 60, now);
    const r1 = (try ws.consumeNonce(1, "nonce-cas", "example.com", "0xabc", now)).?;
    defer r1.free(a);
    try std.testing.expect((try ws.consumeNonce(1, "nonce-cas", "example.com", "0xabc", now)) == null);
}
