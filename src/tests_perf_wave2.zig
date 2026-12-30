//! Performance / correctness wave 2 regression tests (CAS budget ledger,
//! AI approval atomicity + allocator hygiene, keyset cursor endpoints,
//! eventstore append/projection, file save row construction).

const std = @import("std");
const zmodu = @import("zmodu");
const db_mod = @import("db.zig");
const schema = @import("schema.zig");
const mail_template = @import("modules/mail_template/root.zig");
const iam = @import("modules/iam/root.zig");
const mfa = @import("modules/mfa/root.zig");
const web3 = @import("modules/web3/root.zig");
const authz = @import("modules/authz/root.zig");
const orgstruct = @import("modules/orgstruct/root.zig");
const saml = @import("modules/saml/root.zig");
const rate_limit_db = @import("services/rate_limit_db.zig");
const user = @import("modules/user/root.zig");
const task = @import("modules/task/root.zig");
const tenant = @import("modules/tenant/root.zig");
const audit = @import("modules/audit/root.zig");
const notify = @import("modules/notify/root.zig");
const ai = @import("modules/ai/root.zig");
const agent = @import("modules/agent/root.zig");
const eventstore = @import("modules/eventstore/root.zig");
const file = @import("modules/file/root.zig");

fn openMemory(allocator: std.mem.Allocator) !db_mod.StoreEnv(schema.infos, .{
    tenant.persistence.infos,
    user.persistence.infos,
    task.persistence.infos,
    file.persistence.infos,
    notify.persistence.infos,
    audit.persistence.infos,
    mail_template.persistence.infos,
    ai.persistence.provider_infos,
    ai.persistence.session_infos,
    ai.persistence.message_infos,
    ai.persistence.approval_infos,
    ai.persistence.run_infos,
    iam.persistence.infos,
    eventstore.persistence.infos,
    mfa.persistence.infos,
    web3.persistence.infos,
    agent.persistence.infos,
    authz.persistence.infos,
    orgstruct.persistence.infos,
    saml.persistence.infos,
    rate_limit_db.infos,
}) {
    return db_mod.StoreEnv(schema.infos, .{
        tenant.persistence.infos,
        user.persistence.infos,
        task.persistence.infos,
        file.persistence.infos,
        notify.persistence.infos,
        audit.persistence.infos,
        mail_template.persistence.infos,
        ai.persistence.provider_infos,
        ai.persistence.session_infos,
        ai.persistence.message_infos,
        ai.persistence.approval_infos,
        ai.persistence.run_infos,
        iam.persistence.infos,
        eventstore.persistence.infos,
        mfa.persistence.infos,
        web3.persistence.infos,
        agent.persistence.infos,
        authz.persistence.infos,
        orgstruct.persistence.infos,
        saml.persistence.infos,
        rate_limit_db.infos,
    }).open(allocator, .sqlite, ":memory:");
}

const AiFixture = struct {
    ai_store: ai.persistence.AiStore = undefined,
    user_store: user.persistence.UserStore = undefined,
    task_store: task.persistence.TaskStore = undefined,
    audit_store: audit.persistence.AuditStore = undefined,
    tenant_store: tenant.persistence.TenantStore = undefined,
    notify_store: notify.persistence.NotificationStore = undefined,
    notify_svc: notify.service.NotificationService = undefined,
    sec: zmodu.security.AppSecurity = undefined,
    user_svc: user.service.UserService = undefined,
    task_svc: task.service.TaskService = undefined,
    audit_svc: audit.service.AuditService = undefined,
    tenant_svc: tenant.service.TenantService = undefined,
    svc: ai.service.AiService = undefined,

    fn init(self: *AiFixture, a: std.mem.Allocator, client: anytype) !void {
        self.ai_store = ai.persistence.AiStore.init(a, client);
        self.user_store = user.persistence.UserStore.init(a, client);
        self.task_store = task.persistence.TaskStore.init(a, client);
        self.audit_store = audit.persistence.AuditStore.init(a, client);
        self.tenant_store = tenant.persistence.TenantStore.init(a, client);
        self.notify_store = notify.persistence.NotificationStore.init(a, client);
        self.notify_svc = notify.service.NotificationService.init(a, std.testing.io, &self.notify_store);
        self.sec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "wave2-ai-secret" });
        self.user_svc = user.service.UserService.init(&self.user_store, &self.sec, std.testing.io, 3600, 86400);
        self.task_svc = task.service.TaskService.init(&self.task_store, std.testing.io, 3);
        self.audit_svc = audit.service.AuditService.init(a, std.testing.io, &self.audit_store);
        self.tenant_svc = tenant.service.TenantService.init(a, std.testing.io, &self.tenant_store);
        self.svc = try ai.service.AiService.init(a, std.testing.io, &self.ai_store, .{ .key_secret = "master-secret" }, .{
            .user_svc = &self.user_svc,
            .task_svc = &self.task_svc,
            .audit_svc = &self.audit_svc,
            .tenant_svc = &self.tenant_svc,
            .ai_store = &self.ai_store,
            .notify_svc = &self.notify_svc,
        });
    }

    fn deinit(self: *AiFixture) void {
        self.svc.deinit();
    }
};

fn expectPendingApproval(store: *ai.persistence.AiStore, id: i64) !void {
    const row = (try store.getApproval(id)).?;
    defer row.free(store.allocator);
    try std.testing.expectEqualStrings("pending", row.status);
}

test "agent: budget CAS ledger consume/resume/rollover/stale-writer safety" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var a_store = agent.persistence.AgentStore.init(a, env.client);
    var user_store = user.persistence.UserStore.init(a, env.client);
    var sec = zmodu.security.AppSecurity.init(a, std.testing.io, .{ .jwt_secret = "agent-wave2" });
    var user_svc = user.service.UserService.init(&user_store, &sec, std.testing.io, 3600, 86400);
    _ = try user_store.createUser("Owner", "owner-wave2@x.com", "hash", false, true, 1, 100);
    var a_svc = agent.service.AgentService.init(a, std.testing.io, &a_store, &user_svc, &sec, "http://iam.local");

    const now: i64 = 1_700_000_000;
    const aid = try a_svc.createAgent(1, 1, "budget-bot", "", "[\"agent.execute\"]", "[]", 100, 100, 0);
    const row = (try a_svc.getAgent(aid)).?;
    defer row.free(a);

    const initial = (try a_store.getUsageRow(aid)).?;
    try std.testing.expectEqual(@as(i64, 0), initial.used);
    try std.testing.expectEqual(@as(i64, 100), try a_svc.remainingBudget(row, now));
    try std.testing.expectEqual(@as(i64, now), (try a_store.currentUsage(aid)).period_start);

    try std.testing.expectEqual(@as(i64, 60), try a_svc.consumeBudget(row, 40, now));
    try std.testing.expectEqual(@as(i64, 60), try a_svc.remainingBudget(row, now));
    try std.testing.expectError(error.InsufficientBudget, a_svc.consumeBudget(row, 70, now));
    try std.testing.expectError(error.BudgetExceeded, a_svc.executeOperation(row, "agent.execute", 70, now));
    try std.testing.expectEqual(@as(i64, 40), try a_svc.executeOperation(row, "agent.execute", 20, now));
    try std.testing.expectEqual(@as(i64, 60), (try a_store.currentUsage(aid)).used);

    try a_svc.resumeBudget(row, 25, now);
    try std.testing.expectEqual(@as(i64, 65), try a_svc.remainingBudget(row, now));
    try a_svc.resumeBudget(row, 500, now);
    try std.testing.expectEqual(@as(i64, 100), try a_svc.remainingBudget(row, now));
    try a_svc.resumeBudget(row, 10, now);
    try std.testing.expectEqual(@as(i64, 0), (try a_store.currentUsage(aid)).used);

    const stale = try a_store.currentUsage(aid);
    try std.testing.expectEqual(@as(i64, 85), try a_svc.consumeBudget(row, 15, now));
    try std.testing.expect(!try a_store.addUsageIfCurrent(aid, stale.period_start, stale.used, stale.used + 10, now));
    try std.testing.expectEqual(@as(i64, 15), (try a_store.currentUsage(aid)).used);
    const fresh = try a_store.currentUsage(aid);
    try std.testing.expect(try a_store.addUsageIfCurrent(aid, fresh.period_start, fresh.used, fresh.used + 5, now));
    try std.testing.expectEqual(@as(i64, 20), (try a_store.currentUsage(aid)).used);
    try std.testing.expectEqual(@as(i64, 80), try a_svc.remainingBudget(row, now));

    try std.testing.expect(try a_store.resetPeriodUsageIfCurrent(aid, now, now + 100, 0));
    try std.testing.expectEqual(@as(i64, 70), try a_svc.consumeBudget(row, 30, now + 100));
    try std.testing.expect(!try a_store.resetPeriodUsageIfCurrent(aid, now, now + 100, 0));
    try std.testing.expectEqual(@as(i64, 70), try a_svc.remainingBudget(row, now + 100));

    try std.testing.expectEqual(@as(i64, 75), try a_svc.consumeBudget(row, 25, now + 200));
    const rolled = try a_store.currentUsage(aid);
    try std.testing.expectEqual(@as(i64, now + 200), rolled.period_start);
    try std.testing.expectEqual(@as(i64, 25), rolled.used);

    const aid2 = try a_svc.createAgent(1, 1, "legacy-bot", "", "[]", "[]", 100, 100, 0);
    const row2 = (try a_svc.getAgent(aid2)).?;
    defer row2.free(a);
    {
        const preds = env.client.agent_usage.predicates;
        var d = env.client.agent_usage.Delete();
        defer d.deinit();
        _ = try d.Where(.{preds.agent_idEQ(.{ .int = aid2 })});
        _ = try d.Exec();
    }
    try std.testing.expect((try a_store.getUsageRow(aid2)) == null);
    try std.testing.expectEqual(@as(i64, 70), try a_svc.consumeBudget(row2, 30, now));
    try std.testing.expectEqual(@as(i64, 30), (try a_store.currentUsage(aid2)).used);
}

const AiFixtureHolder = struct {
    f: AiFixture,
};

test "ai: getSession/getApproval and approve pre-validation without CAS on failure" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var holder: AiFixtureHolder = .{ .f = .{} };
    try holder.f.init(a, env.client);
    defer holder.f.deinit();
    const f = &holder.f;

    const uid = try f.user_store.createUser("Target", "target-wave2@x.com", "hash", true, false, 1, 100);
    const admin_id = try f.user_store.createUser("Admin", "admin-wave2@x.com", "hash", true, true, 1, 100);
    const now = zmodu.time.wallClockSeconds(std.testing.io);
    const sid = try f.ai_store.createSession(uid, 1, "chat title", now);

    const s_found = (try f.ai_store.getSession(sid, uid)).?;
    try std.testing.expectEqualStrings("chat title", s_found.title);
    try std.testing.expectEqual(uid, s_found.user_id);
    s_found.free(a);
    try std.testing.expect((try f.ai_store.getSession(sid, uid + 500)) == null);
    try std.testing.expect((try f.ai_store.getSession(sid + 500, uid)) == null);

    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();

    const ok_args = try std.fmt.allocPrint(a, "{{\"user_id\":{d},\"title\":\"hi\",\"body\":\"hello\"}}", .{uid});
    defer a.free(ok_args);
    const ap_ok = try f.ai_store.createApproval(sid, uid, "zasdoor.notify.send", ok_args, now);
    try std.testing.expect(try f.svc.approve(arena.allocator(), ap_ok, admin_id, true));
    try std.testing.expectEqual(@as(i64, 1), try f.notify_svc.unreadCount(uid));
    const ap_ok_row = (try f.ai_store.getApproval(ap_ok)).?;
    try std.testing.expectEqualStrings("approved", ap_ok_row.status);
    ap_ok_row.free(a);
    try std.testing.expect(!try f.svc.approve(arena.allocator(), ap_ok, admin_id, true));
    try std.testing.expectEqual(@as(i64, 1), try f.notify_svc.unreadCount(uid));

    const ap_missing_user = try f.ai_store.createApproval(sid, uid, "zasdoor.notify.send", "{\"user_id\":999999,\"title\":\"t\",\"body\":\"b\"}", now);
    try std.testing.expectError(error.UserNotFound, f.svc.approve(arena.allocator(), ap_missing_user, admin_id, true));
    try expectPendingApproval(&f.ai_store, ap_missing_user);

    const ap_bad_json = try f.ai_store.createApproval(sid, uid, "zasdoor.notify.send", "{\"user_id\":", now);
    if (f.svc.approve(arena.allocator(), ap_bad_json, admin_id, true)) |_| {
        return error.TestExpectedError;
    } else |_| {}
    try expectPendingApproval(&f.ai_store, ap_bad_json);

    const ap_non_obj = try f.ai_store.createApproval(sid, uid, "zasdoor.notify.send", "12345", now);
    try std.testing.expectError(error.InvalidArgs, f.svc.approve(arena.allocator(), ap_non_obj, admin_id, true));
    try expectPendingApproval(&f.ai_store, ap_non_obj);

    const ap_missing_body = try f.ai_store.createApproval(sid, uid, "zasdoor.notify.send", "{\"user_id\":1,\"title\":\"t\"}", now);
    try std.testing.expectError(error.InvalidArgs, f.svc.approve(arena.allocator(), ap_missing_body, admin_id, true));
    try expectPendingApproval(&f.ai_store, ap_missing_body);
    try std.testing.expectEqual(@as(i64, 1), try f.notify_svc.unreadCount(uid));
}

test "ai: firstEnabledProvider picks first enabled by name and resolveProvider owns caller-allocator strings" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var holder: AiFixtureHolder = .{ .f = .{} };
    try holder.f.init(a, env.client);
    defer holder.f.deinit();
    const f = &holder.f;
    const now = zmodu.time.wallClockSeconds(std.testing.io);

    try std.testing.expect((try f.svc.resolveProvider(a)) == null);
    const enc = try f.svc.encryptKeys(a, "[\"sk-live-1\"]");
    defer a.free(enc);
    _ = try f.ai_store.createProvider("aaa-disabled", "https://api.example.com/v1", enc, "m0", "", false, now);
    _ = try f.ai_store.createProvider("zzz-enabled", "https://api.example.com/v1", enc, "mz", "", true, now);
    _ = try f.ai_store.createProvider("bbb-enabled", "https://api.example.com/v1", enc, "mb1,mb2", "", true, now);

    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const resolved = (try f.svc.resolveProvider(aa)).?;
    defer {
        resolved.row.free(aa);
        aa.free(resolved.keys_json);
        aa.free(resolved.key);
    }
    try std.testing.expectEqualStrings("bbb-enabled", resolved.row.name);
    try std.testing.expectEqualStrings("sk-live-1", resolved.key);
    try std.testing.expectEqualStrings("mb1", resolved.model);

    const direct = (try f.svc.resolveProvider(a)).?;
    defer {
        direct.row.free(a);
        a.free(direct.keys_json);
        a.free(direct.key);
    }
    try std.testing.expectEqualStrings("bbb-enabled", direct.row.name);
}

test "eventstore: appendNew shares single-version insert and position projection works" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var store = eventstore.persistence.EventStore.init(a, env.client);

    const id1 = try store.append(1, "Order", "ord-1", 0, "order.created", "{}", 7, 100);
    try std.testing.expectError(error.VersionConflict, store.append(1, "Order", "ord-1", 0, "order.dup", "{}", 7, 101));
    const id2 = try store.appendNew(1, "Order", "ord-1", "order.paid", "{}", 7, 102);
    try std.testing.expect(id2 > id1);

    const rows = try store.streamOf("Order", "ord-1");
    defer {
        for (rows) |r| r.free(a);
        a.free(rows);
    }
    try std.testing.expectEqual(@as(usize, 2), rows.len);
    try std.testing.expectEqual(@as(i64, 1), rows[0].aggregate_version);
    try std.testing.expectEqual(@as(i64, 2), rows[1].aggregate_version);
    try std.testing.expectEqual(@as(i64, 2), try store.currentVersion("Order", "ord-1"));

    try std.testing.expectEqual(@as(i64, 0), try store.getPosition("proj-wave2"));
    try store.setPosition("proj-wave2", 55, 100);
    try std.testing.expectEqual(@as(i64, 55), try store.getPosition("proj-wave2"));
    try store.setPosition("proj-wave2", 88, 101);
    try std.testing.expectEqual(@as(i64, 88), try store.getPosition("proj-wave2"));
}

fn jsonField(v: std.json.Value, key: []const u8) std.json.Value {
    return v.object.get(key).?;
}

fn jsonIntField(v: std.json.Value, key: []const u8) !i64 {
    const f = jsonField(v, key);
    if (f != .integer) return error.TestUnexpectedResult;
    return f.integer;
}

test "HTTP cursor endpoints: /ai/runs/cursor and /notifications/cursor keyset pages + legacy shape" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var holder: AiFixtureHolder = .{ .f = .{} };
    try holder.f.init(a, env.client);
    defer holder.f.deinit();
    const f = &holder.f;

    const admin_uid = try f.user_store.createUser("Admin", "admin-cursor@x.com", "hash", true, true, 1, 100);
    const user_uid = try f.user_store.createUser("User", "user-cursor@x.com", "hash", true, false, 1, 100);

    var nids: [4]i64 = undefined;
    for (0..4) |i| {
        nids[i] = try f.notify_store.create(user_uid, "note", "body", "info", 1000 + @as(i64, @intCast(i)));
    }
    _ = try f.notify_store.create(admin_uid, "other", "body", "info", 2000);
    _ = try f.notify_store.markRead(nids[3], user_uid);

    for (0..3) |i| {
        _ = try f.ai_store.createRun(1, user_uid, 1, "chat", "p", "m", 1, 1, 0, 0, 0, "ok", "", 100 + @as(i64, @intCast(i)));
    }
    _ = try f.ai_store.createRun(2, admin_uid, 1, "chat", "p", "m", 1, 1, 0, 0, 0, "ok", "", 200);

    var server_arena = std.heap.ArenaAllocator.init(a);
    defer server_arena.deinit();
    const sa = server_arena.allocator();
    var server = zmodu.http.Server.init(std.testing.io, sa, 0);
    defer server.deinit();
    var router_state: void = {};
    var router = zmodu.http.Router(void).init(std.testing.io, sa, &server, &router_state);
    defer router.deinit();
    var g = router.scope("/api/v1");
    var ai_api = ai.api.AiApi(ai.service.AiService, user.service.UserService).init(&f.svc, &f.user_svc);
    try ai_api.registerRoutes(&g);
    var notify_api = notify.api.NotificationApi(notify.service.NotificationService, user.service.UserService).init(&f.notify_svc, &f.user_svc);
    try notify_api.registerRoutes(&g);

    var sub_buf: [32]u8 = undefined;
    const admin_sub = try std.fmt.bufPrint(&sub_buf, "{d}", .{admin_uid});
    const admin_token = try f.sec.module.generateTokenWithTenantAndVersion(admin_sub, &.{"admin"}, "1", 0);
    defer a.free(admin_token);
    const admin_auth = try std.fmt.allocPrint(a, "Bearer {s}", .{admin_token});
    defer a.free(admin_auth);

    const user_sub = try std.fmt.bufPrint(&sub_buf, "{d}", .{user_uid});
    const user_token = try f.sec.module.generateTokenWithTenantAndVersion(user_sub, &.{"user"}, "1", 0);
    defer a.free(user_token);
    const user_auth = try std.fmt.allocPrint(a, "Bearer {s}", .{user_token});
    defer a.free(user_auth);

    const hdr_admin = zmodu.http.Testkit.DispatchOptions{ .headers = &.{.{ "authorization", admin_auth }} };
    const hdr_user = zmodu.http.Testkit.DispatchOptions{ .headers = &.{.{ "authorization", user_auth }} };

    // Notifications cursor pages (unread=1 filters the read row nids[3]).
    {
        var r1 = try zmodu.http.Testkit.dispatchOpts(&server, .GET, "/api/v1/notifications/cursor?limit=2&unread=0", hdr_user);
        defer r1.deinit(sa);
        try std.testing.expectEqual(@as(u16, 200), r1.status_code);
        const p1 = try std.json.parseFromSlice(std.json.Value, a, r1.body, .{});
        defer p1.deinit();
        const d1 = jsonField(p1.value, "data");
        try std.testing.expect(jsonField(d1, "has_more").bool);
        const list1 = jsonField(d1, "list").array.items;
        try std.testing.expectEqual(@as(usize, 2), list1.len);
        try std.testing.expect(list1[0].object.get("id").?.integer > list1[1].object.get("id").?.integer);
        const cursor1 = jsonField(d1, "next_cursor").integer;

        const path2 = try std.fmt.allocPrint(a, "/api/v1/notifications/cursor?limit=2&after={d}", .{cursor1});
        defer a.free(path2);
        var r2 = try zmodu.http.Testkit.dispatchOpts(&server, .GET, path2, hdr_user);
        defer r2.deinit(sa);
        try std.testing.expectEqual(@as(u16, 200), r2.status_code);
        const p2 = try std.json.parseFromSlice(std.json.Value, a, r2.body, .{});
        defer p2.deinit();
        const d2 = jsonField(p2.value, "data");
        try std.testing.expect(!jsonField(d2, "has_more").bool);
        const list2 = jsonField(d2, "list").array.items;
        try std.testing.expectEqual(@as(usize, 2), list2.len);
        for (list2) |item| {
            const id = item.object.get("id").?.integer;
            try std.testing.expect(id < cursor1);
            try std.testing.expect(id != list1[0].object.get("id").?.integer);
            try std.testing.expect(id != list1[1].object.get("id").?.integer);
        }
    }
    {
        var ru = try zmodu.http.Testkit.dispatchOpts(&server, .GET, "/api/v1/notifications/cursor?unread=1&limit=10", hdr_user);
        defer ru.deinit(sa);
        try std.testing.expectEqual(@as(u16, 200), ru.status_code);
        const pu = try std.json.parseFromSlice(std.json.Value, a, ru.body, .{});
        defer pu.deinit();
        const list = jsonField(jsonField(pu.value, "data"), "list").array.items;
        try std.testing.expectEqual(@as(usize, 3), list.len);
        for (list) |item| try std.testing.expect(!item.object.get("read").?.bool);
    }
    {
        var ro = try zmodu.http.Testkit.dispatchOpts(&server, .GET, "/api/v1/notifications?page=1&page_size=2", hdr_user);
        defer ro.deinit(sa);
        try std.testing.expectEqual(@as(u16, 200), ro.status_code);
        const po = try std.json.parseFromSlice(std.json.Value, a, ro.body, .{});
        defer po.deinit();
        const d = jsonField(po.value, "data");
        try std.testing.expectEqual(@as(i64, 4), try jsonIntField(d, "total"));
        try std.testing.expectEqual(@as(usize, 2), jsonField(d, "list").array.items.len);
        try std.testing.expect(d.object.get("next_cursor") == null);
    }

    // AI runs cursor pages + user_id filter + admin guard + legacy shape.
    {
        var anon = try zmodu.http.Testkit.dispatch(&server, .GET, "/api/v1/ai/runs/cursor", null);
        defer anon.deinit(sa);
        try std.testing.expectEqual(@as(u16, 401), anon.status_code);

        var forbidden = try zmodu.http.Testkit.dispatchOpts(&server, .GET, "/api/v1/ai/runs/cursor", hdr_user);
        defer forbidden.deinit(sa);
        try std.testing.expectEqual(@as(u16, 403), forbidden.status_code);

        var r1 = try zmodu.http.Testkit.dispatchOpts(&server, .GET, "/api/v1/ai/runs/cursor?limit=2", hdr_admin);
        defer r1.deinit(sa);
        try std.testing.expectEqual(@as(u16, 200), r1.status_code);
        const p1 = try std.json.parseFromSlice(std.json.Value, a, r1.body, .{});
        defer p1.deinit();
        const d1 = jsonField(p1.value, "data");
        try std.testing.expect(jsonField(d1, "has_more").bool);
        const list1 = jsonField(d1, "list").array.items;
        try std.testing.expectEqual(@as(usize, 2), list1.len);
        const cursor1 = jsonField(d1, "next_cursor").integer;

        const path2 = try std.fmt.allocPrint(a, "/api/v1/ai/runs/cursor?limit=2&after={d}", .{cursor1});
        defer a.free(path2);
        var r2 = try zmodu.http.Testkit.dispatchOpts(&server, .GET, path2, hdr_admin);
        defer r2.deinit(sa);
        try std.testing.expectEqual(@as(u16, 200), r2.status_code);
        const p2 = try std.json.parseFromSlice(std.json.Value, a, r2.body, .{});
        defer p2.deinit();
        const d2 = jsonField(p2.value, "data");
        try std.testing.expect(!jsonField(d2, "has_more").bool);
        const list2 = jsonField(d2, "list").array.items;
        try std.testing.expectEqual(@as(usize, 2), list2.len);
        for (list2) |item| try std.testing.expect(item.object.get("id").?.integer < cursor1);
    }
    {
        const path = try std.fmt.allocPrint(a, "/api/v1/ai/runs/cursor?limit=10&user_id={d}", .{user_uid});
        defer a.free(path);
        var rf = try zmodu.http.Testkit.dispatchOpts(&server, .GET, path, hdr_admin);
        defer rf.deinit(sa);
        try std.testing.expectEqual(@as(u16, 200), rf.status_code);
        const pf = try std.json.parseFromSlice(std.json.Value, a, rf.body, .{});
        defer pf.deinit();
        const list = jsonField(jsonField(pf.value, "data"), "list").array.items;
        try std.testing.expectEqual(@as(usize, 3), list.len);
        for (list) |item| try std.testing.expectEqual(user_uid, item.object.get("user_id").?.integer);
    }
    {
        var ro = try zmodu.http.Testkit.dispatchOpts(&server, .GET, "/api/v1/ai/runs?page=1&page_size=3", hdr_admin);
        defer ro.deinit(sa);
        try std.testing.expectEqual(@as(u16, 200), ro.status_code);
        const po = try std.json.parseFromSlice(std.json.Value, a, ro.body, .{});
        defer po.deinit();
        const d = jsonField(po.value, "data");
        try std.testing.expectEqual(@as(i64, 4), try jsonIntField(d, "total"));
        try std.testing.expectEqual(@as(usize, 3), jsonField(d, "list").array.items.len);
        try std.testing.expect(d.object.get("next_cursor") == null);
    }
}

test "file: save returns FileRow matching getById fields without re-select" {
    const a = std.testing.allocator;
    var env = try openMemory(a);
    defer env.deinit();
    var file_store = file.persistence.FileStore.init(a, env.client);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}", .{&tmp.sub_path});
    defer a.free(dir);
    var file_svc = file.service.FileService.init(a, std.testing.io, &file_store, dir, 1024);

    const saved = try file_svc.save(42, 3, "note.txt", "text/plain", "hello world");
    defer saved.free(a);
    const fetched = (try file_store.getById(saved.id)).?;
    defer fetched.free(a);

    try std.testing.expectEqual(fetched.id, saved.id);
    try std.testing.expectEqualStrings(fetched.name, saved.name);
    try std.testing.expectEqualStrings(fetched.storage_key, saved.storage_key);
    try std.testing.expectEqualStrings(fetched.mime, saved.mime);
    try std.testing.expectEqual(fetched.size_bytes, saved.size_bytes);
    try std.testing.expectEqual(@as(i64, 11), saved.size_bytes);
    try std.testing.expectEqual(fetched.uploader_id, saved.uploader_id);
    try std.testing.expectEqual(fetched.tenant_id, saved.tenant_id);
    try std.testing.expectEqual(fetched.created_at, saved.created_at);
    try std.testing.expectEqual(fetched.updated_at, saved.updated_at);

    try file_svc.delete(saved.id);
}
