//! zasdoor — a production-grade admin framework built on zmodu + zent.
//!
//! Single binary serves the JSON admin API; the Solid SPA in `web/`
//! talks to it over `/api/v1`. Run:
//!   zig build run                          # sqlite (zasdoor.db)
//!   ZASDOOR_DB_DRIVER=postgres ZASDOOR_PG_CONNINFO='host=... dbname=zasdoor user=postgres password=...' zig build run
//!   zig build admin -- --email you@example.com   # create the first admin
//!
//! Feature surface:
//!   auth (register/login/logout/reset/verify/me/profile/password), user CRUD,
//!   durable background tasks + dispatcher, email (SMTP + console), cache,
//!   file uploads, notifications, cron housekeeping, access logs, security
//!   headers, health/ready probes, runtime diagnostics.

const std = @import("std");
const zmodu = @import("zmodu");
const zent = @import("zent");
const build_info = @import("build_info");
const config_mod = @import("config.zig");
const db_mod = @import("db.zig");
const schema = @import("schema.zig");
const access_log_mod = @import("middleware/access_log.zig");
const sec_headers = @import("middleware/security_headers.zig");
const metrics_mod = @import("middleware/metrics.zig");
const authorize_mw = @import("middleware/authorize.zig");
const mail = @import("services/mail.zig");
const cache_svc = @import("services/cache.zig");
const rate_limit_db = @import("services/rate_limit_db.zig");
const otlp = @import("services/otlp.zig");
const instance_config = @import("services/instance_config.zig");
const jobs = @import("jobs.zig");
const scheduled = @import("scheduled.zig");
const user = @import("modules/user/root.zig");
const auth = @import("modules/auth/root.zig");
const task = @import("modules/task/root.zig");
const file = @import("modules/file/root.zig");
const notify = @import("modules/notify/root.zig");
const system = @import("modules/system/root.zig");
const tenant = @import("modules/tenant/root.zig");
const audit = @import("modules/audit/root.zig");
const mail_template = @import("modules/mail_template/root.zig");
const ai = @import("modules/ai/root.zig");
const iam = @import("modules/iam/root.zig");
const oauth = @import("modules/oauth/root.zig");
const eventstore = @import("modules/eventstore/root.zig");
const authz = @import("modules/authz/root.zig");
const mfa = @import("modules/mfa/root.zig");
const web3 = @import("modules/web3/root.zig");
const agent = @import("modules/agent/root.zig");
const orgstruct = @import("modules/orgstruct/root.zig");
const saml = @import("modules/saml/root.zig");
const scim = @import("modules/scim/root.zig");

pub const panic = zmodu.panicHook;

/// Set by SIGINT/SIGTERM so the main thread can stop the server gracefully.
const ShutdownFlag = struct {
    var requested = std.atomic.Value(bool).init(false);
};

fn onShutdownSignal(_: std.posix.SIG) callconv(.c) void {
    ShutdownFlag.requested.store(true, .release);
}

/// Shared state for scheduled housekeeping jobs (single background thread —
/// zent's SQLite driver is a single connection).
const CleanupCtx = struct {
    io: std.Io,
    user_store: *user.persistence.UserStore,
    notify_store: *notify.persistence.NotificationStore,
    audit_store: *audit.persistence.AuditStore,
    iam_store: *iam.persistence.IamStore,
    mfa_store: *mfa.persistence.MfaStore,
    saml_store: *saml.persistence.SamlStore,
    authz_store: *authz.persistence.AuthzStore,
    rate_limit_store: *rate_limit_db.Store,
    password_token_max_age: i64,
    verification_token_max_age: i64,
    notification_max_age: i64,
    audit_retention_seconds: i64,
};

fn jobTokensCleanup(ctx: ?*anyopaque) void {
    const c: *CleanupCtx = @ptrCast(@alignCast(ctx orelse return));
    const now = zmodu.time.wallClockSeconds(c.io);
    _ = c.user_store.purgeExpiredPasswordTokens(now, c.password_token_max_age) catch {};
    _ = c.user_store.purgeExpiredEmailVerifications(now, c.verification_token_max_age) catch {};
    _ = c.mfa_store.purgeExpiredWebauthnChallenges(now) catch {};
    _ = c.saml_store.purgeExpired(now) catch {};
    _ = c.authz_store.purgeDecisionsBefore(now - 30 * 24 * 3600) catch {};
}

fn jobNotifyPrune(ctx: ?*anyopaque) void {
    const c: *CleanupCtx = @ptrCast(@alignCast(ctx orelse return));
    const now = zmodu.time.wallClockSeconds(c.io);
    _ = c.notify_store.purgeOlderThan(now, c.notification_max_age) catch {};
}

/// Runs the Event Store projection worker forward (incremental).
fn jobEventProjections(ctx: ?*anyopaque) void {
    _ = ctx;
    const svc: *eventstore.service.EventService = @ptrCast(@alignCast(ProjectionCtx.svc orelse return));
    svc.project() catch |err| {
        std.log.err("[eventstore] projection run failed: {s}", .{@errorName(err)});
    };
}

/// Static holder for the projection worker context (job fns are top-level).
const ProjectionCtx = struct {
    var svc: ?*eventstore.service.EventService = null;
};

fn jobOAuthCodesPrune(ctx: ?*anyopaque) void {
    const c: *CleanupCtx = @ptrCast(@alignCast(ctx orelse return));
    const now = zmodu.time.wallClockSeconds(c.io);
    _ = c.iam_store.purgeExpiredAuthCodes(now) catch {};
    _ = c.iam_store.purgeExpiredDeviceCodes(now) catch {};
}

fn jobAuditPrune(ctx: ?*anyopaque) void {
    const c: *CleanupCtx = @ptrCast(@alignCast(ctx orelse return));
    const now = zmodu.time.wallClockSeconds(c.io);
    _ = c.audit_store.purgeOlderThan(now, c.audit_retention_seconds) catch {};
}

/// Drops lockout rows untouched for a day so the shared table does not grow
/// without bound as attackers try random emails.
fn jobLoginAttemptsPrune(ctx: ?*anyopaque) void {
    const c: *CleanupCtx = @ptrCast(@alignCast(ctx orelse return));
    const now = zmodu.time.wallClockSeconds(c.io);
    _ = c.user_store.purgeStaleLoginAttempts(now, 24 * 3600) catch |err| {
        std.log.err("[cleanup] login_attempts.prune failed: {s}", .{@errorName(err)});
    };
}

/// Sweeps expired DB-backed shared rate-limit buckets so the table stays bounded.
fn jobRateLimitPrune(ctx: ?*anyopaque) void {
    const c: *CleanupCtx = @ptrCast(@alignCast(ctx orelse return));
    const now = zmodu.time.wallClockSeconds(c.io);
    _ = c.rate_limit_store.purgeExpired(now, 3600) catch |err| {
        std.log.err("[cleanup] rate_limit.prune failed: {s}", .{@errorName(err)});
    };
}

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;

    const cfg = config_mod.Config.fromEnv(init.environ_map);
    // Production-shaped startup preflight, fail-closed: a default/short JWT
    // secret is a full authentication bypass and CORS "*" exposes every
    // endpoint. Refuse to start rather than silently degrade.
    if (cfg.isProdLike()) {
        var env_ctx = zmodu.Preflight.EnvCheck.fromMap(init.environ_map, &.{"ZASDOOR_JWT_SECRET"});
        var secret_ctx = zmodu.Preflight.SecretCheck{ .secret = cfg.jwt_secret, .min_len = 16 };
        var report = zmodu.Preflight.run(allocator, &.{
            zmodu.Preflight.envCheck(&env_ctx),
            zmodu.Preflight.secretCheck(&secret_ctx),
        });
        defer report.deinit();
        report.log();
        if (!report.ok() or !cfg.jwt_secret_explicit) {
            std.log.err("ZASDOOR_JWT_SECRET must be set explicitly (>=16 chars, non-placeholder) in production. Refusing to start.", .{});
            return error.PreflightFailed;
        }
        if (std.mem.eql(u8, cfg.cors_origins, "*")) {
            std.log.err("ZASDOOR_CORS_ORIGINS=* is not allowed in production. Set an explicit origin allow-list.", .{});
            return error.PreflightFailed;
        }
    }
    std.log.info("zasdoor starting (db={s}, port={d}, env={s})", .{ cfg.db_driver, cfg.http_port, cfg.env });

    // Route zent's library-level diagnostics (scan/migration/pool err/warn)
    // into std.log instead of swallowing them.
    zent.runtime.log.setSink(struct {
        fn sink(level: zent.runtime.log.Level, message: []const u8) void {
            switch (level) {
                .err => std.log.err("[zent] {s}", .{message}),
                .warn => std.log.warn("[zent] {s}", .{message}),
                .info => std.log.info("[zent] {s}", .{message}),
                .debug => std.log.debug("[zent] {s}", .{message}),
            }
        }
    }.sink);

    // ── Data store: zent driver + schema-as-code migration ──
    const kind: db_mod.DriverKind = if (std.mem.eql(u8, cfg.db_driver, "postgres")) .postgres else .sqlite;
    const dsn = if (kind == .postgres) cfg.pg_conninfo else cfg.sqlite_path;
    var store_env = try db_mod.StoreEnv(schema.infos, .{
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
        scim.persistence.infos,
    }).open(allocator, kind, dsn);
    defer store_env.deinit();
    std.log.info("[zent] migrated schema via {s} ({s})", .{ @tagName(kind), dsn });

    // ── Domain services ──
    var store = user.persistence.UserStore.init(allocator, store_env.client);
    var sec = zmodu.security.AppSecurity.init(allocator, io, .{
        .jwt_secret = cfg.jwt_secret,
        .token_expiry_seconds = cfg.token_expiry_seconds,
    });
    var orgstruct_store = orgstruct.persistence.OrgStructStore.init(allocator, store_env.client);
    var orgstruct_svc = orgstruct.service.OrgStructService.init(allocator, io, &orgstruct_store, &sec);
    // Instance config JSON may override SMTP / OIDC issuer settings; env remains the default.
    // Keep parsed overrides alive for the full lifetime of Mailer & OAuthService.
    var smtp_host = cfg.smtp_host;
    var smtp_port = cfg.smtp_port;
    var smtp_username = cfg.smtp_username;
    var smtp_password = cfg.smtp_password;
    var smtp_from = cfg.smtp_from;
    var smtp_starttls = cfg.smtp_starttls;
    var oidc_issuer = cfg.app_host;
    var inst_overrides: ?instance_config.Overrides = null;
    defer if (inst_overrides) |*ov| ov.deinit(allocator);
    if (orgstruct_svc.getInstanceForTenant(1, 1) catch null) |inst| {
        defer inst.free(allocator);
        if (instance_config.parse(allocator, inst.config_json) catch null) |ov| {
            inst_overrides = ov;
            if (inst_overrides.?.smtp_host) |v| smtp_host = v;
            if (inst_overrides.?.smtp_port) |v| smtp_port = v;
            if (inst_overrides.?.smtp_username) |v| smtp_username = v;
            if (inst_overrides.?.smtp_password) |v| smtp_password = v;
            if (inst_overrides.?.smtp_from) |v| smtp_from = v;
            if (inst_overrides.?.smtp_starttls) |v| smtp_starttls = v;
            if (inst_overrides.?.oidc_issuer) |v| oidc_issuer = v;
        }
    }
    var mailer = mail.Mailer.init(
        allocator,
        io,
        smtp_host,
        smtp_port,
        smtp_username,
        smtp_password,
        smtp_from,
        smtp_starttls,
        cfg.mail_console,
    );
    defer mailer.deinit();
    var cache = cache_svc.CacheService.init(allocator, io, cfg.cache_max_entries, cfg.cache_ttl_seconds);
    defer cache.deinit();
    store.cache = &cache;

    var user_svc = user.service.UserService.init(
        &store,
        &sec,
        io,
        cfg.password_token_expiration_seconds,
        cfg.verification_token_expiration_seconds,
    );
    var task_store = task.persistence.TaskStore.init(allocator, store_env.client);
    var task_svc = task.service.TaskService.init(&task_store, io, cfg.task_max_attempts);
    var notify_store = notify.persistence.NotificationStore.init(allocator, store_env.client);
    var notify_svc = notify.service.NotificationService.init(allocator, io, &notify_store);
    var file_store = file.persistence.FileStore.init(allocator, store_env.client);
    var file_svc = file.service.FileService.init(allocator, io, &file_store, cfg.upload_dir, cfg.upload_max_bytes);
    try file_svc.ensureDir();
    var tenant_store = tenant.persistence.TenantStore.init(allocator, store_env.client);
    var tenant_svc = tenant.service.TenantService.init(allocator, io, &tenant_store);
    const default_tenant_id = try tenant_svc.ensureDefault();
    std.log.info("[tenant] default tenant ready (id={d})", .{default_tenant_id});

    var audit_store = audit.persistence.AuditStore.init(allocator, store_env.client);
    var audit_svc = audit.service.AuditService.init(allocator, io, &audit_store);

    var template_store = mail_template.persistence.TemplateStore.init(allocator, store_env.client);
    var template_svc = mail_template.service.MailTemplateService.init(allocator, io, &template_store);

    var ai_store = ai.persistence.AiStore.init(allocator, store_env.client);
    var ai_svc = try ai.service.AiService.init(allocator, io, &ai_store, .{
        .key_secret = cfg.ai_key_secret,
        .daily_run_limit = cfg.ai_daily_run_limit,
    }, .{
        .user_svc = &user_svc,
        .task_svc = &task_svc,
        .audit_svc = &audit_svc,
        .tenant_svc = &tenant_svc,
        .ai_store = &ai_store,
        .notify_svc = &notify_svc,
    });
    defer ai_svc.deinit();

    var iam_store = iam.persistence.IamStore.init(allocator, store_env.client);
    var iam_svc = iam.service.IamService.init(allocator, io, &iam_store, &sec);
    user_svc.bindIamService(&iam_svc);
    user_svc.argon2id = cfg.password_argon2id;
    var oauth_svc = oauth.service.OAuthService.initWithExtraKeys(allocator, io, &iam_svc, &user_svc, &sec, oidc_issuer, cfg.oidc_key_secrets);

    var event_store = eventstore.persistence.EventStore.init(allocator, store_env.client);
    const user_projection = eventstore.service.Projection{
        .name = "users_activity",
        .run = eventstore.user_projection.project,
    };
    const user_snapshot = eventstore.service.Projection{
        .name = eventstore.user_snapshot.projection_name,
        .run = eventstore.user_snapshot.project,
    };
    var event_svc = eventstore.service.EventService.init(allocator, io, &event_store, &[_]eventstore.service.Projection{ user_projection, user_snapshot });
    // Rebuild the user snapshot read model from the event stream at startup.
    const snapshot = eventstore.user_snapshot.replayAll(&event_store, allocator) catch null;
    if (snapshot) |blob| allocator.free(blob);
    var authz_store = authz.persistence.AuthzStore.init(allocator, store_env.client);
    authz_store.cache = &cache;
    var rate_limit_store = rate_limit_db.Store.init(allocator, store_env.client);
    var authz_svc = authz.service.AuthzService.initWithStore(allocator, &iam_svc, &authz_store);
    authorize_mw.install(&authz_svc);
    ProjectionCtx.svc = &event_svc;
    user_svc.bindEventService(&event_svc);
    var authz_api = authz.api.AuthzApi(@TypeOf(authz_svc), @TypeOf(user_svc)).init(&authz_svc, &user_svc);
    authz_api.audit = &audit_svc;
    var mfa_store = mfa.persistence.MfaStore.init(allocator, store_env.client);
    var mfa_svc = mfa.service.MfaService.init(allocator, io, &mfa_store, &sec);
    var idp_svc = mfa.idp.IdpService.initWithUsers(allocator, &mfa_store, &user_svc);
    var webauthn_svc = mfa.webauthn.WebauthnService.init(allocator, io, &mfa_store, &user_svc, .{
        .rp_id = cfg.webauthn_rp_id,
        .rp_name = cfg.webauthn_rp_name,
        .origin = cfg.webauthn_origin,
        .challenge_ttl_seconds = cfg.webauthn_challenge_ttl_seconds,
    });
    var wallet_store = web3.persistence.WalletStore.init(allocator, store_env.client);
    var web3_svc = web3.service.Web3Service.init(allocator, io, &wallet_store, &user_svc, &sec);
    var agent_store = agent.persistence.AgentStore.init(allocator, store_env.client);
    var agent_svc = agent.service.AgentService.init(allocator, io, &agent_store, &user_svc, &sec, cfg.app_host);
    var agent_api = agent.api.AgentApi(@TypeOf(agent_svc), @TypeOf(user_svc)).init(&agent_svc, &user_svc, default_tenant_id);
    agent_api.audit = &audit_svc;
    var saml_store = saml.persistence.SamlStore.init(allocator, store_env.client);
    var scim_store = scim.persistence.ScimStore.init(allocator, store_env.client);
    var scim_svc = scim.service.ScimService.init(allocator, io, &scim_store, &user_svc, default_tenant_id);
    scim_svc.iam = &iam_svc;
    var saml_svc = saml.service.SamlService.init(allocator, io, &saml_store, cfg.app_host, cfg.app_host);

    // ── ZigModu module lifecycle (Application API: scan + validate + start/stop) ──
    // The comptime ModuleGraph gate walks every declared module and dependency
    // edge; raise the eval branch quota for the expanded dependency graph.
    @setEvalBranchQuota(100_000);
    var app = try zmodu.Application.init(io, allocator, "zasdoor", .{
        tenant.module,
        user.module,
        auth.module,
        task.module,
        file.module,
        notify.module,
        system.module,
        audit.module,
        mail_template.module,
        ai.module,
        iam.module,
        oauth.module,
        eventstore.module,
        authz.module,
        mfa.module,
        web3.module,
        agent.module,
        orgstruct.module,
        saml.module,
        scim.module,
    }, .{});
    defer app.deinit();
    try app.start();
    defer app.stop();
    const module_count = app.modules.modules.count();

    // ── Background: task dispatcher + scheduled housekeeping ──
    var cleanup_ctx = CleanupCtx{
        .io = io,
        .user_store = &store,
        .notify_store = &notify_store,
        .audit_store = &audit_store,
        .iam_store = &iam_store,
        .mfa_store = &mfa_store,
        .authz_store = &authz_store,
        .saml_store = &saml_store,
        .rate_limit_store = &rate_limit_store,
        .password_token_max_age = cfg.password_token_expiration_seconds,
        .verification_token_max_age = cfg.verification_token_expiration_seconds,
        .notification_max_age = 30 * 24 * 3600,
        .audit_retention_seconds = cfg.audit_retention_days * 24 * 3600,
    };
    var scheduled_jobs = [_]scheduled.ScheduledJob{
        .{
            .name = "tokens.cleanup",
            .interval_seconds = 3600,
            .run = jobTokensCleanup,
            .ctx = &cleanup_ctx,
        },
        .{
            .name = "notify.prune",
            .interval_seconds = 24 * 3600,
            .run = jobNotifyPrune,
            .ctx = &cleanup_ctx,
        },
        .{
            .name = "audit.prune",
            .interval_seconds = 24 * 3600,
            .run = jobAuditPrune,
            .ctx = &cleanup_ctx,
        },
        .{
            .name = "oauth.codes.prune",
            .interval_seconds = 3600,
            .run = jobOAuthCodesPrune,
            .ctx = &cleanup_ctx,
        },
        .{
            .name = "login_attempts.prune",
            .interval_seconds = 24 * 3600,
            .run = jobLoginAttemptsPrune,
            .ctx = &cleanup_ctx,
        },
        .{
            .name = "rate_limit.prune",
            .interval_seconds = 3600,
            .run = jobRateLimitPrune,
            .ctx = &cleanup_ctx,
        },
        .{
            .name = "eventstore.project",
            .interval_seconds = 30,
            .run = jobEventProjections,
            .ctx = null,
        },
    };
    var scheduled_runner = scheduled.ScheduledRunner{ .jobs = &scheduled_jobs };

    const handler_registry = jobs.handlers(&mailer);
    var dispatcher = task.service.Dispatcher.init(
        allocator,
        io,
        &task_store,
        &handler_registry,
        cfg.task_retry_interval_seconds,
        300, // stale claim threshold (seconds)
    );
    dispatcher.scheduled = &scheduled_runner;
    try dispatcher.start();
    defer dispatcher.deinit();

    // ── HTTP API ──
    // per-IP 登录限流(而非全局单桶):每个客户端独立 20 token / 1 补。
    var login_registry = zmodu.RateLimiterRegistry.init(allocator, 20, 1);
    defer login_registry.deinit();

    var user_api = user.api.UserApi(@TypeOf(user_svc)).init(&user_svc, default_tenant_id, &audit_svc);
    var auth_api = auth.api.AuthApi(@TypeOf(user_svc)).init(&user_svc, cfg.app_host, &login_registry, &mailer, &task_svc, &notify_svc, &audit_svc, &template_svc, default_tenant_id);
    auth_api.mfa = &mfa_svc;
    var task_api = task.api.TaskApi(@TypeOf(task_svc), @TypeOf(user_svc)).init(&task_svc, &user_svc, &audit_svc);
    var file_api = file.api.FileApi(@TypeOf(file_svc), @TypeOf(user_svc)).init(&file_svc, &user_svc, &audit_svc, default_tenant_id);
    var notify_api = notify.api.NotificationApi(@TypeOf(notify_svc), @TypeOf(user_svc)).init(&notify_svc, &user_svc);
    var tenant_api = tenant.api.TenantApi(@TypeOf(tenant_svc), @TypeOf(user_svc)).init(&tenant_svc, &user_svc, &audit_svc);
    var audit_api = audit.api.AuditApi(@TypeOf(audit_svc), @TypeOf(user_svc)).init(&audit_svc, &user_svc);
    var mail_template_api = mail_template.api.MailTemplateApi(@TypeOf(template_svc), @TypeOf(user_svc)).init(&template_svc, &user_svc);
    var ai_api = ai.api.AiApi(@TypeOf(ai_svc), @TypeOf(user_svc)).init(&ai_svc, &user_svc);
    var iam_api = iam.api.IamApi(@TypeOf(iam_svc), @TypeOf(user_svc)).init(&iam_svc, &user_svc, &audit_svc, default_tenant_id);
    var oauth_api = oauth.api.OAuthApi(@TypeOf(oauth_svc), @TypeOf(user_svc)).init(&oauth_svc, &user_svc);
    var mfa_api = mfa.api.MfaApi(@TypeOf(mfa_svc), @TypeOf(user_svc)).init(&mfa_svc, &user_svc, default_tenant_id);
    mfa_api.audit = &audit_svc;
    mfa_api.login_registry = &login_registry;
    var webauthn_api = mfa.webauthn_api.WebauthnApi(@TypeOf(webauthn_svc), @TypeOf(user_svc)).init(&webauthn_svc, &user_svc, &login_registry, default_tenant_id);
    var orgstruct_api = orgstruct.api.OrgStructApi(@TypeOf(orgstruct_svc), @TypeOf(user_svc)).init(&orgstruct_svc, &user_svc, &audit_svc, default_tenant_id);
    var saml_api = saml.api.SamlApi(@TypeOf(saml_svc), @TypeOf(user_svc)).init(&saml_svc, &idp_svc, &user_svc, default_tenant_id);
    saml_api.audit = &audit_svc;
    var scim_api = scim.api.ScimApi(@TypeOf(scim_svc)).init(&scim_svc);
    scim_api.audit = &audit_svc;
    var web3_api = web3.api.Web3Api(@TypeOf(web3_svc), @TypeOf(user_svc)).init(&web3_svc, &user_svc, default_tenant_id);
    var idp_api = mfa.idp_api.IdpApi(@TypeOf(idp_svc), @TypeOf(user_svc)).init(&idp_svc, &user_svc, default_tenant_id);
    idp_api.audit = &audit_svc;
    var system_api = system.api.SystemApi(
        @TypeOf(cache),
        @TypeOf(task_svc),
        @TypeOf(user_svc),
        @TypeOf(file_svc),
        @TypeOf(notify_svc),
        @TypeOf(tenant_svc),
    ).init(
        &cache,
        &task_svc,
        &user_svc,
        &file_svc,
        &notify_svc,
        &tenant_svc,
        io,
        zmodu.time.wallClockSeconds(io),
        @tagName(kind),
        cfg.smtp_host.len > 0,
        cfg.mail_console,
        module_count,
    );

    var server = zmodu.http.Server.initWithConfig(io, allocator, .{
        .port = cfg.http_port,
        .name = "zasdoor",
        .max_body_size = cfg.upload_max_bytes + 64 * 1024,
        // accept back-pressure: instant 503 over the cap (fd/memory protection),
        // with a per-request timeout as the drain bound.
        .max_connections = cfg.http_max_connections,
        .over_limit_response = .unavailable,
        .request_timeout_ms = cfg.http_request_timeout_ms,
    });
    defer server.deinit();

    const origins = try parseCorsOrigins(allocator, cfg.cors_origins);
    defer allocator.free(origins);

    var access_log = try access_log_mod.AccessLog.init(allocator, io, 4096);
    defer access_log.deinit();
    var metrics = metrics_mod.Metrics.init(io);
    // Correlation headers only: per-request info logs contend on the global
    // stderr lock under load. Structured access records stay in the ring log.
    try server.addMiddleware(zmodu.http.tracingMiddlewareWith(.{ .log_requests = false }));
    var otlp_exporter = otlp.Exporter.init(allocator, io, .{ .endpoint = cfg.otlp_endpoint, .service_name = cfg.otlp_service_name });
    try otlp_exporter.start();
    defer otlp_exporter.deinit();
    try server.addMiddleware(otlp.middleware(&otlp_exporter));
    try server.addMiddleware(rate_limit_db.sharedWithTrust("global", &rate_limit_store, 600, 60, cfg.trust_proxy_headers));
    try server.addMiddleware(metrics.middleware());
    try server.addMiddleware(try sec_headers.securityHeaders());
    try server.addMiddleware(access_log.middleware());
    try server.addMiddleware(try zmodu.http.http_middleware.cors(.{ .allow_origins = origins }));

    // Runtime route scope (zmodu v0.40+: RouteGroup removed, use Router.scope).
    // Scoped routes land in the trie and the scope middleware chain but are
    // outside the comptime catalog, matching the old group() contract.
    var router_state: void = {};
    var router = zmodu.http.Router(void).init(io, allocator, &server, &router_state);
    defer router.deinit();
    var v1 = router.scope("/api/v1");
    try auth_api.registerRoutes(&v1);
    try user_api.registerRoutes(&v1);
    try task_api.registerRoutes(&v1);
    try file_api.registerRoutes(&v1);
    try notify_api.registerRoutes(&v1);
    try tenant_api.registerRoutes(&v1);
    try audit_api.registerRoutes(&v1);
    try mail_template_api.registerRoutes(&v1);
    try ai_api.registerRoutes(&v1);
    try iam_api.registerRoutes(&v1);
    try orgstruct_api.registerRoutes(&v1);
    try authz_api.registerRoutes(&v1);
    try mfa_api.registerRoutes(&v1);
    try webauthn_api.registerRoutes(&v1);
    try idp_api.registerRoutes(&v1);
    try web3_api.registerRoutes(&v1);
    try agent_api.registerRoutes(&v1);
    try scim_api.registerAdminRoutes(&v1);
    try system_api.registerRoutes(&v1);

    // OAuth2 / OIDC public protocol endpoints (server root, no /api prefix).
    try oauth_api.registerRoutes(&server);
    try saml_api.registerRoutes(&server, &v1);
    try scim_api.registerRoutes(&server);

    // Health: liveness at the server root (probe convention) and readiness
    // under the API prefix (checks the data store).
    const Ready = struct {
        var client_ref: *schema.Client = undefined;
    };
    Ready.client_ref = &store_env.client;
    try server.addRoute(.{
        .method = .GET,
        .path = "health/live",
        .handler = struct {
            fn handle(ctx: *zmodu.http.Context) !void {
                try ctx.json(200, "{\"code\":0,\"msg\":\"ok\",\"data\":{\"status\":\"UP\"}}");
            }
        }.handle,
    });
    try server.addRoute(.{
        .method = .GET,
        .path = "api/v1/health/live",
        .handler = struct {
            fn handle(ctx: *zmodu.http.Context) !void {
                try ctx.json(200, "{\"code\":0,\"msg\":\"ok\",\"data\":{\"status\":\"UP\"}}");
            }
        }.handle,
    });
    try server.addRoute(.{
        .method = .GET,
        .path = "api/v1/health/ready",
        .handler = struct {
            fn handle(ctx: *zmodu.http.Context) !void {
                // Cheap connectivity probe: no user-row allocation/scan.
                Ready.client_ref.driver.ping() catch {
                    try ctx.sendErrorResponse(503, 503, "数据库不可用");
                    return;
                };
                try ctx.json(200, "{\"code\":0,\"msg\":\"ok\",\"data\":{\"status\":\"READY\"}}");
            }
        }.handle,
    });
    // Prometheus metrics (public, like the health probes).
    const MetricsRoute = struct {
        var metrics_ref: *metrics_mod.Metrics = undefined;
        var allow_ips: []const u8 = "";
        var dispatcher_ref: *task.service.Dispatcher = undefined;
        var pg_pool: ?*db_mod.PgPool = null;
        var pg_bridge: ?*db_mod.PgPoolBridge = null;
    };
    MetricsRoute.metrics_ref = &metrics;
    MetricsRoute.allow_ips = cfg.metrics_allow_ips;
    MetricsRoute.dispatcher_ref = &dispatcher;
    MetricsRoute.pg_pool = store_env.pg_pool;
    MetricsRoute.pg_bridge = store_env.pg_bridge;
    try server.addRoute(.{
        .method = .GET,
        .path = "metrics",
        .handler = struct {
            fn handle(ctx: *zmodu.http.Context) !void {
                // /metrics IP 白名单(空 = 允许全部;生产建议限制到监控网段)。
                if (MetricsRoute.allow_ips.len > 0) {
                    const ip = zmodu.http.RequestUtil.getRealIp(ctx);
                    var allowed = false;
                    var it = std.mem.splitScalar(u8, MetricsRoute.allow_ips, ',');
                    while (it.next()) |a| {
                        if (std.mem.eql(u8, std.mem.trim(u8, a, " \t"), ip)) {
                            allowed = true;
                            break;
                        }
                    }
                    if (!allowed) {
                        try ctx.sendErrorResponse(403, 403, "forbidden");
                        return;
                    }
                }
                const body = try MetricsRoute.metrics_ref.renderPrometheus(ctx.allocator, zmodu.time.wallClockSeconds(ctx.io orelse return error.InternalError));
                defer ctx.allocator.free(body);
                var pg_aw: std.Io.Writer.Allocating = .init(ctx.allocator);
                defer pg_aw.deinit();
                if (MetricsRoute.pg_pool) |pool| {
                    if (MetricsRoute.pg_bridge) |bridge| {
                        try bridge.writePrometheus(&pg_aw.writer, "pg", pool.stats());
                    }
                }
                // Dispatcher counters (previously only incremented internally).
                const full = try std.fmt.allocPrint(ctx.allocator, "{s}{s}" ++
                    "# HELP zasdoor_task_processed_total Background tasks completed by the dispatcher.\n" ++
                    "# TYPE zasdoor_task_processed_total counter\n" ++
                    "zasdoor_task_processed_total {d}\n" ++
                    "# HELP zasdoor_task_failed_total Background tasks that ended failed.\n" ++
                    "# TYPE zasdoor_task_failed_total counter\n" ++
                    "zasdoor_task_failed_total {d}\n", .{
                    body,
                    pg_aw.writer.buffered(),
                    MetricsRoute.dispatcher_ref.processed.load(.monotonic),
                    MetricsRoute.dispatcher_ref.failed.load(.monotonic),
                });
                defer ctx.allocator.free(full);
                try ctx.text(200, full);
            }
        }.handle,
    });

    std.log.info("zasdoor listening on http://127.0.0.1:{d} (admin CLI: zig build admin -- --help)", .{cfg.http_port});

    // 优雅关闭:SIGINT/SIGTERM → 停止 accept → 排空在途请求 → 停 modules。
    const sig = std.posix.Sigaction{
        .handler = .{ .handler = onShutdownSignal },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.INT, &sig, null);
    std.posix.sigaction(std.posix.SIG.TERM, &sig, null);

    const ServerThread = struct {
        fn run(s: *zmodu.http.Server) !void {
            try s.start(); // 阻塞;stop() 后返回(内部 await 在途请求)
        }
    };
    const server_handle = try std.Thread.spawn(.{ .stack_size = 4 * 1024 * 1024 }, ServerThread.run, .{&server});

    const poll = std.posix.timespec{ .sec = 0, .nsec = 100 * std.time.ns_per_ms };
    while (!ShutdownFlag.requested.load(.acquire)) {
        _ = std.c.nanosleep(&poll, null);
    }
    std.log.info("shutdown signal received, draining in-flight requests...", .{});
    server.stop();
    server_handle.join();
    std.log.info("server stopped gracefully (zasdoor {s})", .{build_info.version});
}

/// Parse `ZASDOOR_CORS_ORIGINS` ("*" or a comma-separated allow-list) into
/// the `[]const []const u8` slice the CORS middleware expects.
fn parseCorsOrigins(allocator: std.mem.Allocator, spec: []const u8) ![]const []const u8 {
    const trimmed = std.mem.trim(u8, spec, " \t");
    if (std.mem.eql(u8, trimmed, "*") or trimmed.len == 0) {
        return allocator.dupe([]const u8, &.{"*"});
    }
    var out = std.ArrayList([]const u8).empty;
    errdefer out.deinit(allocator);
    var it = std.mem.splitScalar(u8, trimmed, ',');
    while (it.next()) |raw| {
        const origin = std.mem.trim(u8, raw, " \t");
        if (origin.len > 0) try out.append(allocator, origin);
    }
    if (out.items.len == 0) return allocator.dupe([]const u8, &.{"*"});
    return out.toOwnedSlice(allocator);
}
