//! Persistence over the zent Client for the ZenaIAM kernel.
//!
//! Results are duped into plain DTOs (like the existing user/tenant stores)
//! so the zent entity lifecycle never leaks past this boundary.

const std = @import("std");
const zent = @import("zent");
const crud = zent.crud_helpers;
const model = @import("model.zig");
const schema = @import("../../schema.zig");

const graph = zent.codegen.graph.buildGraph(&.{
    model.Organization,
    model.Project,
    model.Application,
    model.Role,
    model.RoleAssignment,
    model.Session,
    model.AuthorizationCode,
    model.RefreshToken,
    model.Consent,
    model.DeviceCode,
});
pub const infos = graph.types;
/// Shared, application-wide typed client (all schemas registered in schema.zig).
pub const Client = schema.Client;

pub const OrganizationInfo = infos[0];
pub const ProjectInfo = infos[1];
pub const ApplicationInfo = infos[2];
pub const RoleInfo = infos[3];
pub const RoleAssignmentInfo = infos[4];
pub const SessionInfo = infos[5];
pub const AuthorizationCodeInfo = infos[6];
pub const RefreshTokenInfo = infos[7];
pub const ConsentInfo = infos[8];
pub const DeviceCodeInfo = infos[9];

// ── Row DTOs ────────────────────────────────────────────────────────

/// Persisted RFC 8628 device code (see model.DeviceCode).
pub const DeviceCodeRow = struct {
    id: i64,
    tenant_id: i64,
    application_id: i64,
    device_code_hash: []const u8,
    user_code: []const u8,
    scope: []const u8,
    user_id: i64,
    status: []const u8,
    expires_at: i64,
    last_polled_at: i64,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: DeviceCodeRow, a: std.mem.Allocator) void {
        a.free(self.device_code_hash);
        a.free(self.user_code);
        a.free(self.scope);
        a.free(self.status);
    }
};

pub const OrganizationRow = struct {
    id: i64,
    tenant_id: i64,
    name: []const u8,
    description: []const u8,
    domain: []const u8,
    active: bool,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: OrganizationRow, a: std.mem.Allocator) void {
        a.free(self.name);
        a.free(self.description);
        a.free(self.domain);
    }
};

pub const ProjectRow = struct {
    id: i64,
    tenant_id: i64,
    org_id: i64,
    name: []const u8,
    description: []const u8,
    active: bool,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: ProjectRow, a: std.mem.Allocator) void {
        a.free(self.name);
        a.free(self.description);
    }
};

pub const ApplicationRow = struct {
    id: i64,
    tenant_id: i64,
    project_id: i64,
    name: []const u8,
    type: []const u8,
    client_id: []const u8,
    client_secret_hash: []const u8,
    redirect_uris: []const u8,
    post_logout_redirect_uris: []const u8,
    allowed_origins: []const u8,
    grant_types: []const u8,
    response_types: []const u8,
    scopes: []const u8,
    access_token_ttl: i64,
    refresh_token_ttl: i64,
    pkce_required: bool,
    active: bool,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: ApplicationRow, a: std.mem.Allocator) void {
        a.free(self.name);
        a.free(self.type);
        a.free(self.client_id);
        a.free(self.client_secret_hash);
        a.free(self.redirect_uris);
        a.free(self.post_logout_redirect_uris);
        a.free(self.allowed_origins);
        a.free(self.grant_types);
        a.free(self.response_types);
        a.free(self.scopes);
    }
};

pub const RoleRow = struct {
    id: i64,
    tenant_id: i64,
    project_id: i64,
    key: []const u8,
    name: []const u8,
    permissions: []const u8,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: RoleRow, a: std.mem.Allocator) void {
        a.free(self.key);
        a.free(self.name);
        a.free(self.permissions);
    }
};

pub const RoleAssignmentRow = struct {
    id: i64,
    tenant_id: i64,
    user_id: i64,
    role_id: i64,
    project_id: i64,
    created_at: i64,
    updated_at: i64,
};

pub const SessionRow = struct {
    id: i64,
    tenant_id: i64,
    user_id: i64,
    client_id: i64,
    device_id: []const u8,
    ip: []const u8,
    user_agent: []const u8,
    auth_method: []const u8,
    last_seen_at: i64,
    expires_at: i64,
    revoked_at: i64,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: SessionRow, a: std.mem.Allocator) void {
        a.free(self.device_id);
        a.free(self.ip);
        a.free(self.user_agent);
        a.free(self.auth_method);
    }
};

pub const AuthorizationCodeRow = struct {
    id: i64,
    tenant_id: i64,
    application_id: i64,
    user_id: i64,
    code_hash: []const u8,
    redirect_uri: []const u8,
    scope: []const u8,
    nonce: []const u8,
    code_challenge: []const u8,
    code_challenge_method: []const u8,
    expires_at: i64,
    used_at: i64,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: AuthorizationCodeRow, a: std.mem.Allocator) void {
        a.free(self.code_hash);
        a.free(self.redirect_uri);
        a.free(self.scope);
        a.free(self.nonce);
        a.free(self.code_challenge);
        a.free(self.code_challenge_method);
    }
};

pub const RefreshTokenRow = struct {
    id: i64,
    tenant_id: i64,
    application_id: i64,
    user_id: i64,
    session_id: i64,
    token_hash: []const u8,
    scope: []const u8,
    expires_at: i64,
    revoked_at: i64,
    family_id: []const u8,
    rotated_at: i64,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: RefreshTokenRow, a: std.mem.Allocator) void {
        a.free(self.token_hash);
        a.free(self.scope);
        a.free(self.family_id);
    }
};

pub const ConsentRow = struct {
    id: i64,
    tenant_id: i64,
    application_id: i64,
    user_id: i64,
    scope: []const u8,
    granted_at: i64,
    created_at: i64,
    updated_at: i64,

    pub fn free(self: ConsentRow, a: std.mem.Allocator) void {
        a.free(self.scope);
    }
};

pub const OrgListResult = struct {
    items: []OrganizationRow,
    total: i64,

    pub fn free(self: *OrgListResult, a: std.mem.Allocator) void {
        for (self.items) |r| r.free(a);
        a.free(self.items);
    }
};

pub const ProjectListResult = struct {
    items: []ProjectRow,
    total: i64,

    pub fn free(self: *ProjectListResult, a: std.mem.Allocator) void {
        for (self.items) |r| r.free(a);
        a.free(self.items);
    }
};

pub const ApplicationListResult = struct {
    items: []ApplicationRow,
    total: i64,

    pub fn free(self: *ApplicationListResult, a: std.mem.Allocator) void {
        for (self.items) |r| r.free(a);
        a.free(self.items);
    }
};

pub const RoleListResult = struct {
    items: []RoleRow,
    total: i64,

    pub fn free(self: *RoleListResult, a: std.mem.Allocator) void {
        for (self.items) |r| r.free(a);
        a.free(self.items);
    }
};

pub const SessionListResult = struct {
    items: []SessionRow,
    total: i64,

    pub fn free(self: *SessionListResult, a: std.mem.Allocator) void {
        for (self.items) |r| r.free(a);
        a.free(self.items);
    }
};

// ── Store ───────────────────────────────────────────────────────────

pub const IamStore = struct {
    allocator: std.mem.Allocator,
    client: Client,

    pub fn init(allocator: std.mem.Allocator, client: Client) IamStore {
        return .{ .allocator = allocator, .client = client };
    }

    fn ts(e: anytype) i64 {
        return @as(?i64, e) orelse 0;
    }

    // ── Organization ─────────────────────────────────────────

    fn dupOrg(self: *IamStore, e: anytype) !OrganizationRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .name = try self.allocator.dupe(u8, e.name),
            .description = try self.allocator.dupe(u8, e.description),
            .domain = try self.allocator.dupe(u8, e.domain),
            .active = e.active,
            .created_at = ts(e.created_at),
            .updated_at = ts(e.updated_at),
        };
    }

    pub fn createOrganization(self: *IamStore, tenant_id: i64, name: []const u8, description: []const u8, domain: []const u8, now: i64) !i64 {
        var b = try self.client.organization.Create();
        defer b.deinit();
        _ = try b.setFieldValue("tenant_id", tenant_id);
        _ = try b.setFieldValue("name", name);
        _ = try b.setFieldValue("description", description);
        _ = try b.setFieldValue("domain", domain);
        _ = try b.setFieldValue("active", true);
        _ = try b.setFieldValue("created_at", now);
        _ = try b.setFieldValue("updated_at", now);
        var row = try b.Save();
        defer zent.codegen.deinitEntity(infos, OrganizationInfo, &row, self.allocator);
        return row.id;
    }

    /// Tenant-scoped lookup: a row from another tenant is indistinguishable
    /// from a missing row (no cross-tenant IDOR).
    pub fn getOrganizationForTenant(self: *IamStore, id: i64, tenant_id: i64) !?OrganizationRow {
        const preds = self.client.organization.predicates;
        const id_q = preds.idEQ(.{ .int = id });
        const tenant_q = preds.tenant_idEQ(.{ .int = tenant_id });
        var e = (try crud.first(self.client.organization, .{zent.sql.And(&id_q, &tenant_q)})) orelse return null;
        defer zent.codegen.deinitEntity(infos, OrganizationInfo, &e, self.allocator);
        return try self.dupOrg(e);
    }

    /// Compatibility lookup. Prefer getOrganizationForTenant when the caller
    /// knows the tenant; without a scope this returns the first matching row.
    pub fn getOrganization(self: *IamStore, id: i64) !?OrganizationRow {
        var e = (try crud.get(self.client.organization, id)) orelse return null;
        defer zent.codegen.deinitEntity(infos, OrganizationInfo, &e, self.allocator);
        return try self.dupOrg(e);
    }

    pub fn listOrganizations(self: *IamStore, page: usize, page_size: usize, tenant_id: ?i64) !OrgListResult {
        const preds = self.client.organization.predicates;
        var preds_buf: [1]zent.sql.Predicate = undefined;
        var n: usize = 0;
        if (tenant_id) |tid| {
            preds_buf[0] = preds.tenant_idEQ(.{ .int = tid });
            n = 1;
        }
        var result = try crud.paginatedWithOptions(self.client.organization, preds_buf[0..n], .{ .sort_col = "id" }, page, page_size);
        defer result.deinit(infos, OrganizationInfo, self.allocator);
        var out = try self.allocator.alloc(OrganizationRow, result.items.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (result.items.items) |e| {
            out[i] = try self.dupOrg(e);
            i += 1;
        }
        return .{ .items = out, .total = result.total };
    }

    pub fn deleteOrganization(self: *IamStore, id: i64) !void {
        const preds = self.client.organization.predicates;
        var d = self.client.organization.Delete();
        defer d.deinit();
        _ = try d.Where(.{preds.idEQ(.{ .int = id })});
        _ = try d.Exec();
    }

    // ── Project ──────────────────────────────────────────────

    fn dupProject(self: *IamStore, e: anytype) !ProjectRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .org_id = e.org_id,
            .name = try self.allocator.dupe(u8, e.name),
            .description = try self.allocator.dupe(u8, e.description),
            .active = e.active,
            .created_at = ts(e.created_at),
            .updated_at = ts(e.updated_at),
        };
    }

    pub fn createProject(self: *IamStore, tenant_id: i64, org_id: i64, name: []const u8, description: []const u8, now: i64) !i64 {
        var b = try self.client.project.Create();
        defer b.deinit();
        _ = try b.setFieldValue("tenant_id", tenant_id);
        _ = try b.setFieldValue("org_id", org_id);
        _ = try b.setFieldValue("name", name);
        _ = try b.setFieldValue("description", description);
        _ = try b.setFieldValue("active", true);
        _ = try b.setFieldValue("created_at", now);
        _ = try b.setFieldValue("updated_at", now);
        var row = try b.Save();
        defer zent.codegen.deinitEntity(infos, ProjectInfo, &row, self.allocator);
        return row.id;
    }

    pub fn getProjectForTenant(self: *IamStore, id: i64, tenant_id: i64) !?ProjectRow {
        const preds = self.client.project.predicates;
        const id_q = preds.idEQ(.{ .int = id });
        const tenant_q = preds.tenant_idEQ(.{ .int = tenant_id });
        var e = (try crud.first(self.client.project, .{zent.sql.And(&id_q, &tenant_q)})) orelse return null;
        defer zent.codegen.deinitEntity(infos, ProjectInfo, &e, self.allocator);
        return try self.dupProject(e);
    }

    pub fn getProject(self: *IamStore, id: i64) !?ProjectRow {
        var e = (try crud.get(self.client.project, id)) orelse return null;
        defer zent.codegen.deinitEntity(infos, ProjectInfo, &e, self.allocator);
        return try self.dupProject(e);
    }

    pub fn listProjects(self: *IamStore, page: usize, page_size: usize, tenant_id: ?i64) !ProjectListResult {
        const preds = self.client.project.predicates;
        var preds_buf: [1]zent.sql.Predicate = undefined;
        var n: usize = 0;
        if (tenant_id) |tid| {
            preds_buf[0] = preds.tenant_idEQ(.{ .int = tid });
            n = 1;
        }
        var result = try crud.paginatedWithOptions(self.client.project, preds_buf[0..n], .{ .sort_col = "id" }, page, page_size);
        defer result.deinit(infos, ProjectInfo, self.allocator);

        var out = try self.allocator.alloc(ProjectRow, result.items.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (result.items.items) |e| {
            out[i] = try self.dupProject(e);
            i += 1;
        }
        return .{ .items = out, .total = result.total };
    }

    pub fn deleteProject(self: *IamStore, id: i64) !void {
        const preds = self.client.project.predicates;
        var d = self.client.project.Delete();
        defer d.deinit();
        _ = try d.Where(.{preds.idEQ(.{ .int = id })});
        _ = try d.Exec();
    }

    // ── Application ──────────────────────────────────────────

    fn dupApplication(self: *IamStore, e: anytype) !ApplicationRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .project_id = e.project_id,
            .name = try self.allocator.dupe(u8, e.name),
            .type = try self.allocator.dupe(u8, e.type),
            .client_id = try self.allocator.dupe(u8, e.client_id),
            .client_secret_hash = try self.allocator.dupe(u8, e.client_secret_hash),
            .redirect_uris = try self.allocator.dupe(u8, e.redirect_uris),
            .post_logout_redirect_uris = try self.allocator.dupe(u8, e.post_logout_redirect_uris),
            .allowed_origins = try self.allocator.dupe(u8, e.allowed_origins),
            .grant_types = try self.allocator.dupe(u8, e.grant_types),
            .response_types = try self.allocator.dupe(u8, e.response_types),
            .scopes = try self.allocator.dupe(u8, e.scopes),
            .access_token_ttl = e.access_token_ttl,
            .refresh_token_ttl = e.refresh_token_ttl,
            .pkce_required = e.pkce_required,
            .active = e.active,
            .created_at = ts(e.created_at),
            .updated_at = ts(e.updated_at),
        };
    }

    pub fn createApplication(
        self: *IamStore,
        tenant_id: i64,
        project_id: i64,
        name: []const u8,
        app_type: []const u8,
        client_id: []const u8,
        secret_hash: []const u8,
        redirect_uris: []const u8,
        post_logout_redirect_uris: []const u8,
        allowed_origins: []const u8,
        grant_types: []const u8,
        response_types: []const u8,
        scopes: []const u8,
        access_token_ttl: i64,
        refresh_token_ttl: i64,
        pkce_required: bool,
        now: i64,
    ) !i64 {
        var b = try self.client.application.Create();
        defer b.deinit();
        _ = try b.setFieldValue("tenant_id", tenant_id);
        _ = try b.setFieldValue("project_id", project_id);
        _ = try b.setFieldValue("name", name);
        _ = try b.setFieldValue("type", app_type);
        _ = try b.setFieldValue("client_id", client_id);
        _ = try b.setFieldValue("client_secret_hash", secret_hash);
        _ = try b.setFieldValue("redirect_uris", redirect_uris);
        _ = try b.setFieldValue("post_logout_redirect_uris", post_logout_redirect_uris);
        _ = try b.setFieldValue("allowed_origins", allowed_origins);
        _ = try b.setFieldValue("grant_types", grant_types);
        _ = try b.setFieldValue("response_types", response_types);
        _ = try b.setFieldValue("scopes", scopes);
        _ = try b.setFieldValue("access_token_ttl", access_token_ttl);
        _ = try b.setFieldValue("refresh_token_ttl", refresh_token_ttl);
        _ = try b.setFieldValue("pkce_required", pkce_required);
        _ = try b.setFieldValue("active", true);
        _ = try b.setFieldValue("created_at", now);
        _ = try b.setFieldValue("updated_at", now);
        var row = try b.Save();
        defer zent.codegen.deinitEntity(infos, ApplicationInfo, &row, self.allocator);
        return row.id;
    }

    pub fn getApplicationForTenant(self: *IamStore, id: i64, tenant_id: i64) !?ApplicationRow {
        const preds = self.client.application.predicates;
        const id_q = preds.idEQ(.{ .int = id });
        const tenant_q = preds.tenant_idEQ(.{ .int = tenant_id });
        var e = (try crud.first(self.client.application, .{zent.sql.And(&id_q, &tenant_q)})) orelse return null;
        defer zent.codegen.deinitEntity(infos, ApplicationInfo, &e, self.allocator);
        return try self.dupApplication(e);
    }

    pub fn getApplication(self: *IamStore, id: i64) !?ApplicationRow {
        var e = (try crud.get(self.client.application, id)) orelse return null;
        defer zent.codegen.deinitEntity(infos, ApplicationInfo, &e, self.allocator);
        return try self.dupApplication(e);
    }

    /// Tenant-scoped client_id lookup. client_id is globally unique in most
    /// deployments, but callers with a tenant must never resolve a foreign row.
    pub fn getApplicationByClientIdForTenant(self: *IamStore, client_id: []const u8, tenant_id: i64) !?ApplicationRow {
        const preds = self.client.application.predicates;
        const client_q = preds.client_idEQ(.{ .string = client_id });
        const tenant_q = preds.tenant_idEQ(.{ .int = tenant_id });
        var e = (try crud.first(self.client.application, .{zent.sql.And(&client_q, &tenant_q)})) orelse return null;
        defer zent.codegen.deinitEntity(infos, ApplicationInfo, &e, self.allocator);
        return try self.dupApplication(e);
    }

    pub fn getApplicationByClientId(self: *IamStore, client_id: []const u8) !?ApplicationRow {
        const preds = self.client.application.predicates;
        var e = (try crud.first(self.client.application, .{preds.client_idEQ(.{ .string = client_id })})) orelse return null;
        defer zent.codegen.deinitEntity(infos, ApplicationInfo, &e, self.allocator);
        return try self.dupApplication(e);
    }

    pub fn listApplicationsByProjectForTenant(self: *IamStore, project_id: i64, tenant_id: i64) !ApplicationListResult {
        const preds = self.client.application.predicates;
        const project_q = preds.project_idEQ(.{ .int = project_id });
        const tenant_q = preds.tenant_idEQ(.{ .int = tenant_id });
        const rows = try crud.all(self.client.application, .{zent.sql.And(&project_q, &tenant_q)});
        defer zent.crud_helpers.deinitRows(infos, ApplicationInfo, rows, self.allocator);
        var out = try self.allocator.alloc(ApplicationRow, rows.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (rows.items) |e| {
            out[i] = try self.dupApplication(e);
            i += 1;
        }
        return .{ .items = out, .total = @intCast(i) };
    }

    /// Legacy project-scoped list. When the parent project exists, its tenant
    /// is used as an implicit scope so a guessed project_id cannot enumerate
    /// another tenant's applications. project_id == 0 keeps the unscoped
    /// behaviour for bootstrap/administrative callers.
    pub fn listApplicationsByProject(self: *IamStore, project_id: i64) !ApplicationListResult {
        if (project_id != 0) {
            if (try self.getProject(project_id)) |parent| {
                defer parent.free(self.allocator);
                return self.listApplicationsByProjectForTenant(project_id, parent.tenant_id);
            } else {
                return .{ .items = try self.allocator.alloc(ApplicationRow, 0), .total = 0 };
            }
        }
        const preds = self.client.application.predicates;
        const rows = try crud.all(self.client.application, .{preds.project_idEQ(.{ .int = project_id })});
        defer zent.crud_helpers.deinitRows(infos, ApplicationInfo, rows, self.allocator);

        var out = try self.allocator.alloc(ApplicationRow, rows.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (rows.items) |e| {
            out[i] = try self.dupApplication(e);
            i += 1;
        }
        return .{ .items = out, .total = @intCast(i) };
    }

    pub fn deleteApplication(self: *IamStore, id: i64) !void {
        var tx = try zent.codegen.beginTx(schema.infos, self.client);
        defer tx.deinit();
        {
            const preds = tx.client.consent.predicates;
            var d = tx.client.consent.Delete();
            defer d.deinit();
            _ = try d.Where(.{preds.application_idEQ(.{ .int = id })});
            _ = try d.Exec();
        }
        {
            const preds = tx.client.refresh_token.predicates;
            var d = tx.client.refresh_token.Delete();
            defer d.deinit();
            _ = try d.Where(.{preds.application_idEQ(.{ .int = id })});
            _ = try d.Exec();
        }
        {
            const preds = tx.client.authorization_code.predicates;
            var d = tx.client.authorization_code.Delete();
            defer d.deinit();
            _ = try d.Where(.{preds.application_idEQ(.{ .int = id })});
            _ = try d.Exec();
        }
        {
            const preds = tx.client.device_code.predicates;
            var d = tx.client.device_code.Delete();
            defer d.deinit();
            _ = try d.Where(.{preds.application_idEQ(.{ .int = id })});
            _ = try d.Exec();
        }
        {
            const preds = tx.client.application.predicates;
            var d = tx.client.application.Delete();
            defer d.deinit();
            _ = try d.Where(.{preds.idEQ(.{ .int = id })});
            _ = try d.Exec();
        }
        try tx.commit();
    }

    // ── Role ─────────────────────────────────────────────────

    fn dupRole(self: *IamStore, e: anytype) !RoleRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .project_id = e.project_id,
            .key = try self.allocator.dupe(u8, e.key),
            .name = try self.allocator.dupe(u8, e.name),
            .permissions = try self.allocator.dupe(u8, e.permissions),
            .created_at = ts(e.created_at),
            .updated_at = ts(e.updated_at),
        };
    }

    pub fn createRole(self: *IamStore, tenant_id: i64, project_id: i64, key: []const u8, name: []const u8, permissions: []const u8, now: i64) !i64 {
        var b = try self.client.role.Create();
        defer b.deinit();
        _ = try b.setFieldValue("tenant_id", tenant_id);
        _ = try b.setFieldValue("project_id", project_id);
        _ = try b.setFieldValue("key", key);
        _ = try b.setFieldValue("name", name);
        _ = try b.setFieldValue("permissions", permissions);
        _ = try b.setFieldValue("created_at", now);
        _ = try b.setFieldValue("updated_at", now);
        var row = try b.Save();
        defer zent.codegen.deinitEntity(infos, RoleInfo, &row, self.allocator);
        return row.id;
    }

    pub fn getRoleForTenant(self: *IamStore, id: i64, tenant_id: i64) !?RoleRow {
        const preds = self.client.role.predicates;
        const id_q = preds.idEQ(.{ .int = id });
        const tenant_q = preds.tenant_idEQ(.{ .int = tenant_id });
        var e = (try crud.first(self.client.role, .{zent.sql.And(&id_q, &tenant_q)})) orelse return null;
        defer zent.codegen.deinitEntity(infos, RoleInfo, &e, self.allocator);
        return try self.dupRole(e);
    }

    pub fn getRole(self: *IamStore, id: i64) !?RoleRow {
        var e = (try crud.get(self.client.role, id)) orelse return null;
        defer zent.codegen.deinitEntity(infos, RoleInfo, &e, self.allocator);
        return try self.dupRole(e);
    }

    pub fn listRolesByIds(self: *IamStore, role_ids: []const i64, tenant_id: ?i64) ![]RoleRow {
        if (role_ids.len == 0) return try self.allocator.alloc(RoleRow, 0);
        var vals = try self.allocator.alloc(zent.sql.Value, role_ids.len);
        defer self.allocator.free(vals);
        for (role_ids, 0..) |id, i| vals[i] = .{ .int = id };

        const preds = self.client.role.predicates;
        var buf: [2]zent.sql.Predicate = undefined;
        var n: usize = 0;
        buf[n] = preds.idIn(vals);
        n += 1;
        if (tenant_id) |tid| {
            buf[n] = preds.tenant_idEQ(.{ .int = tid });
            n += 1;
        }

        var q = self.client.role.Query();
        defer q.deinit();
        _ = try q.Where(buf[0..n]);
        var rows = try q.All();
        defer zent.crud_helpers.deinitRows(infos, RoleInfo, &rows, self.allocator);

        var out = try self.allocator.alloc(RoleRow, rows.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (rows.items) |e| {
            out[i] = try self.dupRole(e);
            i += 1;
        }
        return out;
    }

    pub fn listRolesByProjectForTenant(self: *IamStore, project_id: i64, tenant_id: i64) !RoleListResult {
        const preds = self.client.role.predicates;
        const project_q = preds.project_idEQ(.{ .int = project_id });
        const tenant_q = preds.tenant_idEQ(.{ .int = tenant_id });
        const rows = try crud.all(self.client.role, .{zent.sql.And(&project_q, &tenant_q)});
        defer zent.crud_helpers.deinitRows(infos, RoleInfo, rows, self.allocator);
        var out = try self.allocator.alloc(RoleRow, rows.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (rows.items) |e| {
            out[i] = try self.dupRole(e);
            i += 1;
        }
        return .{ .items = out, .total = @intCast(i) };
    }

    /// Legacy project-scoped list. Derived tenant scope from the parent
    /// project when available (see listApplicationsByProject).
    pub fn listRolesByProject(self: *IamStore, project_id: i64) !RoleListResult {
        if (project_id != 0) {
            if (try self.getProject(project_id)) |parent| {
                defer parent.free(self.allocator);
                return self.listRolesByProjectForTenant(project_id, parent.tenant_id);
            } else {
                return .{ .items = try self.allocator.alloc(RoleRow, 0), .total = 0 };
            }
        }
        const preds = self.client.role.predicates;
        const rows = try crud.all(self.client.role, .{preds.project_idEQ(.{ .int = project_id })});
        defer zent.crud_helpers.deinitRows(infos, RoleInfo, rows, self.allocator);

        var out = try self.allocator.alloc(RoleRow, rows.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (rows.items) |e| {
            out[i] = try self.dupRole(e);
            i += 1;
        }
        return .{ .items = out, .total = @intCast(i) };
    }

    pub fn deleteRole(self: *IamStore, id: i64) !void {
        var tx = try zent.codegen.beginTx(schema.infos, self.client);
        defer tx.deinit();
        {
            const apreds = tx.client.role_assignment.predicates;
            var da = tx.client.role_assignment.Delete();
            defer da.deinit();
            _ = try da.Where(.{apreds.role_idEQ(.{ .int = id })});
            _ = try da.Exec();
        }
        {
            const rpreds = tx.client.role.predicates;
            var dr = tx.client.role.Delete();
            defer dr.deinit();
            _ = try dr.Where(.{rpreds.idEQ(.{ .int = id })});
            _ = try dr.Exec();
        }
        try tx.commit();
    }

    // ── RoleAssignment ───────────────────────────────────────

    pub fn assignRole(self: *IamStore, tenant_id: i64, user_id: i64, role_id: i64, project_id: i64, now: i64) !i64 {
        var b = try self.client.role_assignment.Create();
        defer b.deinit();
        _ = try b.setFieldValue("tenant_id", tenant_id);
        _ = try b.setFieldValue("user_id", user_id);
        _ = try b.setFieldValue("role_id", role_id);
        _ = try b.setFieldValue("project_id", project_id);
        _ = try b.setFieldValue("created_at", now);
        _ = try b.setFieldValue("updated_at", now);
        var row = try b.Save();
        defer zent.codegen.deinitEntity(infos, RoleAssignmentInfo, &row, self.allocator);
        return row.id;
    }

    /// Returns role ids assigned to a user (optionally scoped to a project and
    /// tenant). A tenant scope must always be supplied when the caller knows
    /// it: otherwise a foreign tenant's assignment could grant local roles.
    pub fn listRoleIdsForUserForTenant(self: *IamStore, user_id: i64, project_id: ?i64, tenant_id: i64) ![]i64 {
        const preds = self.client.role_assignment.predicates;
        var buf: [3]zent.sql.Predicate = undefined;
        var n: usize = 0;
        buf[n] = preds.tenant_idEQ(.{ .int = tenant_id });
        n += 1;
        buf[n] = preds.user_idEQ(.{ .int = user_id });
        n += 1;
        if (project_id) |pid| {
            buf[n] = preds.project_idEQ(.{ .int = pid });
            n += 1;
        }
        var q = self.client.role_assignment.Query();
        defer q.deinit();
        _ = try q.Where(buf[0..n]);
        _ = q.Select(&.{"role_id"});
        var rows = try q.All();
        defer zent.crud_helpers.deinitRows(infos, RoleAssignmentInfo, &rows, self.allocator);

        var out = try self.allocator.alloc(i64, rows.items.len);
        var i: usize = 0;
        for (rows.items) |e| {
            out[i] = e.role_id;
            i += 1;
        }
        return out[0..i];
    }

    /// Compatibility wrapper (no tenant filter). Prefer the scoped variant.
    pub fn listRoleIdsForUser(self: *IamStore, user_id: i64, project_id: ?i64) ![]i64 {
        const preds = self.client.role_assignment.predicates;
        var buf: [2]zent.sql.Predicate = undefined;
        var n: usize = 0;
        buf[n] = preds.user_idEQ(.{ .int = user_id });
        n += 1;
        if (project_id) |pid| {
            buf[n] = preds.project_idEQ(.{ .int = pid });
            n += 1;
        }
        const rows = try crud.all(self.client.role_assignment, buf[0..n]);
        defer zent.crud_helpers.deinitRows(infos, RoleAssignmentInfo, rows, self.allocator);

        var out = try self.allocator.alloc(i64, rows.items.len);
        var i: usize = 0;
        for (rows.items) |e| {
            out[i] = e.role_id;
            i += 1;
        }
        return out[0..i];
    }

    pub fn removeRoleAssignment(self: *IamStore, id: i64) !void {
        const preds = self.client.role_assignment.predicates;
        var d = self.client.role_assignment.Delete();
        defer d.deinit();
        _ = try d.Where(.{preds.idEQ(.{ .int = id })});
        _ = try d.Exec();
    }

    // ── Session ──────────────────────────────────────────────

    fn dupSession(self: *IamStore, e: anytype) !SessionRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .user_id = e.user_id,
            .client_id = e.client_id,
            .device_id = try self.allocator.dupe(u8, e.device_id),
            .ip = try self.allocator.dupe(u8, e.ip),
            .user_agent = try self.allocator.dupe(u8, e.user_agent),
            .auth_method = try self.allocator.dupe(u8, e.auth_method),
            .last_seen_at = e.last_seen_at,
            .expires_at = e.expires_at,
            .revoked_at = e.revoked_at,
            .created_at = ts(e.created_at),
            .updated_at = ts(e.updated_at),
        };
    }

    pub fn createSession(
        self: *IamStore,
        tenant_id: i64,
        user_id: i64,
        client_id: i64,
        device_id: []const u8,
        ip: []const u8,
        user_agent: []const u8,
        auth_method: []const u8,
        expires_at: i64,
        now: i64,
    ) !i64 {
        var b = try self.client.session.Create();
        defer b.deinit();
        _ = try b.setFieldValue("tenant_id", tenant_id);
        _ = try b.setFieldValue("user_id", user_id);
        _ = try b.setFieldValue("client_id", client_id);
        _ = try b.setFieldValue("device_id", device_id);
        _ = try b.setFieldValue("ip", ip);
        _ = try b.setFieldValue("user_agent", user_agent);
        _ = try b.setFieldValue("auth_method", auth_method);
        _ = try b.setFieldValue("last_seen_at", now);
        _ = try b.setFieldValue("expires_at", expires_at);
        _ = try b.setFieldValue("revoked_at", 0);
        _ = try b.setFieldValue("created_at", now);
        _ = try b.setFieldValue("updated_at", now);
        var row = try b.Save();
        defer zent.codegen.deinitEntity(infos, SessionInfo, &row, self.allocator);
        return row.id;
    }

    pub fn getSessionForTenant(self: *IamStore, id: i64, tenant_id: i64) !?SessionRow {
        const preds = self.client.session.predicates;
        const id_q = preds.idEQ(.{ .int = id });
        const tenant_q = preds.tenant_idEQ(.{ .int = tenant_id });
        var e = (try crud.first(self.client.session, .{zent.sql.And(&id_q, &tenant_q)})) orelse return null;
        defer zent.codegen.deinitEntity(infos, SessionInfo, &e, self.allocator);
        return try self.dupSession(e);
    }

    pub fn getSession(self: *IamStore, id: i64) !?SessionRow {
        var e = (try crud.get(self.client.session, id)) orelse return null;
        defer zent.codegen.deinitEntity(infos, SessionInfo, &e, self.allocator);
        return try self.dupSession(e);
    }

    pub fn revokeSession(self: *IamStore, id: i64, now: i64) !void {
        const preds = self.client.session.predicates;
        var u = self.client.session.Update();
        defer u.deinit();
        _ = try u.setFieldValue("revoked_at", now);
        _ = try u.setFieldValue("updated_at", now);
        _ = try u.Where(.{preds.idEQ(.{ .int = id })});
        _ = try u.Save();
    }

    /// Revoke all active sessions for a user (password change / logout-all).
    pub fn revokeSessionsForUser(self: *IamStore, user_id: i64, now: i64) !void {
        const preds = self.client.session.predicates;
        const u_q = preds.user_idEQ(.{ .int = user_id });
        const r_q = preds.revoked_atEQ(.{ .int = 0 });
        const and_q = zent.sql.And(&u_q, &r_q);
        var u = self.client.session.Update();
        defer u.deinit();
        _ = try u.setFieldValue("revoked_at", now);
        _ = try u.setFieldValue("updated_at", now);
        _ = try u.Where(.{and_q});
        _ = try u.Save();
    }

    pub fn listSessionsForUserForTenant(self: *IamStore, user_id: i64, tenant_id: i64) !SessionListResult {
        const preds = self.client.session.predicates;
        const user_q = preds.user_idEQ(.{ .int = user_id });
        const tenant_q = preds.tenant_idEQ(.{ .int = tenant_id });
        const rows = try crud.all(self.client.session, .{zent.sql.And(&user_q, &tenant_q)});
        defer zent.crud_helpers.deinitRows(infos, SessionInfo, rows, self.allocator);
        var out = try self.allocator.alloc(SessionRow, rows.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (rows.items) |e| {
            out[i] = try self.dupSession(e);
            i += 1;
        }
        return .{ .items = out, .total = @intCast(i) };
    }

    pub fn listSessionsForUser(self: *IamStore, user_id: i64) !SessionListResult {
        const preds = self.client.session.predicates;
        const rows = try crud.all(self.client.session, .{preds.user_idEQ(.{ .int = user_id })});
        defer zent.crud_helpers.deinitRows(infos, SessionInfo, rows, self.allocator);

        var out = try self.allocator.alloc(SessionRow, rows.items.len);
        var i: usize = 0;
        errdefer {
            for (out[0..i]) |r| r.free(self.allocator);
            self.allocator.free(out);
        }
        for (rows.items) |e| {
            out[i] = try self.dupSession(e);
            i += 1;
        }
        return .{ .items = out, .total = @intCast(i) };
    }

    // ── AuthorizationCode ────────────────────────────────────

    fn dupAuthCode(self: *IamStore, e: anytype) !AuthorizationCodeRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .application_id = e.application_id,
            .user_id = e.user_id,
            .code_hash = try self.allocator.dupe(u8, e.code_hash),
            .redirect_uri = try self.allocator.dupe(u8, e.redirect_uri),
            .scope = try self.allocator.dupe(u8, e.scope),
            .nonce = try self.allocator.dupe(u8, e.nonce),
            .code_challenge = try self.allocator.dupe(u8, e.code_challenge),
            .code_challenge_method = try self.allocator.dupe(u8, e.code_challenge_method),
            .expires_at = e.expires_at,
            .used_at = e.used_at,
            .created_at = ts(e.created_at),
            .updated_at = ts(e.updated_at),
        };
    }

    pub fn createAuthCode(
        self: *IamStore,
        tenant_id: i64,
        application_id: i64,
        user_id: i64,
        code_hash: []const u8,
        redirect_uri: []const u8,
        scope: []const u8,
        nonce: []const u8,
        code_challenge: []const u8,
        code_challenge_method: []const u8,
        expires_at: i64,
        now: i64,
    ) !i64 {
        var b = try self.client.authorization_code.Create();
        defer b.deinit();
        _ = try b.setFieldValue("tenant_id", tenant_id);
        _ = try b.setFieldValue("application_id", application_id);
        _ = try b.setFieldValue("user_id", user_id);
        _ = try b.setFieldValue("code_hash", code_hash);
        _ = try b.setFieldValue("redirect_uri", redirect_uri);
        _ = try b.setFieldValue("scope", scope);
        _ = try b.setFieldValue("nonce", nonce);
        _ = try b.setFieldValue("code_challenge", code_challenge);
        _ = try b.setFieldValue("code_challenge_method", code_challenge_method);
        _ = try b.setFieldValue("expires_at", expires_at);
        _ = try b.setFieldValue("used_at", 0);
        _ = try b.setFieldValue("created_at", now);
        _ = try b.setFieldValue("updated_at", now);
        var row = try b.Save();
        defer zent.codegen.deinitEntity(infos, AuthorizationCodeInfo, &row, self.allocator);
        return row.id;
    }

    /// Look up an authorization code by its stored (hashed) code value.
    pub fn getAuthCodeByHashForTenant(self: *IamStore, code_hash: []const u8, tenant_id: i64) !?AuthorizationCodeRow {
        const preds = self.client.authorization_code.predicates;
        const hash_q = preds.code_hashEQ(.{ .string = code_hash });
        const tenant_q = preds.tenant_idEQ(.{ .int = tenant_id });
        var e = (try crud.first(self.client.authorization_code, .{zent.sql.And(&hash_q, &tenant_q)})) orelse return null;
        defer zent.codegen.deinitEntity(infos, AuthorizationCodeInfo, &e, self.allocator);
        return try self.dupAuthCode(e);
    }

    pub fn getAuthCodeByHash(self: *IamStore, code_hash: []const u8) !?AuthorizationCodeRow {
        const preds = self.client.authorization_code.predicates;
        var e = (try crud.first(self.client.authorization_code, .{preds.code_hashEQ(.{ .string = code_hash })})) orelse return null;
        defer zent.codegen.deinitEntity(infos, AuthorizationCodeInfo, &e, self.allocator);
        return try self.dupAuthCode(e);
    }

    /// CAS-consume an authorization code. Returns false when another request
    /// already consumed it (used_at != 0).
    pub fn consumeAuthCode(self: *IamStore, id: i64, now: i64) !bool {
        const preds = self.client.authorization_code.predicates;
        var u = self.client.authorization_code.Update();
        defer u.deinit();
        _ = try u.setFieldValue("used_at", now);
        _ = try u.setFieldValue("updated_at", now);
        const unused = preds.used_atEQ(.{ .int = 0 });
        const id_q = preds.idEQ(.{ .int = id });
        _ = try u.Where(.{zent.sql.And(&id_q, &unused)});
        return (try u.Save()) > 0;
    }

    pub fn purgeExpiredAuthCodes(self: *IamStore, now: i64) !void {
        const preds = self.client.authorization_code.predicates;
        var d = self.client.authorization_code.Delete();
        defer d.deinit();
        _ = try d.Where(.{preds.expires_atLT(.{ .int = now })});
        _ = try d.Exec();
    }

    // ── RefreshToken ─────────────────────────────────────────

    fn dupRefreshToken(self: *IamStore, e: anytype) !RefreshTokenRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .application_id = e.application_id,
            .user_id = e.user_id,
            .session_id = e.session_id,
            .token_hash = try self.allocator.dupe(u8, e.token_hash),
            .scope = try self.allocator.dupe(u8, e.scope),
            .expires_at = e.expires_at,
            .revoked_at = e.revoked_at,
            .family_id = try self.allocator.dupe(u8, e.family_id),
            .rotated_at = e.rotated_at,
            .created_at = ts(e.created_at),
            .updated_at = ts(e.updated_at),
        };
    }

    pub fn createRefreshToken(
        self: *IamStore,
        tenant_id: i64,
        application_id: i64,
        user_id: i64,
        session_id: i64,
        token_hash: []const u8,
        family_id: []const u8,
        scope: []const u8,
        expires_at: i64,
        now: i64,
    ) !i64 {
        var b = try self.client.refresh_token.Create();
        defer b.deinit();
        _ = try b.setFieldValue("tenant_id", tenant_id);
        _ = try b.setFieldValue("application_id", application_id);
        _ = try b.setFieldValue("user_id", user_id);
        _ = try b.setFieldValue("session_id", session_id);
        _ = try b.setFieldValue("token_hash", token_hash);
        _ = try b.setFieldValue("family_id", family_id);
        _ = try b.setFieldValue("scope", scope);
        _ = try b.setFieldValue("expires_at", expires_at);
        _ = try b.setFieldValue("revoked_at", 0);
        _ = try b.setFieldValue("rotated_at", 0);
        _ = try b.setFieldValue("created_at", now);
        _ = try b.setFieldValue("updated_at", now);
        var row = try b.Save();
        defer zent.codegen.deinitEntity(infos, RefreshTokenInfo, &row, self.allocator);
        return row.id;
    }

    /// Look up a refresh token by hash WITHOUT filtering revoked/rotated rows:
    /// the caller must see an already-rotated row to detect reuse.
    pub fn findRefreshTokenByHashForTenant(self: *IamStore, token_hash: []const u8, tenant_id: i64) !?RefreshTokenRow {
        const preds = self.client.refresh_token.predicates;
        const hash_q = preds.token_hashEQ(.{ .string = token_hash });
        const tenant_q = preds.tenant_idEQ(.{ .int = tenant_id });
        var e = (try crud.first(self.client.refresh_token, .{zent.sql.And(&hash_q, &tenant_q)})) orelse return null;
        defer zent.codegen.deinitEntity(infos, RefreshTokenInfo, &e, self.allocator);
        return try self.dupRefreshToken(e);
    }

    pub fn findRefreshTokenByHash(self: *IamStore, token_hash: []const u8) !?RefreshTokenRow {
        const preds = self.client.refresh_token.predicates;
        var e = (try crud.first(self.client.refresh_token, .{preds.token_hashEQ(.{ .string = token_hash })})) orelse return null;
        defer zent.codegen.deinitEntity(infos, RefreshTokenInfo, &e, self.allocator);
        return try self.dupRefreshToken(e);
    }

    pub fn revokeRefreshToken(self: *IamStore, id: i64, now: i64) !void {
        const preds = self.client.refresh_token.predicates;
        var u = self.client.refresh_token.Update();
        defer u.deinit();
        _ = try u.setFieldValue("revoked_at", now);
        _ = try u.setFieldValue("updated_at", now);
        _ = try u.Where(.{preds.idEQ(.{ .int = id })});
        _ = try u.Save();
    }

    /// Atomically mark a refresh token as rotated away: single-use. The row is
    /// kept so a later replay of the same token is detectable as reuse. Returns
    /// false when another writer already rotated or revoked it.
    pub fn rotateRefreshToken(self: *IamStore, id: i64, now: i64) !bool {
        const preds = self.client.refresh_token.predicates;
        var u = self.client.refresh_token.Update();
        defer u.deinit();
        try u.setFields(.{ .rotated_at = now, .revoked_at = now, .updated_at = now });
        _ = try u.Where(.{
            preds.idEQ(.{ .int = id }),
            preds.rotated_atEQ(.{ .int = 0 }),
            preds.revoked_atEQ(.{ .int = 0 }),
        });
        return (try u.Save()) > 0;
    }

    /// Revoke every token in a rotation family (reuse detected).
    pub fn revokeRefreshTokenFamily(self: *IamStore, family_id: []const u8, now: i64) !void {
        if (family_id.len == 0) return;
        const preds = self.client.refresh_token.predicates;
        var u = self.client.refresh_token.Update();
        defer u.deinit();
        _ = try u.setFieldValue("revoked_at", now);
        _ = try u.setFieldValue("updated_at", now);
        _ = try u.Where(.{preds.family_idEQ(.{ .string = family_id })});
        _ = try u.Save();
    }

    // ── Consent ──────────────────────────────────────────────

    fn dupConsent(self: *IamStore, e: anytype) !ConsentRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .application_id = e.application_id,
            .user_id = e.user_id,
            .scope = try self.allocator.dupe(u8, e.scope),
            .granted_at = e.granted_at,
            .created_at = ts(e.created_at),
            .updated_at = ts(e.updated_at),
        };
    }

    pub fn upsertConsent(self: *IamStore, tenant_id: i64, application_id: i64, user_id: i64, scope: []const u8, now: i64) !i64 {
        const preds = self.client.consent.predicates;
        var existing = try crud.first(self.client.consent, .{
            zent.sql.And(
                &preds.application_idEQ(.{ .int = application_id }),
                &preds.user_idEQ(.{ .int = user_id }),
            ),
        });
        if (existing) |*e| {
            defer zent.codegen.deinitEntity(infos, ConsentInfo, e, self.allocator);
            const id = e.id;
            var u = self.client.consent.Update();
            defer u.deinit();
            _ = try u.setFieldValue("scope", scope);
            _ = try u.setFieldValue("granted_at", now);
            _ = try u.setFieldValue("updated_at", now);
            _ = try u.Where(.{preds.idEQ(.{ .int = id })});
            _ = try u.Save();
            return id;
        }
        var b = try self.client.consent.Create();
        defer b.deinit();
        _ = try b.setFieldValue("tenant_id", tenant_id);
        _ = try b.setFieldValue("application_id", application_id);
        _ = try b.setFieldValue("user_id", user_id);
        _ = try b.setFieldValue("scope", scope);
        _ = try b.setFieldValue("granted_at", now);
        _ = try b.setFieldValue("created_at", now);
        _ = try b.setFieldValue("updated_at", now);
        var row = try b.Save();
        defer zent.codegen.deinitEntity(infos, ConsentInfo, &row, self.allocator);
        return row.id;
    }

    pub fn getConsentForTenant(self: *IamStore, application_id: i64, user_id: i64, tenant_id: i64) !?ConsentRow {
        const preds = self.client.consent.predicates;
        const app_q = preds.application_idEQ(.{ .int = application_id });
        const user_q = preds.user_idEQ(.{ .int = user_id });
        const tenant_q = preds.tenant_idEQ(.{ .int = tenant_id });
        var e = (try crud.first(self.client.consent, .{
            zent.sql.And(&zent.sql.And(&app_q, &user_q), &tenant_q),
        })) orelse return null;
        defer zent.codegen.deinitEntity(infos, ConsentInfo, &e, self.allocator);
        return try self.dupConsent(e);
    }

    pub fn getConsent(self: *IamStore, application_id: i64, user_id: i64) !?ConsentRow {
        const preds = self.client.consent.predicates;
        var e = (try crud.first(self.client.consent, .{
            zent.sql.And(
                &preds.application_idEQ(.{ .int = application_id }),
                &preds.user_idEQ(.{ .int = user_id }),
            ),
        })) orelse return null;
        defer zent.codegen.deinitEntity(infos, ConsentInfo, &e, self.allocator);
        return try self.dupConsent(e);
    }

    // ── DeviceCode (RFC 8628) ────────────────────────────────

    fn dupDeviceCode(self: *IamStore, e: anytype) !DeviceCodeRow {
        return .{
            .id = e.id,
            .tenant_id = e.tenant_id,
            .application_id = e.application_id,
            .device_code_hash = try self.allocator.dupe(u8, e.device_code_hash),
            .user_code = try self.allocator.dupe(u8, e.user_code),
            .scope = try self.allocator.dupe(u8, e.scope),
            .user_id = e.user_id,
            .status = try self.allocator.dupe(u8, e.status),
            .expires_at = e.expires_at,
            .last_polled_at = e.last_polled_at,
            .created_at = ts(e.created_at),
            .updated_at = ts(e.updated_at),
        };
    }

    pub fn createDeviceCode(
        self: *IamStore,
        tenant_id: i64,
        application_id: i64,
        device_code_hash: []const u8,
        user_code: []const u8,
        scope: []const u8,
        expires_at: i64,
        now: i64,
    ) !i64 {
        var b = try self.client.device_code.Create();
        defer b.deinit();
        _ = try b.setFieldValue("tenant_id", tenant_id);
        _ = try b.setFieldValue("application_id", application_id);
        _ = try b.setFieldValue("device_code_hash", device_code_hash);
        _ = try b.setFieldValue("user_code", user_code);
        _ = try b.setFieldValue("scope", scope);
        _ = try b.setFieldValue("user_id", 0);
        _ = try b.setFieldValue("status", "pending");
        _ = try b.setFieldValue("expires_at", expires_at);
        _ = try b.setFieldValue("last_polled_at", 0);
        _ = try b.setFieldValue("created_at", now);
        _ = try b.setFieldValue("updated_at", now);
        var row = try b.Save();
        defer zent.codegen.deinitEntity(infos, DeviceCodeInfo, &row, self.allocator);
        return row.id;
    }

    pub fn getDeviceCodeByHashForTenant(self: *IamStore, device_code_hash: []const u8, tenant_id: i64) !?DeviceCodeRow {
        const preds = self.client.device_code.predicates;
        const hash_q = preds.device_code_hashEQ(.{ .string = device_code_hash });
        const tenant_q = preds.tenant_idEQ(.{ .int = tenant_id });
        var e = (try crud.first(self.client.device_code, .{zent.sql.And(&hash_q, &tenant_q)})) orelse return null;
        defer zent.codegen.deinitEntity(infos, DeviceCodeInfo, &e, self.allocator);
        return try self.dupDeviceCode(e);
    }

    pub fn getDeviceCodeByHash(self: *IamStore, device_code_hash: []const u8) !?DeviceCodeRow {
        const preds = self.client.device_code.predicates;
        var e = (try crud.first(self.client.device_code, .{preds.device_code_hashEQ(.{ .string = device_code_hash })})) orelse return null;
        defer zent.codegen.deinitEntity(infos, DeviceCodeInfo, &e, self.allocator);
        return try self.dupDeviceCode(e);
    }

    pub fn getDeviceCodeByUserCodeForTenant(self: *IamStore, user_code: []const u8, tenant_id: i64) !?DeviceCodeRow {
        const preds = self.client.device_code.predicates;
        const code_q = preds.user_codeEQ(.{ .string = user_code });
        const tenant_q = preds.tenant_idEQ(.{ .int = tenant_id });
        var e = (try crud.first(self.client.device_code, .{zent.sql.And(&code_q, &tenant_q)})) orelse return null;
        defer zent.codegen.deinitEntity(infos, DeviceCodeInfo, &e, self.allocator);
        return try self.dupDeviceCode(e);
    }

    pub fn getDeviceCodeByUserCode(self: *IamStore, user_code: []const u8) !?DeviceCodeRow {
        const preds = self.client.device_code.predicates;
        var e = (try crud.first(self.client.device_code, .{preds.user_codeEQ(.{ .string = user_code })})) orelse return null;
        defer zent.codegen.deinitEntity(infos, DeviceCodeInfo, &e, self.allocator);
        return try self.dupDeviceCode(e);
    }

    /// Move a pending device code to approved/denied (user-code confirmation).
    /// Returns false if the code was already resolved or consumed.
    pub fn resolveDeviceCode(self: *IamStore, id: i64, status: []const u8, user_id: i64, now: i64) !bool {
        const preds = self.client.device_code.predicates;
        var u = self.client.device_code.Update();
        defer u.deinit();
        try u.setFields(.{ .status = status, .user_id = user_id, .updated_at = now });
        _ = try u.Where(.{ preds.idEQ(.{ .int = id }), preds.statusEQ(.{ .string = "pending" }) });
        return (try u.Save()) > 0;
    }

    pub fn touchDeviceCode(self: *IamStore, id: i64, now: i64) !void {
        const preds = self.client.device_code.predicates;
        var u = self.client.device_code.Update();
        defer u.deinit();
        _ = try u.setFieldValue("last_polled_at", now);
        _ = try u.setFieldValue("updated_at", now);
        _ = try u.Where(.{preds.idEQ(.{ .int = id })});
        _ = try u.Save();
    }

    /// Single-use: the token grant marks the code used. Returns false unless
    /// the code was still approved at update time.
    pub fn consumeDeviceCode(self: *IamStore, id: i64, now: i64) !bool {
        const preds = self.client.device_code.predicates;
        var u = self.client.device_code.Update();
        defer u.deinit();
        try u.setFields(.{ .status = "used", .updated_at = now });
        _ = try u.Where(.{ preds.idEQ(.{ .int = id }), preds.statusEQ(.{ .string = "approved" }) });
        return (try u.Save()) > 0;
    }

    pub fn purgeExpiredDeviceCodes(self: *IamStore, now: i64) !void {
        const preds = self.client.device_code.predicates;
        var d = self.client.device_code.Delete();
        defer d.deinit();
        _ = try d.Where(.{preds.expires_atLT(.{ .int = now })});
        _ = try d.Exec();
    }
};
