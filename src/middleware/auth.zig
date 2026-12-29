//! Auth helpers for zasdoor HTTP handlers.
//!
//! JWT verification uses zmodu's built-in `jwtAuthWithSecurity` middleware
//! (mounted per route group in the module `api.zig` files). The helpers here
//! read the context attributes that middleware sets: `user_id` (JWT `sub`)
//! and `tenant_id` (JWT `aud`).

const std = @import("std");
const zmodu = @import("zmodu");
const http = zmodu.http;

/// Context attribute names set by zmodu's built-in JWT middleware
/// (`verifyJwtLoadPermsAndNext` in `api/Middleware.zig`).
pub const user_id_attr = "user_id";
pub const tenant_id_attr = "tenant_id";

/// The authenticated user id, or null when the JWT middleware did not run.
pub fn authUserId(ctx: *http.Context) ?i64 {
    const id_str = ctx.getAttr(user_id_attr) orelse return null;
    return std.fmt.parseInt(i64, id_str, 10) catch null;
}

/// The authenticated user's tenant id (from the JWT `aud` claim), or null
/// when the token predates tenant support.
pub fn authTenantId(ctx: *http.Context) ?i64 {
    const id_str = ctx.getAttr(tenant_id_attr) orelse return null;
    return std.fmt.parseInt(i64, id_str, 10) catch null;
}

/// 挂载在 `jwtAuthWithSecurity` 之后:比对 JWT 的 `ver` claim 与数据库中的
/// 用户凭证版本;改密/踢下线(版本递增)后旧 token 立即失效(401)。
///
/// `user_store` is duck-typed (anytype) so this shared middleware does not
/// need to import the user module's private persistence layer; callers pass
/// their `UserService.store` (or any object with `getTokenVersion`).
pub fn tokenVersionGuard(sec: *zmodu.security.AppSecurity, user_store: anytype) http.Middleware {
    const StorePtr = @TypeOf(user_store);
    // 模块级 static:Zig 内嵌 fn 无法捕获外层参数(与 zmodu 中间件同模式)。
    const S = struct {
        var stored_sec: *zmodu.security.AppSecurity = undefined;
        var stored_store: StorePtr = undefined;
    };
    S.stored_sec = sec;
    S.stored_store = user_store;
    return .{
        .func = struct {
            fn mw(ctx: *http.Context, next: http.HandlerFn, _: ?*anyopaque) anyerror!void {
                const uid = authUserId(ctx) orelse {
                    try ctx.sendErrorResponse(401, 401, "未登录或登录已过期");
                    return;
                };
                const hdr = ctx.header("authorization") orelse {
                    try ctx.sendErrorResponse(401, 401, "未登录或登录已过期");
                    return;
                };
                const token = zmodu.security.SecurityModule.extractBearerToken(hdr) orelse {
                    try ctx.sendErrorResponse(401, 401, "未登录或登录已过期");
                    return;
                };
                const payload = S.stored_sec.module.verifyToken(token) catch {
                    try ctx.sendErrorResponse(401, 401, "未登录或登录已过期");
                    return;
                };
                defer S.stored_sec.module.freePayload(payload);
                // 只取 token_version 列(不拉全行/password 哈希);gpa 分配由 store allocator 释放。
                const ver_opt = S.stored_store.getTokenVersion(uid) catch {
                    try ctx.sendErrorResponse(401, 401, "未登录或登录已过期");
                    return;
                };
                const ver = ver_opt orelse {
                    try ctx.sendErrorResponse(401, 401, "未登录或登录已过期");
                    return;
                };
                if (payload.ver != ver) {
                    try ctx.sendErrorResponse(401, 401, "登录已失效,请重新登录");
                    return;
                }
                try next(ctx);
            }
        }.mw,
    };
}
