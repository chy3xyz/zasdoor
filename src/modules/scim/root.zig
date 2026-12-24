//! SCIM 2.0 module (minimal user provisioning, fail-closed).
pub const model = @import("model.zig");
pub const persistence = @import("persistence.zig");
pub const service = @import("service.zig");
pub const api = @import("api.zig");
pub const module = @import("module.zig");

// Mount the module's own test blocks when this root is imported.
test {
    _ = @import("tests.zig");
}
