//! Barrel re-exports for module `eventstore` (append-only Event Store).
pub const model = @import("model.zig");
pub const persistence = @import("persistence.zig");
pub const service = @import("service.zig");
pub const api = @import("api.zig");
pub const command = @import("service_command.zig");
pub const user_projection = @import("service_user_projection.zig");
pub const user_snapshot = @import("service_user_snapshot.zig");
pub const module = @import("module.zig");
