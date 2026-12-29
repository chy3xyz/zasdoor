//! ZigModu module `user` (zent-backed) — lifecycle hooks are no-ops
//! because the zent driver is owned by `main.zig` and shared through the
//! `UserStore` / `UserService` pointers.
const zmodu = @import("zmodu");

pub const info = zmodu.api.Module{
    .name = "user",
    .description = "user domain (users + password reset tokens)",
    .dependencies = &.{ "audit", "eventstore" },
    .is_internal = false,
};

pub fn init() !void {}
pub fn deinit() void {}
