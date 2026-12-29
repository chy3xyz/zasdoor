//! ZigModu module `mail_template` — configurable email templates.
const zmodu = @import("zmodu");

pub const info = zmodu.api.Module{
    .name = "mail_template",
    .description = "configurable email templates (verify-email, reset-password)",
    .dependencies = &.{"user"},
    .is_internal = false,
};

pub fn init() !void {}
pub fn deinit() void {}
