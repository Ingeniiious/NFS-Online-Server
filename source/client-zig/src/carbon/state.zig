const std = @import("std");
const win = @import("shared").win;
const strings = @import("shared").strings;
const autologin = @import("autologin.zig");
const c = win.c;

pub var self_module: c.HMODULE = null;
pub var game_base: ?[*]u8 = null;

pub var online_enabled = true;
pub var plasma_host: [256]u8 = blk: {
    var x = [_]u8{0} ** 256;
    strings.copyZ(x[0..], "127.0.0.1");
    break :blk x;
};
pub var messenger_host: [256]u8 = blk: {
    var x = [_]u8{0} ** 256;
    strings.copyZ(x[0..], "127.0.0.1");
    break :blk x;
};
pub var http_base: [64]u8 = blk: {
    var x = [_]u8{0} ** 64;
    strings.copyZ(x[0..], "80");
    break :blk x;
};
pub var platform: [32]u8 = blk: {
    var x = [_]u8{0} ** 32;
    strings.copyZ(x[0..], "PC");
    break :blk x;
};
pub var messenger_port: u16 = 13505;
pub var mad_enabled = true;
pub var mad_host: [256]u8 = blk: {
    var x = [_]u8{0} ** 256;
    strings.copyZ(x[0..], "127.0.0.1");
    break :blk x;
};
pub var mad_port: u16 = 9000;
pub var force_all_mad_ports = true;

pub var virus_enabled = true;
pub var log_enabled = true;
// ExA Cup automatic login (autologin.zig): written by the ExA Cup launcher.
pub var account_name: [16]u8 = [_]u8{0} ** 16;
pub var account_ticket: [600]u8 = [_]u8{0} ** 600;

pub fn accountName() []const u8 {
    return std.mem.sliceTo(&account_name, 0);
}

pub fn accountTicket() []const u8 {
    return std.mem.sliceTo(&account_ticket, 0);
}

pub fn accountReady() bool {
    return accountName().len != 0 and accountTicket().len != 0;
}

pub fn applyConfig(_: void, section: []const u8, key: []const u8, value: []const u8) void {
    if (strings.eqlIgnoreCase(section, "network")) {
        if (strings.eqlIgnoreCase(key, "enabled")) {
            if (strings.parseBool(value)) |v| {
                online_enabled = v;
            }
        } else if (strings.eqlIgnoreCase(key, "host")) {
            strings.copyZ(plasma_host[0..], value);
            strings.copyZ(messenger_host[0..], value);
        } else if (strings.eqlIgnoreCase(key, "plasma_host")) strings.copyZ(plasma_host[0..], value) else if (strings.eqlIgnoreCase(key, "messenger_host")) strings.copyZ(messenger_host[0..], value) else if (strings.eqlIgnoreCase(key, "messenger_port")) {
            if (strings.parseU16(value)) |v| {
                messenger_port = v;
            }
        } else if (strings.eqlIgnoreCase(key, "http_base")) strings.copyZ(http_base[0..], value) else if (strings.eqlIgnoreCase(key, "platform")) strings.copyZ(platform[0..], value);
    } else if (strings.eqlIgnoreCase(section, "mad")) {
        if (strings.eqlIgnoreCase(key, "enabled")) {
            if (strings.parseBool(value)) |v| {
                mad_enabled = v;
            }
        } else if (strings.eqlIgnoreCase(key, "host")) strings.copyZ(mad_host[0..], value) else if (strings.eqlIgnoreCase(key, "port")) {
            if (strings.parseU16(value)) |v| {
                mad_port = v;
            }
        } else if (strings.eqlIgnoreCase(key, "force_all_ports")) {
            if (strings.parseBool(value)) |v| {
                force_all_mad_ports = v;
            }
        }
    } else if (strings.eqlIgnoreCase(section, "content")) {
        if (strings.eqlIgnoreCase(key, "virus")) {
            if (strings.parseBool(value)) |v| {
                virus_enabled = v;
            }
        }
    } else if (strings.eqlIgnoreCase(section, "account")) {
        // A value with anything unsafe is ignored: no automatic login.
        if (strings.eqlIgnoreCase(key, "name")) {
            if (autologin.validValue(value, account_name.len - 1)) strings.copyZ(account_name[0..], value);
        } else if (strings.eqlIgnoreCase(key, "ticket")) {
            if (autologin.validValue(value, account_ticket.len - 1)) strings.copyZ(account_ticket[0..], value);
        }
    } else if (strings.eqlIgnoreCase(section, "logging")) {
        if (strings.eqlIgnoreCase(key, "enabled") or strings.eqlIgnoreCase(key, "network")) {
            if (strings.parseBool(value)) |v| {
                log_enabled = v;
            }
        }
    }
}
