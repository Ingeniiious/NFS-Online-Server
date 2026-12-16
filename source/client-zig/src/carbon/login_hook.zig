//! ExA Cup automatic login for Carbon (ExA Cup repo: docs/NFS-ONLINE.md 2b):
//! the Winsock half. NFSC.exe imports `send` from ws2_32.dll by name and every
//! TCP send of the game (DirtySock's SocketSendto and the HTTP client) goes
//! through that one import slot, so the plugin replaces the slot in the
//! game's OWN import table. A buffer holding the FESL Login is rebuilt with
//! the launcher's account (autologin.zig) and sent whole; every other buffer
//! goes to the real `send` untouched. Armed only when the ini carries an
//! `[account]`: without one nothing is hooked.

const win = @import("shared").win;
const pe = @import("shared").pe;
const logger = @import("shared").logger;
const state = @import("state.zig");
const autologin = @import("autologin.zig");
const c = win.c;

const SendFn = *const fn (c.SOCKET, [*]const u8, c_int, c_int) callconv(.winapi) c_int;
const WSAGetLastErrorFn = *const fn () callconv(.winapi) c_int;
const ShutdownFn = *const fn (c.SOCKET, c_int) callconv(.winapi) c_int;

var real_send: ?*anyopaque = null;
var real_wsa_get_last_error: ?WSAGetLastErrorFn = null;
var real_shutdown: ?ShutdownFn = null;
var installed = false;

/// A rebuilt buffer goes out WHOLE before the game is told its own buffer
/// was sent: the game tracks offsets into ITS buffer, so a short send cannot
/// be handed back to it (the same discipline as Most Wanted's, patches
/// 0005/0006).
/// - Nothing sent yet and an error (WSAEWOULDBLOCK on a non-blocking socket,
///   ...): false with the real error left in place, so the game sends its
///   buffer again and it is rebuilt again. Nothing is on the wire.
/// - Part sent: the rest follows, waiting out WSAEWOULDBLOCK for up to ~2 s.
///   If it still cannot finish, the connection is SHUT DOWN both ways before
///   false: a retry from byte zero would follow the first copy's prefix, so
///   the game must see a dead connection and reconnect instead.
fn sendWhole(function: SendFn, socket: c.SOCKET, frame: []const u8, flags: c_int) bool {
    const would_block: c_int = 10035; // WSAEWOULDBLOCK
    const sd_both: c_int = 2; // SD_BOTH
    var offset: usize = 0;
    var waits: u32 = 0;
    while (offset < frame.len) {
        const sent = function(socket, frame.ptr + offset, @intCast(frame.len - offset), flags);
        if (sent == c.SOCKET_ERROR or sent < 0) {
            if (offset == 0) return false;
            const blocked = if (real_wsa_get_last_error) |get_error| get_error() == would_block else false;
            if (blocked and waits < 2000) {
                waits += 1;
                c.Sleep(1);
                continue;
            }
            if (real_shutdown) |shut| _ = shut(socket, sd_both);
            return false;
        }
        offset += @intCast(sent);
    }
    return true;
}

fn mySend(socket: c.SOCKET, data: [*]const u8, length: c_int, flags: c_int) callconv(.winapi) c_int {
    const function: SendFn = @ptrCast(real_send orelse return c.SOCKET_ERROR);
    if (length > 0 and length <= autologin.max_buffer and state.accountReady()) {
        var rebuilt: [autologin.max_buffer + 1024]u8 = undefined;
        if (autologin.rewriteLogin(data[0..@intCast(length)], state.accountName(), state.accountTicket(), rebuilt[0..])) |frame| {
            logger.line("Carbon auto-login: account frame sent as {s}", .{state.accountName()});
            return if (sendWhole(function, socket, frame, flags)) length else c.SOCKET_ERROR;
        }
    }
    return function(socket, data, length, flags);
}

/// Hook the game's `send` import once the game module is known. True when
/// there is nothing to do (no account) or the hook is in place.
pub fn install() bool {
    if (installed or !state.accountReady()) return true;
    const base = state.game_base orelse return false;
    const module: c.HMODULE = @ptrCast(base);
    var ws = c.GetModuleHandleA("ws2_32.dll");
    if (ws == null) ws = c.LoadLibraryA("ws2_32.dll");
    if (ws == null) return false;
    real_wsa_get_last_error = win.proc(WSAGetLastErrorFn, ws, "WSAGetLastError");
    real_shutdown = win.proc(ShutdownFn, ws, "shutdown");
    if (!pe.hookIat(module, "ws2_32.dll", "send", 19, @ptrCast(&mySend), &real_send)) return false;
    if (real_send == null) return false;
    installed = true;
    logger.line("Carbon auto-login armed as {s}", .{state.accountName()});
    return true;
}
