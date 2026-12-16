//! ExA Cup automatic login for Carbon (ExA Cup repo: docs/NFS-ONLINE.md 2b).
//!
//! The ExA Cup launcher writes `[account] name=` and `ticket=` into
//! net_carbon.ini: the player's driver name and a short-lived ticket our api
//! signed for their ExA Cup account. When the game sends its FESL login
//! (`acct` with `TXN=Login`), `name` and `password` are replaced with those
//! (and a remembered `encryptedInfo` is dropped), so whatever was typed, or
//! nothing, signs the player in as their ExA Cup account. The game's own
//! "Create account" (`acct` with `TXN=AddAccount`) gets the same two fields,
//! so a player who presses it makes nothing new: the server answers it with
//! their ExA Cup account and the Login that follows signs them in. The
//! server checks the ticket (server/carbon/fesl/service.py `_ticket_login`,
//! the shared classic/exa_ticket.py); a ticket never works as a password.
//!
//! Carbon's FESL frame is the 12-byte EA header (four-byte command, the
//! client's transaction word, big-endian total length) and `key=value\n`
//! fields ending in NUL. The game's DirtySock layer sends whatever its output
//! buffer holds in one `send`, which can be more than one frame; every frame
//! is kept as it is except the Login, which is rebuilt. A buffer that does
//! not end on a frame boundary is left untouched.
//!
//! Pure: no Windows calls, so it is unit-tested natively (`zig test`).

const std = @import("std");

/// The largest buffer the rewrite takes: the game's FESL packets are small
/// (a Login is ~150 bytes); anything bigger goes out untouched.
pub const max_buffer = 4096;

/// Name and ticket characters the ini may carry: nothing that could break a
/// field (no `=`, separators, NUL, spaces).
pub fn validValue(value: []const u8, max_len: usize) bool {
    if (value.len == 0 or value.len > max_len) return false;
    for (value) |b| {
        const ok = (b >= 'a' and b <= 'z') or (b >= 'A' and b <= 'Z') or (b >= '0' and b <= '9') or b == '_' or b == '-' or b == '.';
        if (!ok) return false;
    }
    return true;
}

fn append(out: []u8, len: *usize, bytes: []const u8) bool {
    if (len.* + bytes.len > out.len) return false;
    @memcpy(out[len.*..][0..bytes.len], bytes);
    len.* += bytes.len;
    return true;
}

fn field(out: []u8, len: *usize, key_eq: []const u8, value: []const u8) bool {
    return append(out, len, key_eq) and append(out, len, value) and append(out, len, "\n");
}

/// The payload up to its first NUL.
fn fieldsOf(frame: []const u8) []const u8 {
    var payload = frame[12..];
    if (std.mem.indexOfScalar(u8, payload, 0)) |nul| payload = payload[0..nul];
    return payload;
}

/// One `acct` frame whose TXN is exactly `Login` or `AddAccount` (not
/// `LoginPersona`, `NuLoginPersona`, `NuAddPersona` or anything else).
pub fn isLogin(frame: []const u8) bool {
    if (frame.len < 12 or !std.mem.eql(u8, frame[0..4], "acct")) return false;
    var fields = std.mem.tokenizeAny(u8, fieldsOf(frame), "\n\t\r");
    while (fields.next()) |item| {
        if (std.mem.eql(u8, item, "TXN=Login") or std.mem.eql(u8, item, "TXN=AddAccount")) return true;
    }
    return false;
}

/// `frame` (one whole acct/Login or acct/AddAccount) rebuilt at `out[len..]` with `name` and
/// `password` replaced (or added) and `encryptedInfo` dropped; every other
/// field kept in order, the header's command and transaction word kept.
fn rewriteOne(frame: []const u8, name: []const u8, ticket: []const u8, out: []u8, len: *usize) bool {
    const start = len.*;
    if (!append(out, len, frame[0..12])) return false;
    var has_name = false;
    var has_pass = false;
    var fields = std.mem.tokenizeAny(u8, fieldsOf(frame), "\n\t\r");
    while (fields.next()) |item| {
        const eq = std.mem.indexOfScalar(u8, item, '=') orelse continue;
        const key = item[0..eq];
        if (std.mem.eql(u8, key, "name")) {
            if (has_name or !field(out, len, "name=", name)) return false;
            has_name = true;
        } else if (std.mem.eql(u8, key, "password")) {
            if (has_pass or !field(out, len, "password=", ticket)) return false;
            has_pass = true;
        } else if (std.mem.eql(u8, key, "encryptedInfo")) {
            // A remembered login: the ticket replaces it.
            continue;
        } else if (!append(out, len, item) or !append(out, len, "\n")) {
            return false;
        }
    }
    if (!has_name and !field(out, len, "name=", name)) return false;
    if (!has_pass and !field(out, len, "password=", ticket)) return false;
    if (!append(out, len, "\x00")) return false;
    std.mem.writeInt(u32, out[start + 8 ..][0..4], @intCast(len.* - start), .big);
    return true;
}

/// `input` rebuilt into `out` with every acct/Login and acct/AddAccount frame
/// carrying the launcher's account; null when `input` holds neither, is not
/// a run of whole frames, or when there is no account (then it is sent
/// untouched).
pub fn rewriteLogin(input: []const u8, name: []const u8, ticket: []const u8, out: []u8) ?[]const u8 {
    if (name.len == 0 or ticket.len == 0) return null;
    if (input.len < 12 or input.len > max_buffer) return null;
    if (std.mem.indexOf(u8, input, "TXN=Login") == null and std.mem.indexOf(u8, input, "TXN=AddAccount") == null) return null;
    var offset: usize = 0;
    var len: usize = 0;
    var rewrote = false;
    while (offset < input.len) {
        if (input.len - offset < 12) return null;
        const total = std.mem.readInt(u32, input[offset + 8 ..][0..4], .big);
        if (total < 12 or total > input.len - offset) return null;
        const frame = input[offset .. offset + total];
        if (isLogin(frame)) {
            if (!rewriteOne(frame, name, ticket, out, &len)) return null;
            rewrote = true;
        } else if (!append(out, &len, frame)) {
            return null;
        }
        offset += total;
    }
    return if (rewrote) out[0..len] else null;
}

fn makeFrame(buf: []u8, command: []const u8, transaction: u32, payload: []const u8) []const u8 {
    @memcpy(buf[0..4], command[0..4]);
    std.mem.writeInt(u32, buf[4..8], transaction, .big);
    const total: u32 = @intCast(12 + payload.len);
    std.mem.writeInt(u32, buf[8..12], total, .big);
    @memcpy(buf[12..][0..payload.len], payload);
    return buf[0..total];
}

test "the Login's name and password are replaced, every other field kept" {
    var in_buf: [512]u8 = undefined;
    const input = makeFrame(&in_buf, "acct", 0xC0000002, "TXN=Login\nreturnEncryptedInfo=0\nname=typed\npassword=secret\nmachineId=1\nmacAddr=$001122334455\n\x00");
    var out: [max_buffer]u8 = undefined;
    const got = rewriteLogin(input, "Racer_01", "exa1.abc.def", &out).?;
    try std.testing.expectEqualStrings("acct", got[0..4]);
    try std.testing.expectEqual(@as(u32, 0xC0000002), std.mem.readInt(u32, got[4..8], .big));
    try std.testing.expectEqual(@as(u32, @intCast(got.len)), std.mem.readInt(u32, got[8..12], .big));
    try std.testing.expectEqualStrings("TXN=Login\nreturnEncryptedInfo=0\nname=Racer_01\npassword=exa1.abc.def\nmachineId=1\nmacAddr=$001122334455\n\x00", got[12..]);
}

test "a remembered login (encryptedInfo, no name or password) is rebuilt" {
    var in_buf: [512]u8 = undefined;
    const input = makeFrame(&in_buf, "acct", 3, "TXN=Login\nreturnEncryptedInfo=1\nencryptedInfo=Zm9vYmFy\nmacAddr=$00\n\x00");
    var out: [max_buffer]u8 = undefined;
    const got = rewriteLogin(input, "Driver", "exa1.t.s", &out).?;
    try std.testing.expectEqualStrings("TXN=Login\nreturnEncryptedInfo=1\nmacAddr=$00\nname=Driver\npassword=exa1.t.s\n\x00", got[12..]);
}

test "frames around the Login in the same buffer are kept byte for byte" {
    var a: [128]u8 = undefined;
    var b: [256]u8 = undefined;
    var c: [128]u8 = undefined;
    const before = makeFrame(&a, "fsys", 0x80000002, "TXN=MemCheck\nresult=\n\x00");
    const login = makeFrame(&b, "acct", 0xC0000003, "TXN=Login\nname=a\npassword=b\n\x00");
    const after = makeFrame(&c, "fsys", 0x80000004, "TXN=GetPingSites\n\x00");
    var in_buf: [512]u8 = undefined;
    @memcpy(in_buf[0..before.len], before);
    @memcpy(in_buf[before.len..][0..login.len], login);
    @memcpy(in_buf[before.len + login.len ..][0..after.len], after);
    const input = in_buf[0 .. before.len + login.len + after.len];
    var out: [max_buffer]u8 = undefined;
    const got = rewriteLogin(input, "Driver", "exa1.t.s", &out).?;
    try std.testing.expectEqualSlices(u8, before, got[0..before.len]);
    const rebuilt_len = std.mem.readInt(u32, got[before.len + 8 ..][0..4], .big);
    try std.testing.expectEqualStrings("TXN=Login\nname=Driver\npassword=exa1.t.s\n\x00", got[before.len + 12 .. before.len + rebuilt_len]);
    try std.testing.expectEqualSlices(u8, after, got[before.len + rebuilt_len ..]);
}

test "the game's own Create account carries the ticket too" {
    var in_buf: [512]u8 = undefined;
    const input = makeFrame(&in_buf, "acct", 0xC0000005, "TXN=AddAccount\nname=typed\npassword=pw\nemail=a@b.c\nDOBDay=1\nDOBMonth=2\nDOBYear=1990\ncountryCode=IR\n\x00");
    var out: [max_buffer]u8 = undefined;
    const got = rewriteLogin(input, "Driver", "exa1.t.s", &out).?;
    try std.testing.expectEqual(@as(u32, 0xC0000005), std.mem.readInt(u32, got[4..8], .big));
    try std.testing.expectEqualStrings("TXN=AddAccount\nname=Driver\npassword=exa1.t.s\nemail=a@b.c\nDOBDay=1\nDOBMonth=2\nDOBYear=1990\ncountryCode=IR\n\x00", got[12..]);
}

test "anything that is not a whole Login is left alone" {
    var in_buf: [512]u8 = undefined;
    var out: [max_buffer]u8 = undefined;
    // Persona logins and other services are not the Login.
    const persona = makeFrame(&in_buf, "acct", 1, "TXN=NuLoginPersona\nname=x\n\x00");
    try std.testing.expect(rewriteLogin(persona, "Driver", "exa1.t.s", &out) == null);
    const add_persona = makeFrame(&in_buf, "acct", 1, "TXN=NuAddPersona\nname=x\n\x00");
    try std.testing.expect(rewriteLogin(add_persona, "Driver", "exa1.t.s", &out) == null);
    const theater = makeFrame(&in_buf, "USER", 1, "TXN=Login\nNAME=x\n\x00");
    try std.testing.expect(rewriteLogin(theater, "Driver", "exa1.t.s", &out) == null);
    // A Login cut short, or followed by a partial frame, goes out as it is.
    const login = makeFrame(&in_buf, "acct", 1, "TXN=Login\nname=a\npassword=b\n\x00");
    try std.testing.expect(rewriteLogin(login[0 .. login.len - 3], "Driver", "exa1.t.s", &out) == null);
    // No account, or no room: untouched.
    try std.testing.expect(rewriteLogin(login, "", "exa1.t.s", &out) == null);
    try std.testing.expect(rewriteLogin(login, "Driver", "", &out) == null);
    var tiny: [24]u8 = undefined;
    try std.testing.expect(rewriteLogin(login, "Driver", "exa1.t.s", &tiny) == null);
    // Plain HTTP (the Massive Ads service) is never a frame run.
    try std.testing.expect(rewriteLogin("GET /?TXN=Login HTTP/1.1\r\nHost: x\r\n\r\n", "Driver", "exa1.t.s", &out) == null);
}

test "ini values are held to safe characters" {
    try std.testing.expect(validValue("Racer_01", 15));
    try std.testing.expect(validValue("exa1.eyJ1Ijo.abc-_", 600));
    try std.testing.expect(!validValue("bad name", 15));
    try std.testing.expect(!validValue("a=b", 15));
    try std.testing.expect(!validValue("", 15));
    try std.testing.expect(!validValue("toolongname1234567", 15));
}
