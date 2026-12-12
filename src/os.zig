//! The thinnest possible OS layer: just enough raw syscalls for the runtime to
//! write a byte stream, read a byte stream, open/read/write/delete a file by
//! path, and exit a process.
//!
//! No libc is involved on either platform. Windows talks to `kernel32`
//! directly; Linux goes through Zig's raw syscall wrappers. Nothing here
//! allocates, locks, or buffers — `writeAll` is the only loop, and it exists
//! because a short write is normal on a pipe.

const std = @import("std");
const builtin = @import("builtin");

/// Returned by `readSome` when the OS reported an error rather than data.
pub const read_error: usize = std.math.maxInt(usize);

/// A kernel handle on Windows, a file descriptor on Linux.
pub const Handle = switch (builtin.os.tag) {
    .windows => *anyopaque,
    .linux => i32,
    else => @compileError("Wolframite std supports windows and linux only"),
};

/// One Win32 transfer is capped at a 32-bit length; cap every platform so the
/// short-write loop behaves identically everywhere.
const chunk_max: usize = 1 << 20;

// ---------------------------------------------------------------------------
// Filesystem: just enough for a compiler driver — read a whole file into a
// caller buffer, write a buffer to a new file, ask whether a path exists, and
// delete a file. Paths are UTF-8 byte strings (Windows converts to UTF-16 for
// the wide APIs).
//
// Fallible filesystem operations return an i64: a nonnegative result on
// success, or one of these negative codes on failure.
pub const err_generic: i64 = -1;
pub const err_not_found: i64 = -2;
pub const err_permission: i64 = -3;
pub const err_buffer_too_small: i64 = -4;

/// Longest path (in bytes) the filesystem calls accept; longer paths report
/// `err_generic`.
pub const max_path_bytes: usize = 4096;

/// Longest UTF-16 path (in code units, excluding the NUL) Windows accepts
/// here. The wide APIs reject anything longer without a `\\?\` prefix, so the
/// cap only has to fit the buffer, not the OS limit.
const max_path_utf16: usize = 1024;

/// Copy `path` into `buf` as a NUL-terminated C string, for the Linux
/// syscalls that take `[*:0]const u8`.
fn pathZ(path: []const u8, buf: *[max_path_bytes + 1]u8) ?[*:0]const u8 {
    if (path.len > max_path_bytes) return null;
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    return buf[0..path.len :0].ptr;
}

const windows = if (builtin.os.tag == .windows) struct {
    const STD_INPUT_HANDLE: u32 = @bitCast(@as(i32, -10));
    const STD_OUTPUT_HANDLE: u32 = @bitCast(@as(i32, -11));
    const STD_ERROR_HANDLE: u32 = @bitCast(@as(i32, -12));

    extern "kernel32" fn GetStdHandle(which: u32) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn WriteFile(
        h: ?*anyopaque,
        buf: ?*const anyopaque,
        n: u32,
        written: ?*u32,
        overlapped: ?*anyopaque,
    ) callconv(.winapi) i32;
    extern "kernel32" fn ReadFile(
        h: ?*anyopaque,
        buf: ?*anyopaque,
        n: u32,
        read: ?*u32,
        overlapped: ?*anyopaque,
    ) callconv(.winapi) i32;
    extern "kernel32" fn ExitProcess(code: u32) callconv(.winapi) noreturn;

    extern "kernel32" fn CreateFileW(
        name: [*:0]const u16,
        access: u32,
        share: u32,
        security: ?*anyopaque,
        creation: u32,
        flags: u32,
        template: ?*anyopaque,
    ) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn CloseHandle(handle: ?*anyopaque) callconv(.winapi) i32;
    extern "kernel32" fn GetFileAttributesW(name: [*:0]const u16) callconv(.winapi) u32;
    extern "kernel32" fn DeleteFileW(name: [*:0]const u16) callconv(.winapi) i32;

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const CREATE_ALWAYS: u32 = 2;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
    const FILE_SHARE_READ: u32 = 0x1;
    const FILE_SHARE_WRITE: u32 = 0x2;
    const FILE_SHARE_DELETE: u32 = 0x4;
    const invalid_handle_value: *anyopaque = @ptrFromInt(std.math.maxInt(usize));

    /// Map a Win32 error to one of the shared filesystem error codes.
    fn errCode(e: std.os.windows.Win32Error) i64 {
        return switch (e) {
            .FILE_NOT_FOUND, .PATH_NOT_FOUND => err_not_found,
            .ACCESS_DENIED => err_permission,
            else => err_generic,
        };
    }

    /// Decode a UTF-8 path into `out` as a NUL-terminated UTF-16 string for
    /// the wide kernel32 APIs. Returns null when the path is too long or not
    /// valid UTF-8; both are reported to the caller as a generic error.
    fn utf8ToUtf16(path: []const u8, out: []u16) ?[*:0]const u16 {
        if (path.len > max_path_bytes) return null;
        var n: usize = 0;
        var i: usize = 0;
        while (i < path.len) {
            const b0 = path[i];
            var cp: u32 = 0;
            var adv: usize = 0;
            if (b0 < 0x80) {
                cp = b0;
                adv = 1;
            } else if (b0 & 0xE0 == 0xC0) {
                cp = b0 & 0x1F;
                adv = 2;
            } else if (b0 & 0xF0 == 0xE0) {
                cp = b0 & 0x0F;
                adv = 3;
            } else if (b0 & 0xF8 == 0xF0) {
                cp = b0 & 0x07;
                adv = 4;
            } else return null;
            if (i + adv > path.len) return null;
            var k: usize = 1;
            while (k < adv) : (k += 1) {
                const c = path[i + k];
                if (c & 0xC0 != 0x80) return null;
                cp = (cp << 6) | (c & 0x3F);
            }
            i += adv;
            if (cp > 0x10FFFF or (cp >= 0xD800 and cp <= 0xDFFF)) return null;
            const units: usize = if (cp >= 0x10000) 2 else 1;
            if (n + units >= out.len) return null;
            if (cp >= 0x10000) {
                const v = cp - 0x10000;
                out[n] = @intCast(0xD800 + (v >> 10));
                out[n + 1] = @intCast(0xDC00 + (v & 0x3FF));
                n += 2;
            } else {
                out[n] = @intCast(cp);
                n += 1;
            }
        }
        out[n] = 0;
        return @ptrCast(out.ptr);
    }
} else struct {};

const linux = if (builtin.os.tag == .linux) struct {
    /// Map an errno to one of the shared filesystem error codes.
    fn errCode(e: std.os.linux.E) i64 {
        return switch (e) {
            .NOENT => err_not_found,
            .ACCES, .PERM => err_permission,
            else => err_generic,
        };
    }
} else struct {};

pub fn stdoutHandle() Handle {
    return switch (builtin.os.tag) {
        .windows => windows.GetStdHandle(windows.STD_OUTPUT_HANDLE) orelse invalidHandle(),
        .linux => 1,
        else => unreachable,
    };
}

pub fn stderrHandle() Handle {
    return switch (builtin.os.tag) {
        .windows => windows.GetStdHandle(windows.STD_ERROR_HANDLE) orelse invalidHandle(),
        .linux => 2,
        else => unreachable,
    };
}

pub fn stdinHandle() Handle {
    return switch (builtin.os.tag) {
        .windows => windows.GetStdHandle(windows.STD_INPUT_HANDLE) orelse invalidHandle(),
        .linux => 0,
        else => unreachable,
    };
}

/// A handle the OS is guaranteed to reject, for exercising the error paths.
pub fn invalidHandle() Handle {
    return switch (builtin.os.tag) {
        .windows => @ptrFromInt(std.math.maxInt(usize)),
        .linux => -1,
        else => unreachable,
    };
}

/// Write every byte of `bytes` to `handle`, looping over short writes.
///
/// Returns the number of bytes the OS accepted, which is less than
/// `bytes.len` only if the handle failed or the process is being torn down.
/// An interrupted write is retried rather than reported as truncated.
pub fn writeAll(handle: Handle, bytes: []const u8) usize {
    var done: usize = 0;
    while (done < bytes.len) {
        const n = @min(chunk_max, bytes.len - done);
        switch (builtin.os.tag) {
            .windows => {
                var written: u32 = 0;
                const ok = windows.WriteFile(
                    handle,
                    @ptrCast(bytes.ptr + done),
                    @intCast(n),
                    &written,
                    null,
                );
                if (ok == 0 or written == 0) break;
                done += written;
            },
            .linux => {
                const rc = std.os.linux.write(handle, bytes.ptr + done, n);
                if (std.os.linux.errno(rc) == .INTR) continue;
                if (std.os.linux.errno(rc) != .SUCCESS) break;
                if (rc == 0) break;
                done += rc;
            },
            else => unreachable,
        }
    }
    return done;
}

/// Read up to `buf.len` bytes from `handle`.
///
/// Returns `0` at end of input, `read_error` if the OS reported an error, and
/// otherwise the number of bytes placed in `buf`.
pub fn readSome(handle: Handle, buf: []u8) usize {
    var done: usize = 0;
    while (done < buf.len) {
        const n = @min(chunk_max, buf.len - done);
        switch (builtin.os.tag) {
            .windows => {
                var got: u32 = 0;
                const ok = windows.ReadFile(handle, @ptrCast(buf.ptr + done), @intCast(n), &got, null);
                if (ok == 0) {
                    return switch (std.os.windows.GetLastError()) {
                        .HANDLE_EOF, .BROKEN_PIPE, .NO_DATA => done,
                        else => read_error,
                    };
                }
                if (got == 0) return done;
                done += got;
            },
            .linux => {
                const rc = std.os.linux.read(handle, buf.ptr + done, n);
                switch (std.os.linux.errno(rc)) {
                    .INTR => continue,
                    .SUCCESS => {},
                    else => return read_error,
                }
                if (rc == 0) return done;
                done += rc;
            },
            else => unreachable,
        }
    }
    return done;
}

/// Read the file at `path` into `dst`, returning the number of bytes read.
///
/// A file larger than `dst.len` is not read at all and reports
/// `err_buffer_too_small`, so the caller can grow its buffer and retry.
/// Other failures report `err_not_found`, `err_permission`, or `err_generic`.
pub fn fileRead(path: []const u8, dst: []u8) i64 {
    switch (builtin.os.tag) {
        .linux => {
            var zbuf: [max_path_bytes + 1]u8 = undefined;
            const p = pathZ(path, &zbuf) orelse return err_generic;
            const rc = std.os.linux.openat(std.os.linux.AT.FDCWD, p, .{}, 0);
            if (std.os.linux.errno(rc) != .SUCCESS) return linux.errCode(std.os.linux.errno(rc));
            const fd: std.os.linux.fd_t = @intCast(rc);
            defer _ = std.os.linux.close(fd);
            const got = readSome(fd, dst);
            if (got == read_error) return err_generic;
            if (got == dst.len) {
                // The buffer filled exactly: probe one more byte to tell
                // "file size == capacity" apart from "file is larger".
                var probe: [1]u8 = undefined;
                const extra = readSome(fd, &probe);
                if (extra == read_error) return err_generic;
                if (extra != 0) return err_buffer_too_small;
            }
            return @intCast(got);
        },
        .windows => {
            var wbuf: [max_path_utf16 + 1]u16 = undefined;
            const p = windows.utf8ToUtf16(path, &wbuf) orelse return err_generic;
            const raw = windows.CreateFileW(
                p,
                windows.GENERIC_READ,
                windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE,
                null,
                windows.OPEN_EXISTING,
                windows.FILE_ATTRIBUTE_NORMAL,
                null,
            ) orelse return windows.errCode(std.os.windows.GetLastError());
            if (raw == windows.invalid_handle_value) return windows.errCode(std.os.windows.GetLastError());
            defer _ = windows.CloseHandle(raw);
            const got = readSome(raw, dst);
            if (got == read_error) return err_generic;
            if (got == dst.len) {
                var probe: [1]u8 = undefined;
                const extra = readSome(raw, &probe);
                if (extra == read_error) return err_generic;
                if (extra != 0) return err_buffer_too_small;
            }
            return @intCast(got);
        },
        else => unreachable,
    }
}

/// Create or truncate the file at `path` and write every byte of `src` to it.
/// Returns `src.len`, or a negative error code. A zero-length `src` still
/// creates (or truncates) the file.
pub fn fileWrite(path: []const u8, src: []const u8) i64 {
    switch (builtin.os.tag) {
        .linux => {
            var zbuf: [max_path_bytes + 1]u8 = undefined;
            const p = pathZ(path, &zbuf) orelse return err_generic;
            const rc = std.os.linux.openat(
                std.os.linux.AT.FDCWD,
                p,
                .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true },
                0o644,
            );
            if (std.os.linux.errno(rc) != .SUCCESS) return linux.errCode(std.os.linux.errno(rc));
            const fd: std.os.linux.fd_t = @intCast(rc);
            defer _ = std.os.linux.close(fd);
            const done = writeAll(fd, src);
            if (done != src.len) return err_generic;
            return @intCast(src.len);
        },
        .windows => {
            var wbuf: [max_path_utf16 + 1]u16 = undefined;
            const p = windows.utf8ToUtf16(path, &wbuf) orelse return err_generic;
            const raw = windows.CreateFileW(
                p,
                windows.GENERIC_WRITE,
                // Share read/write/delete so the just-written file can be
                // read back or removed immediately afterwards even while this
                // handle is still being closed.
                windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE,
                null,
                windows.CREATE_ALWAYS,
                windows.FILE_ATTRIBUTE_NORMAL,
                null,
            ) orelse return windows.errCode(std.os.windows.GetLastError());
            if (raw == windows.invalid_handle_value) return windows.errCode(std.os.windows.GetLastError());
            const done = writeAll(raw, src);
            _ = windows.CloseHandle(raw);
            if (done != src.len) return err_generic;
            return @intCast(src.len);
        },
        else => unreachable,
    }
}

/// Report whether `path` exists (and can be queried). Any failure — missing
/// path, unreadable parent directory, overlong path — reports false.
pub fn fileExists(path: []const u8) bool {
    switch (builtin.os.tag) {
        .linux => {
            var zbuf: [max_path_bytes + 1]u8 = undefined;
            const p = pathZ(path, &zbuf) orelse return false;
            const rc = std.os.linux.faccessat(std.os.linux.AT.FDCWD, p, 0, 0);
            return std.os.linux.errno(rc) == .SUCCESS;
        },
        .windows => {
            var wbuf: [max_path_utf16 + 1]u16 = undefined;
            const p = windows.utf8ToUtf16(path, &wbuf) orelse return false;
            return windows.GetFileAttributesW(p) != windows.INVALID_FILE_ATTRIBUTES;
        },
        else => unreachable,
    }
}

/// Delete the file at `path`. Returns `1` on success, or a negative error
/// code (`err_not_found` for a missing path, `err_permission` when the
/// directory denies the removal).
pub fn fileDelete(path: []const u8) i64 {
    switch (builtin.os.tag) {
        .linux => {
            var zbuf: [max_path_bytes + 1]u8 = undefined;
            const p = pathZ(path, &zbuf) orelse return err_generic;
            const rc = std.os.linux.unlinkat(std.os.linux.AT.FDCWD, p, 0);
            if (std.os.linux.errno(rc) == .SUCCESS) return 1;
            return linux.errCode(std.os.linux.errno(rc));
        },
        .windows => {
            var wbuf: [max_path_utf16 + 1]u16 = undefined;
            const p = windows.utf8ToUtf16(path, &wbuf) orelse return err_generic;
            if (windows.DeleteFileW(p) != 0) return 1;
            return windows.errCode(std.os.windows.GetLastError());
        },
        else => unreachable,
    }
}

/// Initialize thread-local storage from the executable's program headers.
///
/// Zig's Linux TLS support owns the ABI-specific layout: PT_TLS describes the
/// initialization template, `prepareArea` builds the DTV/TCB/TLS block, and
/// `setThreadPointer` installs the resulting thread pointer. Runtime-created
/// threads also use the resulting `area_desc`, so this must run before `_main`.
pub fn initThreadLocalStorage(phdrs: []std.elf.ElfN.Phdr) void {
    if (builtin.os.tag != .linux) return;

    const tls = std.os.linux.tls;

    var load_bias: usize = 0;
    var tls_header: ?*const std.elf.ElfN.Phdr = null;
    for (phdrs) |*phdr| {
        switch (@backingInt(phdr.type)) {
            6 => load_bias = @intFromPtr(phdrs.ptr) -% phdr.vaddr, // PT_PHDR
            7 => tls_header = phdr, // PT_TLS
            else => {},
        }
    }
    const phdr = tls_header orelse return;
    const alignment = @max(1, phdr.@"align");
    const abi_tcb_offset = std.mem.alignForward(usize, phdr.memsz, alignment);
    // x86_64 variant II: one-pointer ABI TCB, one-pointer Zig TCB, then
    // a DTV whose two fields are `len` and `tls_block`.
    const dtv_offset = std.mem.alignForward(
        usize,
        abi_tcb_offset + 2 * @sizeOf(usize),
        @alignOf(usize),
    );
    const init_ptr: [*]const u8 = @ptrFromInt(load_bias +% phdr.vaddr);
    tls.area_desc = .{
        .size = dtv_offset + 2 * @sizeOf(usize),
        .alignment = alignment,
        .dtv = .{ .offset = dtv_offset },
        .abi_tcb = .{ .offset = abi_tcb_offset },
        .block = .{
            .init = init_ptr[0..phdr.filesz],
            .offset = 0,
            .size = phdr.memsz,
        },
        .gdt_entry_number = std.math.maxInt(usize),
    };

    // The main thread's area lives until process exit. Use a raw mapping:
    // allocator/error-return machinery may itself require an initialized TP.
    const base = std.os.linux.mmap(
        null,
        tls.area_desc.size,
        .{ .READ = true, .WRITE = true },
        .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
        -1,
        0,
    );
    if (std.os.linux.errno(base) != .SUCCESS) exit(1);
    const area = @as([*]u8, @ptrFromInt(base))[0..tls.area_desc.size];
    tls.setThreadPointer(tls.prepareArea(area));
}

/// Terminate the process immediately with `code`.
///
/// This bypasses every buffered write on purpose: a runtime that is exiting
/// does not get to clean up.
pub fn exit(code: i32) noreturn {
    switch (builtin.os.tag) {
        .windows => windows.ExitProcess(@bitCast(code)),
        .linux => std.os.linux.exit(code),
        else => unreachable,
    }
}

const testing = std.testing;

test "writeAll gives up on a handle the OS rejects" {
    try testing.expectEqual(@as(usize, 0), writeAll(invalidHandle(), "wolframite"));
}

test "writeAll accepts nothing when there is nothing to write" {
    try testing.expectEqual(@as(usize, 0), writeAll(stdoutHandle(), ""));
}

test "readSome reports the error path rather than pretending it read data" {
    var scratch: [8]u8 = undefined;
    try testing.expectEqual(read_error, readSome(invalidHandle(), &scratch));
}

test "readSome on an empty buffer never touches the OS" {
    var scratch: [1]u8 = undefined;
    try testing.expectEqual(@as(usize, 0), readSome(stdinHandle(), scratch[0..0]));
}

test "stdout, stderr, and stdin are distinct handles" {
    try testing.expect(std.meta.eql(stdoutHandle(), stdinHandle()) == false);
    try testing.expect(std.meta.eql(stderrHandle(), stdinHandle()) == false);
}

const file_test_path = "zig-out/.wfr-os-file-test.tmp";

/// The test binaries run with the repository root as working directory, but
/// `zig build test` has no install step, so `zig-out/` does not exist on a
/// fresh checkout (e.g. CI). Create it on demand instead of assuming a prior
/// `zig build` left it behind.
pub fn ensureFileTestDir() void {
    std.Io.Dir.cwd().createDirPath(testing.io, "zig-out") catch {};
}

test "file write/read/exists/delete round trip with typed codes" {
    ensureFileTestDir();
    const payload = "wolframite file io\n";
    defer _ = fileDelete(file_test_path);

    try testing.expectEqual(@as(i64, payload.len), fileWrite(file_test_path, payload));
    try testing.expect(fileExists(file_test_path));

    var buf: [64]u8 = undefined;
    try testing.expectEqual(@as(i64, payload.len), fileRead(file_test_path, &buf));
    try testing.expectEqualStrings(payload, buf[0..payload.len]);

    // A buffer smaller than the file reports err_buffer_too_small.
    try testing.expectEqual(err_buffer_too_small, fileRead(file_test_path, buf[0..4]));
    // A zero-capacity buffer on a nonempty file is too small, on an empty
    // file it reads zero bytes.
    try testing.expectEqual(err_buffer_too_small, fileRead(file_test_path, buf[0..0]));

    // Missing paths report err_not_found on read, delete, and exists=false.
    const missing = "zig-out/.wfr-os-no-such-file.tmp";
    try testing.expectEqual(err_not_found, fileRead(missing, &buf));
    try testing.expectEqual(err_not_found, fileDelete(missing));
    try testing.expect(!fileExists(missing));
    // A path inside a missing directory is err_not_found on write too.
    try testing.expectEqual(err_not_found, fileWrite("zig-out/.wfr-os-no-such-dir/x.tmp", "x"));

    try testing.expectEqual(@as(i64, 1), fileDelete(file_test_path));
    try testing.expect(!fileExists(file_test_path));
}

test "file write-delete-write-read sequence" {
    ensureFileTestDir();
    const path = "zig-out/.wfr-os-seq-test.tmp";
    try testing.expectEqual(@as(i64, 5), fileWrite(path, "hello"));
    try testing.expectEqual(@as(i64, 1), fileDelete(path));
    try testing.expectEqual(@as(i64, 5), fileWrite(path, "world"));
    var buf: [16]u8 = undefined;
    try testing.expectEqual(@as(i64, 5), fileRead(path, &buf));
    try testing.expectEqualStrings("world", buf[0..5]);
    try testing.expectEqual(@as(i64, 1), fileDelete(path));
}

test "file write creates an empty file for zero-length input" {
    ensureFileTestDir();
    const path = "zig-out/.wfr-os-empty-test.tmp";
    defer _ = fileDelete(path);
    try testing.expectEqual(@as(i64, 0), fileWrite(path, ""));
    try testing.expect(fileExists(path));
    var buf: [8]u8 = undefined;
    try testing.expectEqual(@as(i64, 0), fileRead(path, &buf));
}

test "file operations report err_permission" {
    ensureFileTestDir();
    if (builtin.os.tag == .linux) {
        // A mode-000 file is unreadable for its owner; root bypasses the
        // permission check, so skip there.
        if (std.os.linux.getuid() == 0) return error.SkipZigTest;
        const path = "zig-out/.wfr-os-noperm-test.tmp";
        defer _ = fileDelete(path);
        try testing.expectEqual(@as(i64, 3), fileWrite(path, "abc"));
        var zbuf: [max_path_bytes + 1]u8 = undefined;
        const p = pathZ(path, &zbuf).?;
        try testing.expectEqual(@as(usize, 0), std.os.linux.chmod(p, 0));
        defer _ = std.os.linux.chmod(p, 0o644);
        var buf: [8]u8 = undefined;
        try testing.expectEqual(err_permission, fileRead(path, &buf));
    } else if (builtin.os.tag == .windows) {
        // Opening a directory without FILE_FLAG_BACKUP_SEMANTICS is denied.
        var buf: [8]u8 = undefined;
        try testing.expectEqual(err_permission, fileRead(".", &buf));
    }
}

test "utf8ToUtf16 decodes ASCII and multibyte paths" {
    if (builtin.os.tag != .windows) return error.SkipZigTest;
    var wbuf: [max_path_utf16 + 1]u16 = undefined;

    const ascii = windows.utf8ToUtf16("zig-out/x.tmp", &wbuf).?;
    const ascii_slice = std.mem.span(ascii);
    try testing.expectEqual(@as(usize, 13), ascii_slice.len);
    try testing.expectEqual(@as(u16, 'z'), ascii_slice[0]);

    // "é" (U+00E9, 2-byte UTF-8) and "€" (U+20AC, 3-byte), plus an emoji
    // (U+1F600, surrogate pair).
    const multi = windows.utf8ToUtf16("é€\u{1F600}", &wbuf).?;
    const multi_slice = std.mem.span(multi);
    try testing.expectEqual(@as(usize, 4), multi_slice.len);
    try testing.expectEqual(@as(u16, 0x00E9), multi_slice[0]);
    try testing.expectEqual(@as(u16, 0x20AC), multi_slice[1]);
    try testing.expectEqual(@as(u16, 0xD83D), multi_slice[2]);
    try testing.expectEqual(@as(u16, 0xDE00), multi_slice[3]);

    // Invalid UTF-8 and overlong paths are rejected.
    try testing.expect(windows.utf8ToUtf16("\xff\xfe", &wbuf) == null);
    try testing.expect(windows.utf8ToUtf16("\xc3", &wbuf) == null);
    var long_buf: [max_path_bytes + 1]u8 = undefined;
    @memset(&long_buf, 'a');
    try testing.expect(windows.utf8ToUtf16(&long_buf, &wbuf) == null);
}
