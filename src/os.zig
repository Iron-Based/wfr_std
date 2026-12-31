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

    const STARTF_USESTDHANDLES: u32 = 0x100;
    const HANDLE_FLAG_INHERIT: u32 = 0x1;
    const INFINITE: u32 = 0xFFFF_FFFF;

    extern "kernel32" fn CreateProcessW(
        name: ?[*:0]const u16,
        cmdline: ?[*:0]u16,
        proc_attrs: ?*anyopaque,
        thread_attrs: ?*anyopaque,
        inherit_handles: i32,
        flags: u32,
        env: ?*anyopaque,
        cwd: ?[*:0]const u16,
        si: *STARTUPINFOW,
        pi: *PROCESS_INFORMATION,
    ) callconv(.winapi) i32;
    extern "kernel32" fn WaitForSingleObject(handle: ?*anyopaque, ms: u32) callconv(.winapi) u32;
    extern "kernel32" fn GetExitCodeProcess(handle: ?*anyopaque, code: *u32) callconv(.winapi) i32;
    extern "kernel32" fn SetHandleInformation(handle: ?*anyopaque, mask: u32, flags: u32) callconv(.winapi) i32;

    // Field-for-field Win64 layouts; Zig's extern structs match the OS.
    const STARTUPINFOW = extern struct {
        cb: u32 = 0,
        reserved: ?[*:0]u16 = null,
        desktop: ?[*:0]u16 = null,
        title: ?[*:0]u16 = null,
        x: u32 = 0,
        y: u32 = 0,
        x_size: u32 = 0,
        y_size: u32 = 0,
        x_count_chars: u32 = 0,
        y_count_chars: u32 = 0,
        fill_attribute: u32 = 0,
        flags: u32 = 0,
        show_window: u16 = 0,
        reserved2_len: u16 = 0,
        reserved2: ?[*]u8 = null,
        std_input: ?*anyopaque = null,
        std_output: ?*anyopaque = null,
        std_error: ?*anyopaque = null,
    };
    const PROCESS_INFORMATION = extern struct {
        process: ?*anyopaque,
        thread: ?*anyopaque,
        process_id: u32,
        thread_id: u32,
    };

    /// The wide command line cap (UTF-16 code units, including the NUL).
    const max_cmdline_utf16: usize = 32768;

    /// Build the quoted, NUL-terminated UTF-16 command line for `argv`.
    /// Returns null when the line does not fit or is not valid UTF-8.
    ///
    /// Quoting is the standard rule: arguments containing whitespace or
    /// quotes are wrapped in quotes, backslashes preceding a quote are
    /// doubled (plus one more), and trailing backslashes are doubled.
    fn commandLine(argv: []const []const u8, out: *[max_cmdline_utf16]u16) ?[*:0]u16 {
        var n: usize = 0;
        for (argv, 0..) |arg, arg_i| {
            if (arg_i != 0) {
                out[n] = ' ';
                n += 1;
            }
            var needs_quotes = arg.len == 0;
            for (arg) |c| {
                if (c == ' ' or c == '\t' or c == '"') needs_quotes = true;
            }
            if (!needs_quotes) {
                if (appendUtf16Arg(out, &n, arg, false) == null) return null;
                continue;
            }
            if (n + 1 >= max_cmdline_utf16 - 1) return null;
            out[n] = '"';
            n += 1;
            if (appendUtf16Arg(out, &n, arg, true) == null) return null;
            if (n + 1 >= max_cmdline_utf16 - 1) return null;
            out[n] = '"';
            n += 1;
        }
        out[n] = 0;
        return @ptrCast(out.ptr);
    }

    /// Encode one argument as UTF-16 at `n`. With `quoted`, backslashes
    /// preceding a quote emit 2n+1 backslashes and trailing backslashes emit
    /// 2n, per the MSVCRT command-line rule.
    fn appendUtf16Arg(out: *[max_cmdline_utf16]u16, n: *usize, arg: []const u8, quoted: bool) ?void {
        var backslashes: usize = 0;
        var i: usize = 0;
        while (i < arg.len) {
            const b0 = arg[i];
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
            if (i + adv > arg.len) return null;
            var k: usize = 1;
            while (k < adv) : (k += 1) {
                const c = arg[i + k];
                if (c & 0xC0 != 0x80) return null;
                cp = (cp << 6) | (c & 0x3F);
            }
            i += adv;
            if (cp > 0x10FFFF or (cp >= 0xD800 and cp <= 0xDFFF)) return null;

            if (quoted and cp == '\\') {
                backslashes += 1;
                continue;
            }
            if (quoted and cp == '"') {
                var j: usize = 0;
                while (j <= backslashes) : (j += 1) {
                    if (n.* + 1 >= max_cmdline_utf16 - 1) return null;
                    out[n.*] = '\\';
                    n.* += 1;
                }
                backslashes = 0;
            } else if (backslashes > 0) {
                var j: usize = 0;
                while (j < backslashes) : (j += 1) {
                    if (n.* + 1 >= max_cmdline_utf16 - 1) return null;
                    out[n.*] = '\\';
                    n.* += 1;
                }
                backslashes = 0;
            }
            const units: usize = if (cp >= 0x10000) 2 else 1;
            if (n.* + units >= max_cmdline_utf16 - 1) return null;
            if (cp >= 0x10000) {
                const v = cp - 0x10000;
                out[n.*] = @intCast(0xD800 + (v >> 10));
                out[n.* + 1] = @intCast(0xDC00 + (v & 0x3FF));
                n.* += 2;
            } else {
                out[n.*] = @intCast(cp);
                n.* += 1;
            }
        }
        if (quoted and backslashes > 0) {
            var j: usize = 0;
            while (j < backslashes * 2) : (j += 1) {
                if (n.* + 1 >= max_cmdline_utf16 - 1) return null;
                out[n.*] = '\\';
                n.* += 1;
            }
        }
    }

    fn runProcess(argv: []const []const u8) i64 {
        var line: [max_cmdline_utf16]u16 = undefined;
        const cmdline = commandLine(argv, &line) orelse return process_spawn_failed;

        // The child keeps this process's standard streams: mark the current
        // std handles inheritable and pass them explicitly.
        const std_in = GetStdHandle(STD_INPUT_HANDLE);
        const std_out = GetStdHandle(STD_OUTPUT_HANDLE);
        const std_err = GetStdHandle(STD_ERROR_HANDLE);
        _ = SetHandleInformation(std_in, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        _ = SetHandleInformation(std_out, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        _ = SetHandleInformation(std_err, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);

        var si = STARTUPINFOW{ .cb = @sizeOf(STARTUPINFOW) };
        si.flags = STARTF_USESTDHANDLES;
        si.std_input = std_in;
        si.std_output = std_out;
        si.std_error = std_err;
        var pi: PROCESS_INFORMATION = undefined;

        const ok = CreateProcessW(null, cmdline, null, null, 1, 0, null, null, &si, &pi);
        if (ok == 0) return process_spawn_failed;
        defer {
            _ = CloseHandle(pi.process);
            _ = CloseHandle(pi.thread);
        }
        _ = WaitForSingleObject(pi.process, INFINITE);
        var code: u32 = 0;
        if (GetExitCodeProcess(pi.process, &code) == 0) return process_abnormal;
        // The exit status as the callers (and Zig's own child wait) see it:
        // the low 8 bits, whatever the child's full exit code was.
        return @intCast(code % 256);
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

    /// Read this process's environment from `/proc/self/environ` into `out`
    /// and build a null-terminated `envp` pointer array at `ptrs`. Returns
    /// the pointer count, or 0 when the environment cannot be read (the
    /// caller then starts the child with an empty environment).
    fn captureEnvironment(out: *[process_max_env_bytes]u8, ptrs: *[process_max_env_pairs + 1:null]?[*:0]const u8) usize {
        const rc = std.os.linux.openat(std.os.linux.AT.FDCWD, "/proc/self/environ", .{ .ACCMODE = .RDONLY }, 0);
        if (std.os.linux.errno(rc) != .SUCCESS) return 0;
        const fd: std.os.linux.fd_t = @intCast(rc);
        defer _ = std.os.linux.close(fd);

        var filled: usize = 0;
        while (filled < out.len) {
            const got = std.os.linux.read(fd, out[filled..].ptr, out.len - filled);
            switch (std.os.linux.errno(got)) {
                .SUCCESS => {
                    if (got == 0) break;
                    filled += got;
                },
                .INTR => continue,
                else => return 0,
            }
        }
        if (filled == 0) return 0;

        var count: usize = 0;
        var start: usize = 0;
        while (start < filled) {
            var end = start;
            while (end < filled and out[end] != 0) : (end += 1) {}
            if (end == start) break; // empty entry: stop
            if (count == process_max_env_pairs) break;
            ptrs[count] = @ptrCast(out[start..end].ptr);
            count += 1;
            start = end + 1;
        }
        ptrs[count] = null;
        return count;
    }

    fn runProcess(argv: []const []const u8) i64 {
        // Everything the child touches is built before the fork: the child
        // only execve's, or exits when the exec fails.
        var path_buf: [max_path_bytes + 1]u8 = undefined;
        const path = pathZ(argv[0], &path_buf) orelse return process_spawn_failed;

        var arg_ptrs: [process_max_args + 1:null]?[*:0]const u8 = undefined;
        var arg_bufs: [process_max_args][process_max_arg_bytes + 1]u8 = undefined;
        for (argv, 0..) |arg, i| {
            @memcpy(arg_bufs[i][0..arg.len], arg);
            arg_bufs[i][arg.len] = 0;
            arg_ptrs[i] = @ptrCast(&arg_bufs[i]);
        }
        arg_ptrs[argv.len] = null;

        var env_block: [process_max_env_bytes]u8 = undefined;
        var env_ptrs: [process_max_env_pairs + 1:null]?[*:0]const u8 = undefined;
        const env_count = captureEnvironment(&env_block, &env_ptrs);
        const envp: [*:null]const ?[*:0]const u8 = if (env_count == 0)
            @ptrCast(&[_:null]?[*:0]const u8{null})
        else
            @ptrCast(&env_ptrs);

        // A close-on-exec pipe distinguishes a failed execve from a child
        // that legitimately exits with status 127. On success the kernel
        // closes the child's write end automatically; on failure the child
        // writes a byte before exiting.
        var err_pipe: [2]std.os.linux.fd_t = undefined;
        if (std.os.linux.errno(std.os.linux.pipe2(&err_pipe, .{ .CLOEXEC = true })) != .SUCCESS)
            return process_spawn_failed;
        defer _ = std.os.linux.close(err_pipe[0]);

        const pid = std.os.linux.fork();
        if (std.os.linux.errno(pid) != .SUCCESS) {
            _ = std.os.linux.close(err_pipe[1]);
            return process_spawn_failed;
        }
        if (pid == 0) {
            // Child: replace the image; the runtime's exit path is unsafe in
            // the forked copy, so a failed exec goes straight to the kernel.
            _ = std.os.linux.close(err_pipe[0]);
            const rc = std.os.linux.execve(path, @ptrCast(&arg_ptrs), envp);
            _ = std.os.linux.write(err_pipe[1], "x", 1);
            _ = rc;
            std.os.linux.exit(127);
        }
        _ = std.os.linux.close(err_pipe[1]);

        var exec_err: [1]u8 = undefined;
        const reported = std.os.linux.read(err_pipe[0], &exec_err, 1);
        if (std.os.linux.errno(reported) != .SUCCESS) return process_spawn_failed;
        if (reported != 0) {
            var ignored: i32 = 0;
            _ = std.os.linux.wait4(@intCast(pid), &ignored, 0, null);
            return process_spawn_failed;
        }

        var status: i32 = 0;
        const waited = std.os.linux.wait4(@intCast(pid), &status, 0, null);
        if (std.os.linux.errno(waited) != .SUCCESS) return process_spawn_failed;
        const raw_status: u32 = @bitCast(status);
        if (raw_status & 0x7f == 0) return @intCast((raw_status >> 8) & 0xff);
        return process_abnormal;
    }
} else struct {};

/// Environment variable pairs the Linux child inherits at most.
const process_max_env_pairs: usize = 256;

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
    return fileWriteMode(path, src, 0o644);
}

/// The executable spelling: the same write, but a freshly created file gets
/// mode 0755 so linked programs start on Linux. Windows has no execute bit,
/// so the mode is ignored there.
pub fn fileWriteExecutable(path: []const u8, src: []const u8) i64 {
    return fileWriteMode(path, src, 0o755);
}

fn fileWriteMode(path: []const u8, src: []const u8, mode: std.os.linux.mode_t) i64 {
    switch (builtin.os.tag) {
        .linux => {
            var zbuf: [max_path_bytes + 1]u8 = undefined;
            const p = pathZ(path, &zbuf) orelse return err_generic;
            const rc = std.os.linux.openat(
                std.os.linux.AT.FDCWD,
                p,
                .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true },
                mode,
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

// ---------------------------------------------------------------------------
// Process execution: run a program and wait for it. The child inherits the
// caller's standard streams, so a driver can forward its own stdio to the
// program it runs.
// ---------------------------------------------------------------------------

/// Returned by `runProcess` when the OS refused to start the program.
pub const process_spawn_failed: i64 = -1;

/// Returned by `runProcess` when the program terminated abnormally: a signal
/// on Linux, an exit code outside the status range on Windows.
pub const process_abnormal: i64 = -2;

/// The program argument count and per-argument byte caps `runProcess` accepts;
/// larger requests report `process_spawn_failed` rather than truncating.
pub const process_max_args: usize = 32;
pub const process_max_arg_bytes: usize = 512;

/// Run the program at `argv[0]` with the remaining entries as its arguments
/// and wait for it to finish. Returns the exit status (0..255),
/// `process_spawn_failed`, or `process_abnormal`.
pub fn runProcess(argv: []const []const u8) i64 {
    if (argv.len == 0 or argv.len > process_max_args) return process_spawn_failed;
    for (argv) |arg| {
        if (arg.len > process_max_arg_bytes) return process_spawn_failed;
    }
    switch (builtin.os.tag) {
        .windows => return windows.runProcess(argv),
        .linux => return linux.runProcess(argv),
        else => unreachable,
    }
}

/// Longest environment block (bytes) the Linux child inherits, read from
/// `/proc/self/environ`; when it cannot be read the child runs with an empty
/// environment.
const process_max_env_bytes: usize = 16384;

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

test "runProcess returns the child's exit status" {
    // A child that writes nothing: the test runner owns stdout.
    const result = switch (builtin.os.tag) {
        .windows => runProcess(&.{ "cmd", "/c", "exit", "3" }),
        .linux => runProcess(&.{ "/bin/sh", "-c", "exit 3" }),
        else => unreachable,
    };
    try testing.expectEqual(@as(i64, 3), result);
}

test "runProcess reports a failed start for a program the OS cannot find" {
    const missing = if (builtin.os.tag == .windows) "zig-out\\wfr-no-such-program.exe" else "zig-out/wfr-no-such-program";
    try testing.expectEqual(process_spawn_failed, runProcess(&.{missing}));
}

test "runProcess rejects oversized argument requests" {
    var args: [process_max_args + 1][]const u8 = undefined;
    for (&args) |*arg| arg.* = "x";
    try testing.expectEqual(process_spawn_failed, runProcess(&args));
    try testing.expectEqual(process_spawn_failed, runProcess(&[_][]const u8{}));
}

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
