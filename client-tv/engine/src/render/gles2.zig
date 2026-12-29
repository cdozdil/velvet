//! OpenGL ES 2.0 compatibility for GPUs without ES 3.0 (Mali-450: Mi Box, many S905 boxes).
//!
//! Kiln and Velvet's renderer only speak ES 3.0. On Android this file defines the few ES 3.0 entry
//! points they use, so the linker binds those calls here instead of `libGLESv3.so`. On an ES 3.x
//! context every call goes straight to the driver. On an ES 2.0 context shaders are translated to
//! GLSL ES 1.00, and instanced draws are expanded on the CPU into indexed quads.
const std = @import("std");
const builtin = @import("builtin");
const gl = @import("kiln").gfx.gl.c;

/// Holds the quad corner that ES 3.0 shaders read as `CORNER[gl_VertexID]`. The last attribute ES 2.0
/// guarantees on this GPU class; instance attributes count up from 0.
const CORNER_ATTRIB = 15;
const GL_LUMINANCE: gl.GLenum = 0x1909; // gone from ES 3.0 headers

// =============================================================================
// GLSL ES 3.00 -> 1.00
// =============================================================================

fn isIdent(ch: u8) bool {
    return std.ascii.isAlphanumeric(ch) or ch == '_';
}

fn mapIdent(word: []const u8, is_vertex: bool) []const u8 {
    const eql = std.mem.eql;
    if (eql(u8, word, "texture")) return "texture2D";
    if (eql(u8, word, "textureLod")) return "texture2DLodEXT";
    if (eql(u8, word, "textureGrad")) return "texture2DGradEXT";
    if (eql(u8, word, "fragColor")) return "gl_FragColor";
    if (eql(u8, word, "VARYING")) return "varying";
    // ES 2.0 fragment stages may lack highp; both stages must then agree on shared uniforms.
    if (!is_vertex and eql(u8, word, "highp")) return "mediump";
    return word;
}

fn cutPrefix(s: []const u8, prefix: []const u8) ?[]const u8 {
    return if (std.mem.startsWith(u8, s, prefix)) s[prefix.len..] else null;
}

/// Rewrites the GLSL ES 3.00 subset used by Kiln's and Velvet's shaders. Works line by line, so
/// each declaration and each `case` must sit on its own line. Caller owns the result.
pub fn translateGlsl(allocator: std.mem.Allocator, src: []const u8, is_vertex: bool) ![]u8 {
    var out = try std.ArrayList(u8).initCapacity(allocator, src.len + 512);
    errdefer out.deinit(allocator);
    if (!is_vertex) try out.appendSlice(allocator,
        \\#extension GL_OES_standard_derivatives : enable
        \\#extension GL_EXT_shader_texture_lod : enable
        \\
    );
    var lines = std.mem.splitScalar(u8, src, '\n');
    while (lines.next()) |raw| {
        var line = std.mem.trim(u8, raw, " \t\r");
        if (cutPrefix(line, "#version") != null or cutPrefix(line, "#define VARYING") != null or
            cutPrefix(line, "const vec2 CORNER[6]") != null or cutPrefix(line, "out vec4 fragColor") != null) continue;

        var tail: []const u8 = "";
        if (cutPrefix(line, "layout(location")) |rest| {
            // `layout(location = N) in TYPE NAME;` keeps N as a trailing marker for `bindAttribs`.
            const close = std.mem.findScalar(u8, rest, ')') orelse return error.UnsupportedGlsl;
            tail = std.mem.trim(u8, rest[0..close], " =");
            line = cutPrefix(std.mem.trim(u8, rest[close + 1 ..], " "), "in ") orelse return error.UnsupportedGlsl;
            const semi = std.mem.findScalar(u8, line, ';') orelse return error.UnsupportedGlsl;
            line = line[0 .. semi + 1];
            try out.appendSlice(allocator, "attribute ");
        } else {
            line = cutPrefix(line, "flat ") orelse line;
            if (cutPrefix(line, "in ") orelse cutPrefix(line, "out ")) |rest| {
                line = rest;
                try out.appendSlice(allocator, "varying ");
            } else if (is_vertex) {
                if (cutPrefix(line, "uniform ")) |rest| {
                    line = rest;
                    try out.appendSlice(allocator, "uniform mediump ");
                }
            }
            if (cutPrefix(line, "switch (")) |rest| {
                const close = std.mem.findScalarLast(u8, rest, ')') orelse return error.UnsupportedGlsl;
                try out.appendSlice(allocator, "{ int sel_ = ");
                line = rest[0..close];
                tail = ";";
            } else if (cutPrefix(line, "case ")) |rest| {
                const colon = std.mem.findScalar(u8, rest, ':') orelse return error.UnsupportedGlsl;
                try out.appendSlice(allocator, "if (sel_ == ");
                try out.appendSlice(allocator, rest[0..colon]);
                try out.appendSlice(allocator, ") {");
                line = std.mem.trimEnd(u8, cutSuffix(rest[colon + 1 ..], "break;"), " ");
                tail = " } else";
            } else if (cutPrefix(line, "default:")) |rest| {
                try out.appendSlice(allocator, "{");
                line = std.mem.trimEnd(u8, cutSuffix(rest, "break;"), " ");
                tail = " }";
            }
        }

        var i: usize = 0;
        while (i < line.len) {
            if (cutPrefix(line[i..], "CORNER[gl_VertexID]")) |rest| {
                try out.appendSlice(allocator, "aCorner");
                i = line.len - rest.len;
                continue;
            }
            // Comments pass through untouched, so an apostrophe or keyword in one is harmless.
            if (std.mem.startsWith(u8, line[i..], "//")) break;
            var end = i;
            while (end < line.len and isIdent(line[end])) end += 1;
            if (end == i) {
                try out.append(allocator, line[i]);
                i += 1;
            } else {
                try out.appendSlice(allocator, mapIdent(line[i..end], is_vertex));
                i = end;
            }
        }
        if (tail.len != 0 and std.ascii.isDigit(tail[0])) try out.appendSlice(allocator, "//");
        try out.appendSlice(allocator, tail);
        try out.append(allocator, '\n');
        if (is_vertex and cutPrefix(line, "precision ") != null) try out.appendSlice(allocator, "attribute vec2 aCorner;\n");
    }
    return out.toOwnedSlice(allocator);
}

fn cutSuffix(s: []const u8, suffix: []const u8) []const u8 {
    return if (std.mem.endsWith(u8, s, suffix)) s[0 .. s.len - suffix.len] else s;
}

const AttribDecl = struct { name: []const u8, location: u32 };

/// Reads back one `attribute TYPE NAME;//N` line written by `translateGlsl`.
fn parseAttrib(line: []const u8) ?AttribDecl {
    const rest = cutPrefix(line, "attribute ") orelse return null;
    const semi = std.mem.find(u8, rest, ";//") orelse return null;
    const space = std.mem.findScalarLast(u8, rest[0..semi], ' ') orelse return null;
    return .{
        .name = rest[space + 1 .. semi],
        .location = std.fmt.parseInt(u32, rest[semi + 3 ..], 10) catch return null,
    };
}

/// Writes four vertices per instance: the instance bytes, then the corner as two bytes plus padding.
fn expandQuads(dst: []u8, src: []const u8, stride: usize) void {
    const corners = [4][4]u8{ .{ 0, 0, 0, 0 }, .{ 1, 0, 0, 0 }, .{ 1, 1, 0, 0 }, .{ 0, 1, 0, 0 } };
    var o: usize = 0;
    var i: usize = 0;
    while (i < src.len) : (i += stride) {
        for (corners) |corner| {
            @memcpy(dst[o..][0..stride], src[i..][0..stride]);
            @memcpy(dst[o + stride ..][0..4], &corner);
            o += stride + 4;
        }
    }
}

// =============================================================================
// GL entry points (Android only)
// =============================================================================

/// Forgets buffers of a lost context. Call before building GL resources on a new one.
pub const reset = if (builtin.abi.isAndroid()) shim.reset else struct {
    fn noop() void {}
}.noop;

const shim = struct {
    const alloc = std.heap.c_allocator;
    const QUADS_PER_DRAW = 4096; // 4 vertices each, so 16-bit indices reach them all

    extern fn dlopen(path: [*:0]const u8, flags: c_int) ?*anyopaque;
    extern fn dlsym(handle: ?*anyopaque, name: [*:0]const u8) ?*anyopaque;

    /// The driver's own functions, looked up by field name.
    const Real = struct {
        glShaderSource: *const @TypeOf(shaderSource),
        glAttachShader: *const @TypeOf(attachShader),
        glGetShaderSource: *const fn (gl.GLuint, gl.GLsizei, ?*gl.GLsizei, [*]u8) callconv(.c) void,
        glBindAttribLocation: *const fn (gl.GLuint, gl.GLuint, [*:0]const u8) callconv(.c) void,
        glDrawElements: *const fn (gl.GLenum, gl.GLsizei, gl.GLenum, ?*const anyopaque) callconv(.c) void,
        glTexImage2D: *const @TypeOf(texImage2D),
        glTexSubImage2D: *const @TypeOf(texSubImage2D),
        glTexStorage2D: *const @TypeOf(texStorage2D),
        glTexParameteri: *const @TypeOf(texParameteri),
        glPixelStorei: *const @TypeOf(pixelStorei),
        glGenVertexArrays: *const @TypeOf(genVertexArrays),
        glDeleteVertexArrays: *const @TypeOf(deleteVertexArrays),
        glBindVertexArray: *const @TypeOf(bindVertexArray),
        glBindBuffer: *const @TypeOf(bindBuffer),
        glBufferData: *const @TypeOf(bufferData),
        glBufferSubData: *const @TypeOf(bufferSubData),
        glMapBufferRange: *const @TypeOf(mapBufferRange),
        glUnmapBuffer: *const @TypeOf(unmapBuffer),
        glDeleteBuffers: *const @TypeOf(deleteBuffers),
        glVertexAttribPointer: *const @TypeOf(vertexAttribPointer),
        glVertexAttribDivisor: *const @TypeOf(vertexAttribDivisor),
        glDrawArraysInstanced: *const @TypeOf(drawArraysInstanced),
        glInvalidateFramebuffer: *const @TypeOf(invalidateFramebuffer),
    };

    var real: Real = undefined;
    var cached_es2: ?bool = null;

    /// All GL runs on one thread, and a device never changes its GL version.
    fn es2() bool {
        return cached_es2 orelse load();
    }

    fn load() bool {
        const RTLD_NOW = if (@sizeOf(usize) == 8) 2 else 0;
        const lib = dlopen("libGLESv3.so", RTLD_NOW);
        inline for (@typeInfo(Real).@"struct".field_names) |name| {
            @field(real, name) = @ptrCast(@alignCast(dlsym(lib, name) orelse @panic("missing GL function " ++ name)));
        }
        const version = gl.glGetString(gl.GL_VERSION);
        if (version == null) return false; // no current context yet: decide on a later call
        const is_es2 = std.mem.startsWith(u8, std.mem.span(@as([*:0]const u8, @ptrCast(version))), "OpenGL ES 2");
        if (is_es2) {
            const egl = dlopen("libEGL.so", RTLD_NOW);
            const get: *const fn ([*:0]const u8) callconv(.c) ?*anyopaque =
                @ptrCast(@alignCast(dlsym(egl, "eglGetProcAddress") orelse @panic("missing eglGetProcAddress")));
            inline for (.{ "glGenVertexArrays", "glDeleteVertexArrays", "glBindVertexArray" }) |name| {
                @field(real, name) = @ptrCast(@alignCast(get(name ++ "OES") orelse @panic("OpenGL ES 2.0 without vertex array objects")));
            }
            std.log.info("OpenGL ES 2.0: translating shaders and expanding instanced draws", .{});
        }
        cached_es2 = is_es2;
        return is_es2;
    }

    // --- Shaders ---

    fn shaderSource(shader: gl.GLuint, count: gl.GLsizei, strings: [*c]const [*c]const gl.GLchar, lengths: [*c]const gl.GLint) callconv(.c) void {
        if (es2() and count == 1 and lengths != null) {
            var kind: gl.GLint = 0;
            gl.glGetShaderiv(shader, 0x8B4F, &kind); // GL_SHADER_TYPE
            const src = @as([*]const u8, @ptrCast(strings[0]))[0..@intCast(lengths[0])];
            if (translateGlsl(alloc, src, kind == gl.GL_VERTEX_SHADER)) |text| {
                defer alloc.free(text);
                var ptrs = [_][*c]const gl.GLchar{text.ptr};
                var lens = [_]gl.GLint{@intCast(text.len)};
                return real.glShaderSource(shader, 1, &ptrs, &lens);
            } else |err| std.log.err("GLSL translation failed: {t}", .{err});
        }
        real.glShaderSource(shader, count, strings, lengths);
    }

    /// ES 1.00 has no `layout(location)`, so attribute slots are bound before the program links.
    fn attachShader(program: gl.GLuint, shader: gl.GLuint) callconv(.c) void {
        const is_es2 = es2();
        real.glAttachShader(program, shader);
        if (!is_es2) return;
        var buf: [4096]u8 = undefined;
        var len: gl.GLsizei = 0;
        real.glGetShaderSource(shader, buf.len, &len, &buf);
        var lines = std.mem.splitScalar(u8, buf[0..@intCast(len)], '\n');
        while (lines.next()) |line| {
            const decl = parseAttrib(line) orelse continue;
            var name: [64]u8 = undefined;
            const name_z = std.fmt.bufPrintSentinel(&name, "{s}", .{decl.name}, 0) catch continue;
            real.glBindAttribLocation(program, decl.location, name_z);
        }
        real.glBindAttribLocation(program, CORNER_ATTRIB, "aCorner");
    }

    // --- Textures ---

    var row_length: usize = 0;
    var skip_pixels: usize = 0;
    var skip_rows: usize = 0;

    /// ES 2.0 has no sized formats, and one-channel data is luminance (which still reads as `.r`).
    fn unsized(format: gl.GLenum) gl.GLenum {
        return switch (format) {
            gl.GL_R8, gl.GL_RED => GL_LUMINANCE,
            gl.GL_RGBA8 => gl.GL_RGBA,
            else => format,
        };
    }

    fn texImage2D(target: gl.GLenum, level: gl.GLint, internal: gl.GLint, w: gl.GLsizei, h: gl.GLsizei, border: gl.GLint, format: gl.GLenum, kind: gl.GLenum, pixels: ?*const anyopaque) callconv(.c) void {
        if (!es2()) return real.glTexImage2D(target, level, internal, w, h, border, format, kind, pixels);
        real.glTexImage2D(target, level, @intCast(unsized(@intCast(internal))), w, h, border, unsized(format), kind, pixels);
    }

    /// Only the base level: every ES 2.0 upload is RGBA8 and gets its mips from `glGenerateMipmap`.
    fn texStorage2D(target: gl.GLenum, levels: gl.GLsizei, internal: gl.GLenum, w: gl.GLsizei, h: gl.GLsizei) callconv(.c) void {
        if (!es2()) return real.glTexStorage2D(target, levels, internal, w, h);
        const format = unsized(internal);
        real.glTexImage2D(target, 0, @intCast(format), w, h, 0, format, gl.GL_UNSIGNED_BYTE, null);
    }

    fn texSubImage2D(target: gl.GLenum, level: gl.GLint, x: gl.GLint, y: gl.GLint, w: gl.GLsizei, h: gl.GLsizei, format: gl.GLenum, kind: gl.GLenum, pixels: ?*const anyopaque) callconv(.c) void {
        if (es2() and row_length != 0) {
            // A crop without GL_UNPACK_ROW_LENGTH: pack the RGBA8 rows first.
            const row = @as(usize, @intCast(w)) * 4;
            const rows: usize = @intCast(h);
            const packed_rows = alloc.alloc(u8, row * rows) catch return std.log.err("out of memory cropping a texture", .{});
            defer alloc.free(packed_rows);
            const src: [*]const u8 = @ptrCast(pixels.?);
            for (0..rows) |i| {
                const from = ((skip_rows + i) * row_length + skip_pixels) * 4;
                @memcpy(packed_rows[i * row ..][0..row], src[from..][0..row]);
            }
            return real.glTexSubImage2D(target, level, x, y, w, h, format, kind, packed_rows.ptr);
        }
        real.glTexSubImage2D(target, level, x, y, w, h, format, kind, pixels);
    }

    fn texParameteri(target: gl.GLenum, name: gl.GLenum, value: gl.GLint) callconv(.c) void {
        if (es2() and (name == gl.GL_TEXTURE_BASE_LEVEL or name == gl.GL_TEXTURE_MAX_LEVEL)) return;
        real.glTexParameteri(target, name, value);
    }

    fn pixelStorei(name: gl.GLenum, value: gl.GLint) callconv(.c) void {
        if (es2()) switch (name) {
            gl.GL_UNPACK_ROW_LENGTH => {
                row_length = @intCast(value);
                return;
            },
            gl.GL_UNPACK_SKIP_PIXELS => {
                skip_pixels = @intCast(value);
                return;
            },
            gl.GL_UNPACK_SKIP_ROWS => {
                skip_rows = @intCast(value);
                return;
            },
            else => {},
        };
        real.glPixelStorei(name, value);
    }

    // --- Buffers and instancing ---

    /// CPU copy of a GL_STREAM_DRAW buffer. Those hold instance data, which ES 2.0 cannot step per
    /// instance, so the driver never sees them: `drawArraysInstanced` expands from here.
    const Shadow = struct { id: gl.GLuint = 0, bytes: []align(16) u8 = &.{} };
    const Attrib = struct { size: gl.GLint, kind: gl.GLenum, normalized: gl.GLboolean, offset: usize };

    var shadows: [8]Shadow = @splat(.{}); // Kiln streams through three
    var array_buffer: gl.GLuint = 0;
    var attribs: [CORNER_ATTRIB]Attrib = undefined;
    var attrib_count: usize = 0;
    var instance_stride: usize = 0;
    var instance_source: gl.GLuint = 0;
    var vertex_buffer: gl.GLuint = 0;
    var index_buffer: gl.GLuint = 0;
    var vertices: std.ArrayList(u8) = .empty;

    fn reset() void {
        for (&shadows) |*s| freeShadow(s);
        array_buffer = 0;
        vertex_buffer = 0;
        index_buffer = 0;
    }

    fn freeShadow(s: *Shadow) void {
        if (s.bytes.len != 0) alloc.free(s.bytes);
        s.* = .{};
    }

    fn findShadow(id: gl.GLuint) ?*Shadow {
        if (id == 0) return null;
        for (&shadows) |*s| if (s.id == id) return s;
        return null;
    }

    fn bindBuffer(target: gl.GLenum, buffer: gl.GLuint) callconv(.c) void {
        _ = es2();
        if (target == gl.GL_ARRAY_BUFFER) array_buffer = buffer;
        real.glBindBuffer(target, buffer);
    }

    fn bufferData(target: gl.GLenum, size: gl.GLsizeiptr, data: ?*const anyopaque, usage: gl.GLenum) callconv(.c) void {
        if (es2() and target == gl.GL_ARRAY_BUFFER and usage == gl.GL_STREAM_DRAW) {
            const s = findShadow(array_buffer) orelse for (&shadows) |*free| {
                if (free.id == 0) break free;
            } else @panic("too many streaming vertex buffers");
            s.id = array_buffer;
            const len: usize = @intCast(size);
            if (s.bytes.len != len) {
                if (s.bytes.len != 0) alloc.free(s.bytes);
                s.bytes = alloc.alignedAlloc(u8, .@"16", len) catch @panic("out of memory for vertices");
            }
            if (data) |d| @memcpy(s.bytes, @as([*]const u8, @ptrCast(d))[0..len]);
            return;
        }
        real.glBufferData(target, size, data, usage);
    }

    fn bufferSubData(target: gl.GLenum, offset: gl.GLintptr, size: gl.GLsizeiptr, data: ?*const anyopaque) callconv(.c) void {
        if (es2() and target == gl.GL_ARRAY_BUFFER) if (findShadow(array_buffer)) |s| {
            const len: usize = @intCast(size);
            @memcpy(s.bytes[@intCast(offset)..][0..len], @as([*]const u8, @ptrCast(data.?))[0..len]);
            return;
        };
        real.glBufferSubData(target, offset, size, data);
    }

    fn mapBufferRange(target: gl.GLenum, offset: gl.GLintptr, len: gl.GLsizeiptr, access: gl.GLbitfield) callconv(.c) ?*anyopaque {
        if (!es2()) return real.glMapBufferRange(target, offset, len, access);
        const s = findShadow(array_buffer) orelse return null;
        return s.bytes[@intCast(offset)..].ptr;
    }

    fn unmapBuffer(target: gl.GLenum) callconv(.c) gl.GLboolean {
        return if (es2()) gl.GL_TRUE else real.glUnmapBuffer(target);
    }

    fn deleteBuffers(n: gl.GLsizei, ids: [*c]const gl.GLuint) callconv(.c) void {
        if (es2()) for (0..@intCast(n)) |i| {
            if (findShadow(ids[i])) |s| freeShadow(s);
        };
        real.glDeleteBuffers(n, ids);
    }

    fn genVertexArrays(n: gl.GLsizei, ids: [*c]gl.GLuint) callconv(.c) void {
        _ = es2();
        real.glGenVertexArrays(n, ids);
    }

    fn deleteVertexArrays(n: gl.GLsizei, ids: [*c]const gl.GLuint) callconv(.c) void {
        _ = es2();
        real.glDeleteVertexArrays(n, ids);
    }

    fn bindVertexArray(id: gl.GLuint) callconv(.c) void {
        _ = es2();
        real.glBindVertexArray(id);
    }

    fn vertexAttribPointer(index: gl.GLuint, size: gl.GLint, kind: gl.GLenum, normalized: gl.GLboolean, stride: gl.GLsizei, pointer: ?*const anyopaque) callconv(.c) void {
        if (es2() and findShadow(array_buffer) != null) {
            attribs[index] = .{ .size = size, .kind = kind, .normalized = normalized, .offset = @intFromPtr(pointer) };
            attrib_count = index + 1; // set in order from 0 before every draw
            instance_stride = @intCast(stride);
            instance_source = array_buffer;
            return;
        }
        real.glVertexAttribPointer(index, size, kind, normalized, stride, pointer);
    }

    fn vertexAttribDivisor(index: gl.GLuint, divisor: gl.GLuint) callconv(.c) void {
        if (!es2()) real.glVertexAttribDivisor(index, divisor);
    }

    fn drawArraysInstanced(mode: gl.GLenum, first: gl.GLint, count: gl.GLsizei, instances: gl.GLsizei) callconv(.c) void {
        if (!es2()) return real.glDrawArraysInstanced(mode, first, count, instances);
        const source = findShadow(instance_source) orelse return;
        const total: usize = @intCast(instances);
        const base = attribs[0].offset;
        const stride = instance_stride + 4;
        if (vertex_buffer == 0) gl.glGenBuffers(1, &vertex_buffer);
        bindIndices();

        var done: usize = 0;
        while (done < total) {
            const quads = @min(total - done, QUADS_PER_DRAW);
            vertices.resize(alloc, quads * 4 * stride) catch return std.log.err("out of memory for vertices", .{});
            expandQuads(vertices.items, source.bytes[base + done * instance_stride ..][0 .. quads * instance_stride], instance_stride);
            real.glBindBuffer(gl.GL_ARRAY_BUFFER, vertex_buffer);
            real.glBufferData(gl.GL_ARRAY_BUFFER, @intCast(vertices.items.len), vertices.items.ptr, gl.GL_STREAM_DRAW);
            for (attribs[0..attrib_count], 0..) |a, i| {
                real.glVertexAttribPointer(@intCast(i), a.size, a.kind, a.normalized, @intCast(stride), @ptrFromInt(a.offset - base));
            }
            gl.glEnableVertexAttribArray(CORNER_ATTRIB);
            real.glVertexAttribPointer(CORNER_ATTRIB, 2, gl.GL_UNSIGNED_BYTE, gl.GL_FALSE, @intCast(stride), @ptrFromInt(instance_stride));
            real.glDrawElements(gl.GL_TRIANGLES, @intCast(quads * 6), gl.GL_UNSIGNED_SHORT, null);
            done += quads;
        }
        real.glBindBuffer(gl.GL_ARRAY_BUFFER, array_buffer);
    }

    /// The element binding belongs to the bound vertex array object, so it is set for every draw.
    fn bindIndices() void {
        if (index_buffer != 0) return real.glBindBuffer(gl.GL_ELEMENT_ARRAY_BUFFER, index_buffer);
        var indices: [QUADS_PER_DRAW * 6]u16 = undefined;
        for (0..QUADS_PER_DRAW) |q| {
            for ([6]u16{ 0, 1, 2, 0, 2, 3 }, 0..) |corner, i| indices[q * 6 + i] = @as(u16, @intCast(q * 4)) + corner;
        }
        gl.glGenBuffers(1, &index_buffer);
        real.glBindBuffer(gl.GL_ELEMENT_ARRAY_BUFFER, index_buffer);
        real.glBufferData(gl.GL_ELEMENT_ARRAY_BUFFER, @sizeOf(@TypeOf(indices)), &indices, gl.GL_STATIC_DRAW);
    }

    fn invalidateFramebuffer(target: gl.GLenum, n: gl.GLsizei, attachments: [*c]const gl.GLenum) callconv(.c) void {
        if (!es2()) real.glInvalidateFramebuffer(target, n, attachments); // only a hint
    }
};

comptime {
    if (builtin.abi.isAndroid()) {
        for (.{
            .{ &shim.shaderSource, "glShaderSource" },
            .{ &shim.attachShader, "glAttachShader" },
            .{ &shim.texImage2D, "glTexImage2D" },
            .{ &shim.texSubImage2D, "glTexSubImage2D" },
            .{ &shim.texStorage2D, "glTexStorage2D" },
            .{ &shim.texParameteri, "glTexParameteri" },
            .{ &shim.pixelStorei, "glPixelStorei" },
            .{ &shim.genVertexArrays, "glGenVertexArrays" },
            .{ &shim.deleteVertexArrays, "glDeleteVertexArrays" },
            .{ &shim.bindVertexArray, "glBindVertexArray" },
            .{ &shim.bindBuffer, "glBindBuffer" },
            .{ &shim.bufferData, "glBufferData" },
            .{ &shim.bufferSubData, "glBufferSubData" },
            .{ &shim.mapBufferRange, "glMapBufferRange" },
            .{ &shim.unmapBuffer, "glUnmapBuffer" },
            .{ &shim.deleteBuffers, "glDeleteBuffers" },
            .{ &shim.vertexAttribPointer, "glVertexAttribPointer" },
            .{ &shim.vertexAttribDivisor, "glVertexAttribDivisor" },
            .{ &shim.drawArraysInstanced, "glDrawArraysInstanced" },
            .{ &shim.invalidateFramebuffer, "glInvalidateFramebuffer" },
        }) |e| @export(e[0], .{ .name = e[1], .visibility = .hidden });
    }
}

// =============================================================================
// Tests
// =============================================================================

test "every shader loses its GLSL ES 3.00 syntax" {
    const kiln = @import("kiln").gfx.shaders;
    const velvet = @import("shaders.zig");
    inline for (.{ kiln, velvet }) |module| {
        inline for (@typeInfo(module).@"struct".decl_names) |name| {
            const is_vertex = comptime std.mem.endsWith(u8, name, "VERT_SRC");
            if (comptime is_vertex or std.mem.endsWith(u8, name, "FRAG_SRC")) {
                const out = try translateGlsl(std.testing.allocator, @field(module, name), is_vertex);
                defer std.testing.allocator.free(out);
                for ([_][]const u8{ "#version", "layout(", "texture(", "textureGrad(", "textureLod(", "fragColor =", "gl_VertexID", "VARYING", "switch", "case ", "flat " }) |token| {
                    var lines = std.mem.splitScalar(u8, out, '\n');
                    while (lines.next()) |line| {
                        const found = std.mem.find(u8, line, token) orelse continue;
                        std.debug.print("{s}: '{s}' left at {d} in: {s}\n", .{ name, token, found, line });
                        return error.Es3SyntaxLeft;
                    }
                }
            }
        }
    }
}

test "attribute locations and switch survive translation" {
    const a = std.testing.allocator;
    const vert = try translateGlsl(a, "#version 300 es\nprecision highp float;\nlayout(location = 3) in vec4 aTint; // note\nflat out vec4 vTint;\nuniform vec2 uRes;", true);
    defer a.free(vert);
    try std.testing.expectEqualStrings("precision highp float;\nattribute vec2 aCorner;\nattribute vec4 aTint;//3\nvarying vec4 vTint;\nuniform mediump vec2 uRes;\n", vert);
    var lines = std.mem.splitScalar(u8, vert, '\n');
    var found: ?AttribDecl = null;
    while (lines.next()) |line| found = parseAttrib(line) orelse found;
    try std.testing.expectEqualStrings("aTint", found.?.name);
    try std.testing.expectEqual(3, found.?.location);

    const frag = try translateGlsl(a, "switch (slot) {\ncase 0: c = texture(uA, uv); break;\ndefault: c = texture(uB, uv); break;\n}", false);
    defer a.free(frag);
    try std.testing.expect(std.mem.endsWith(u8, frag, "{ int sel_ = slot;\nif (sel_ == 0) { c = texture2D(uA, uv); } else\n{ c = texture2D(uB, uv); }\n}\n"));
}

test "instances expand to four cornered vertices" {
    var out: [2 * 4 * 6]u8 = undefined;
    expandQuads(&out, &.{ 7, 8, 9, 10 }, 2);
    try std.testing.expectEqualSlices(u8, &.{ 7, 8, 0, 0, 0, 0, 7, 8, 1, 0, 0, 0, 7, 8, 1, 1, 0, 0, 7, 8, 0, 1, 0, 0 }, out[0..24]);
    try std.testing.expectEqualSlices(u8, &.{ 9, 10, 0, 1, 0, 0 }, out[42..]);
}
