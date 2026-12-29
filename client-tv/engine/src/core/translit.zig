//! Russian and Ukrainian names in Latin letters, for fonts without Cyrillic.
const std = @import("std");

// U+0430 to U+044F: а to я.
const LOWER = [_][]const u8{
    "a", "b", "v", "g", "d", "e",  "zh", "z",  "i",  "y",    "k", "l", "m", "n", "o",  "p",
    "r", "s", "t", "u", "f", "kh", "ts", "ch", "sh", "shch", "",  "y", "",  "e", "yu", "ya",
};

fn latinFor(cp: u21) ?[]const u8 {
    return switch (cp) {
        0x430...0x44F => LOWER[cp - 0x430],
        0x451 => "yo", // ё
        0x454 => "ye", // є
        0x456 => "i", // і
        0x457 => "yi", // ї
        0x491 => "g", // ґ
        else => null,
    };
}

fn lowerOf(cp: u21) u21 {
    return switch (cp) {
        0x410...0x42F => cp + 0x20,
        0x400...0x40F => cp + 0x50,
        0x490 => 0x491,
        else => cp,
    };
}

/// Returns `s` itself when it has nothing to replace, else a copy owned by `allocator`.
pub fn latinFromCyrillic(allocator: std.mem.Allocator, s: []const u8) ![]const u8 {
    if (std.mem.findAny(u8, s, "\xD0\xD1\xD2") == null) return s;
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var it = (try std.unicode.Utf8View.init(s)).iterator();
    while (it.nextCodepointSlice()) |slice| {
        const cp = try std.unicode.utf8Decode(slice);
        const low = lowerOf(cp);
        const text = latinFor(low) orelse slice;
        try out.appendSlice(allocator, text);
        if (low != cp and text.len > 0 and text.ptr != slice.ptr) {
            const first = &out.items[out.items.len - text.len];
            first.* = std.ascii.toUpper(first.*);
        }
    }
    return out.toOwnedSlice(allocator);
}

test "Cyrillic names become readable Latin ones" {
    const a = std.testing.allocator;
    const out = try latinFromCyrillic(a, "Человек-Паук: Новый день / Spider-Man (2026) Ёж Їжак");
    defer a.free(out);
    try std.testing.expectEqualStrings("Chelovek-Pauk: Novyy den / Spider-Man (2026) Yozh Yizhak", out);
    const plain = "Amélie 1080p";
    try std.testing.expectEqual(plain.ptr, (try latinFromCyrillic(a, plain)).ptr);
}
