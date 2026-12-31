//! Загрузчик и упаковщик ESP-образа. Образ целиком собирает граф
//! scripts/build.py, запускает — scripts/debug.py (scripts/README.md).

const std = @import("std");

pub fn build(b: *std.Build) void {
    // ------------------------------------------------------------------
    // EFI-приложение (payload): efi/boot/bootx64.efi на ESP.
    // UEFI-таргет => PE-образ, std.start экспортирует efi_main сам.
    // ------------------------------------------------------------------
    const uefi_target = b.resolveTargetQuery(.{
        .cpu_arch = .x86_64,
        .os_tag = .uefi,
        .abi = .none,
    });

    const efi = b.addExecutable(.{
        .name = "BOOTX64",
        .root_module = b.createModule(.{
            .root_source_file = b.path("main.zig"),
            .target = uefi_target,
            .optimize = .ReleaseSafe, // bounds-check в safe-путях — см. решение по языку
        }),
    });
    const efi_install = b.addInstallArtifact(efi, .{});
    b.getInstallStep().dependOn(&efi_install.step);

    // ------------------------------------------------------------------
    // Хост-тесты модулей (bootinfo/contracts/парсеры): zig build test.
    // ------------------------------------------------------------------
    const test_step = b.step("test", "Хост-тесты модулей");

    const unit_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests.zig"),
            .target = b.graph.host, // 0.17: хост-таргет живёт в graph
        }),
    });
    const run_tests = b.addRunArtifact(unit_tests);
    test_step.dependOn(&run_tests.step);

    // ------------------------------------------------------------------
    // mkimage: GPT + ESP (FAT16) — самодостаточно, без mtools/mount.
    // ------------------------------------------------------------------
    const mkimg = b.addExecutable(.{
        .name = "mkimage",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/mkimage.zig"),
            .target = b.graph.host,
        }),
    });
    const mkimg_install = b.addInstallArtifact(mkimg, .{});
    const image_tools = b.step("image-tools", "Установить BOOTX64.efi и mkimage");
    image_tools.dependOn(&efi_install.step);
    image_tools.dependOn(&mkimg_install.step);
}
