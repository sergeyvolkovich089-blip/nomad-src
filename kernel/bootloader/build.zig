const std = @import("std");
const Io = std.Io;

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
    // Дефолтный install + ГАРАНТИЯ для esp/run-qemu: без этого mkimage
    // паковал EFI с ПРОШЛОЙ полной сборки (смоук 2026-11-29: маркеры AP
    // не менялись, esr= отсутствовал в логе — образ был stale).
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

    // Kernel ELF (release): cargo-шаг с cwd = корень workspace.
    const kernel_step = b.addSystemCommand(&.{
        "cargo",           "build",         "-p",            "nomad-kernel",
        "--features",      "kernel-bin",    "--release",     "--target",
        "x86_64-unknown-none",
    });
    kernel_step.setCwd(b.path(".."));

    // Сборка образа: esp.img + BOOTX64.efi + kernel.elf; init.elf —
    // синтетический драйвер п.3 (генерит mkimage, см. syntheticInit).
    // Настоящий init.elf (userspace, srv-init из build-bundle) — абсолютным
    // путём; без него mkimage пакует синтетический драйвер п.3.
    const init_opt = b.option(
        []const u8,
        "init",
        "путь к настоящему init.elf (userspace); без него — синтетический",
    );
    const esp_argv = [_][]const u8{
        "./zig-out/bin/mkimage",
        "zig-out/esp.img",
        "zig-out/bin/BOOTX64.efi",
        "../target/x86_64-unknown-none/release/nomad_kernel",
    };
    const esp = if (init_opt) |init|
        b.addSystemCommand(&(esp_argv ++ [_][]const u8{init}))
    else
        b.addSystemCommand(&esp_argv);
    esp.step.dependOn(&mkimg_install.step);
    esp.step.dependOn(&efi_install.step);
    esp.step.dependOn(&kernel_step.step);

    const mkimage_step = b.step("mkimage", "GPT+ESP образ (FAT16) для OVMF");
    mkimage_step.dependOn(&esp.step);

    // ------------------------------------------------------------------
    // run-qemu: смоук в OVMF (serial -> zig-out/serial.log).
    // Пути OVMF: env OVMF_CODE/OVMF_VARS или дефолты дистро-пакетов
    // (openSUSE кладёт 4M-пары в /usr/share/qemu без .fd, Debian —
    // OVMF_CODE_4M.fd в /usr/share/OVMF).
    // ------------------------------------------------------------------
    // OVMF VARS — копия (qemu пишет в неё), делается шагом cp перед запуском.
    const ovmf_env_code = b.graph.environ_map.get("OVMF_CODE");
    const ovmf_env_vars = b.graph.environ_map.get("OVMF_VARS");
    const ovmf_code = ovmf_env_code orelse blk: {
        // Первый существующий из известных дистро-путей.
        const candidates = [_][]const u8{
            "/usr/share/qemu/ovmf-x86_64-4m-code.bin", // openSUSE
            "/usr/share/OVMF/OVMF_CODE_4M.fd", // Debian/Ubuntu
            "/usr/share/edk2/x64/OVMF_CODE.4m.fd", // Arch
            "/usr/share/ovmf/OVMF_CODE_4M.fd", // alt Debian
        };
        for (candidates) |c| {
            Io.Dir.cwd().access(b.graph.io, c, .{}) catch continue;
            break :blk c;
        }
        break :blk candidates[0];
    };
    const ovmf_vars_src = ovmf_env_vars orelse blk: {
        const candidates = [_][]const u8{
            "/usr/share/qemu/ovmf-x86_64-4m-vars.bin", // openSUSE
            "/usr/share/OVMF/OVMF_VARS_4M.fd", // Debian/Ubuntu
            "/usr/share/edk2/x64/OVMF_VARS.4m.fd", // Arch
            "/usr/share/ovmf/OVMF_VARS_4M.fd", // alt Debian
        };
        for (candidates) |c| {
            Io.Dir.cwd().access(b.graph.io, c, .{}) catch continue;
            break :blk c;
        }
        break :blk candidates[0];
    };
    const vars_copy = b.addSystemCommand(&.{ "cp", ovmf_vars_src, "zig-out/OVMF_VARS.fd" });
    const qemu = b.addSystemCommand(&.{
        "qemu-system-x86_64",
        "-machine", "q35,accel=tcg",
        "-cpu", "max",
        "-m", "2G",
        "-smp", "4",
        "-display", "none",
        "-monitor", "none",
        "-no-reboot",
        "-serial", "file:zig-out/serial.log",
        "-drive", b.fmt("if=pflash,format=raw,readonly=on,file={s}", .{ovmf_code}),
        "-drive", "if=pflash,format=raw,file=zig-out/OVMF_VARS.fd",
        "-drive", "format=raw,file=zig-out/esp.img",
    });
    qemu.step.dependOn(&esp.step);
    qemu.step.dependOn(&vars_copy.step);
    const run_qemu_step = b.step("run-qemu", "Смоук в OVMF (serial -> zig-out/serial.log)");
    run_qemu_step.dependOn(&qemu.step);
}
