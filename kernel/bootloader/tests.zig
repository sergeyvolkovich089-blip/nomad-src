//! Агрегатор хост-тестов: `zig build test` поднимает все модули отсюда.
//! Корень модуля — каталог bootloader/, поэтому импорты в core/ и tests/
//! легальны. Моки контрактов живут в tests/mock_*.zig — правило изоляции
//! №3: каждый контракт имеет mock, target/* тестируется без железа.

test {
    _ = @import("core/bootinfo.zig");
    _ = @import("core/bootpak.zig");
    _ = @import("core/contracts/log.zig");
    _ = @import("core/contracts/firmware.zig");
    _ = @import("core/contracts/policy.zig");
    _ = @import("modules/console/efi_text.zig");
    _ = @import("modules/console/tee.zig");
    // Compile-check firmware-модулей на хосте (реальные EFI-вызовы — QEMU).
    _ = @import("modules/firmware/uefi.zig");
    _ = @import("modules/firmware/boot_entry.zig");
    _ = @import("modules/acpi.zig");
    _ = @import("modules/elf.zig");
    _ = @import("modules/frames.zig");
    _ = @import("modules/paging.zig");
    // smp: только побайтовые/чистые тесты; rdmsr/порты — QEMU-only.
    _ = @import("modules/smp/x86.zig");
    _ = @import("target/kernel.zig");
    _ = @import("target/modules.zig");
    _ = @import("policy/builtin.zig");
    _ = @import("policy/manifest.zig");
    _ = @import("core/pipeline.zig");
    _ = @import("tools/mkimage.zig");
    _ = @import("tests/mock_log.zig");
    _ = @import("tests/mock_firmware.zig");
}
