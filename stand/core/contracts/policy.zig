//! Контракт boot-policy: ЧТО грузить (ядро + модули) и откуда.
//!
//! Реализации: modules/policy/config-file.zig (манифест на ESP —
//! firmware-агностизм при пустых LoadOptions U-Boot), modules/policy/
//! fallback.zig (A/B-слоты, задел под OTA — откат при провале validate).
//!
//! Lifetime: Plan ссылается на строки, размещённые реализацией в buf
//! вызывающего (арена стадии конвейера) — живёт до конца стадии.

pub const Plan = struct {
    /// Путь к ELF64 ядра на ESP.
    kernel_path: []const u8,
    /// Пути модулей начального userspace; порядок = порядок в BootInfo.
    module_paths: []const []const u8,
};

pub const Policy = struct {
    ctx: *anyopaque,

    /// Построить план загрузки. buf — арена вызывающего: реализация
    /// размещает в ней строки Plan'а (срезы-подстроки buf).
    planFn: *const fn (ctx: *anyopaque, buf: []u8) anyerror!Plan,

    pub fn plan(self: Policy, buf: []u8) anyerror!Plan {
        return self.planFn(self.ctx, buf);
    }
};
