//! Корень EFI-приложения: граница модуля = каталог bootloader/, поэтому
//! импорты entry/, modules/, core/ легальны из любой точки (вход, вложенный
//! в подкаталог, дал бы «import outside module path»). std.start зовёт
//! этот `main`; SystemTable уже в std.os.uefi.system_table.
pub const main = @import("entry/efi.zig").main;
