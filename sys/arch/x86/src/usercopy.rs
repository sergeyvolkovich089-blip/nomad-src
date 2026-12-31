//! Fault-safe копирование user-памяти: реализация [`UserCopy`].
//!
//! # Механика
//!
//! Копия исполняется напрямую против user-адресов (сисколл исполняется на
//! CR3 вызывающего — контракт userptr::UserSlice::validate). Валидация
//! трансляцией отсекает почти всё; фолт во время копии остаётся возможен
//! из-за гонки с unmap соседнего потока. Фолт перехватывается #PF:
//! [`crate::idt::page_fault_handler`] распознаёт инструкцию по RIP,
//! подменяет его на fixup-метку, и копия возвращает число скопированных
//! байт вместо #GP-паники — caller решает, что делать с частичной копией
//! (`CopyFault`).
//!
//! Счётчик скопированного живёт в rax (регистр результата): фолт рвёт
//! копию посреди инструкции, rax уже честный — фиксапу не нужно ничего
//! знать о кадре, кроме rip.
//!
//! # SMAP
//!
//! При включённом CR4.SMAP доступ разрешается STAC перед копированием
//! и закрывается CLAC после обычного или fixup-возврата.

use core::arch::asm;
use core::sync::atomic::Ordering;

use system_types::traits::usercopy::UserCopy;

use crate::harden::NOMAD_SMAP_ENABLED;

/// Сырая копия: возвращает число скопированных байт (фолт останавливает).
///
/// # Safety
/// Диапазон `src..src+len` валидирован трансляцией; `dst` — кернельный
/// буфер достаточной длины.
unsafe fn raw_copy(dst: *mut u8, src: *const u8, len: usize) -> usize {
    // Not CR4 itself: under a hypervisor each read of it leaves the machine.
    if NOMAD_SMAP_ENABLED.load(Ordering::Relaxed) != 0 {
        // SAFETY: CR4.SMAP включён; ограничиваем доступ вызовом копии.
        unsafe { asm!("stac", options(nostack)) };
        // SAFETY: контракт raw_copy.
        let copied = unsafe { copy_bytes(dst, src, len) };
        // SAFETY: закрываем доступ и при обычном, и при fixup-возврате.
        unsafe { asm!("clac", options(nostack)) };
        copied
    } else {
        // SAFETY: naked-функция с sysv64-контрактом.
        unsafe { copy_bytes(dst, src, len) }
    }
}

/// Копирование словами, хвост — байтами: rdi=dst, rsi=src, rdx=len ->
/// rax=скопировано. Naked: только caller-saved регистры; фолт рвёт цикл на
/// середине, недописанное слово не считается.
#[unsafe(naked)]
unsafe extern "sysv64" fn copy_bytes(dst: *mut u8, src: *const u8, len: usize) -> usize {
    core::arch::naked_asm!(
        "xor eax, eax",
        "cmp rdx, 8",
        "jb 3f",
        "1:",
        ".globl nomad_usercopy_load_word",
        "nomad_usercopy_load_word:",
        "mov r9, qword ptr [rsi + rax]",
        ".globl nomad_usercopy_store_word",
        "nomad_usercopy_store_word:",
        "mov qword ptr [rdi + rax], r9",
        "add rax, 8",
        "sub rdx, 8",
        "cmp rdx, 8",
        "jae 1b",
        "3:",
        "test rdx, rdx",
        "je 2f",
        "4:",
        ".globl nomad_usercopy_load",
        "nomad_usercopy_load:",
        "mov r9b, byte ptr [rsi + rax]",
        ".globl nomad_usercopy_store",
        "nomad_usercopy_store:",
        "mov byte ptr [rdi + rax], r9b",
        "inc rax",
        "dec rdx",
        "jnz 4b",
        "2:",
        "ret",
    );
}

/// Fixup-метка: адрес возврата из фолта копии. Naked `ret` — стек в этот
/// момент всё ещё в кадре copy_bytes (никто его не трогал), поэтому ret
/// возвращает caller'у copy_bytes с rax = скопированное.
#[unsafe(naked)]
unsafe extern "sysv64" fn copy_fixup() -> usize {
    core::arch::naked_asm!("ret");
}

unsafe extern "C" {
    static nomad_usercopy_load_word: u8;
    static nomad_usercopy_store_word: u8;
    static nomad_usercopy_load: u8;
    static nomad_usercopy_store: u8;
}

/// Адрес фиксапа для #PF на одной из инструкций доступа копии.
pub(crate) fn copy_fixup_for(rip: u64) -> Option<u64> {
    let access = [
        &raw const nomad_usercopy_load_word,
        &raw const nomad_usercopy_store_word,
        &raw const nomad_usercopy_load,
        &raw const nomad_usercopy_store,
    ];
    access.iter().any(|at| *at as u64 == rip).then_some(copy_fixup as *const () as u64)
}

/// Реализация [`UserCopy`]: направление задаётся порядком аргументов.
pub struct X86UserCopy;

impl UserCopy for X86UserCopy {
    fn copy_from_user(&self, va: usize, dst: &mut [u8]) -> bool {
        // SAFETY: контракт трейта — диапазон валидирован трансляцией.
        let copied = unsafe { raw_copy(dst.as_mut_ptr(), va as *const u8, dst.len()) };
        copied == dst.len()
    }

    fn copy_to_user(&self, va: usize, src: &[u8]) -> bool {
        // SAFETY: контракт трейта — диапазон валидирован трансляцией.
        let copied = unsafe { raw_copy(va as *mut u8, src.as_ptr(), src.len()) };
        copied == src.len()
    }
}

/// Глобальный исполнитель копий user-памяти (сид ядра).
pub static USER_COPY: X86UserCopy = X86UserCopy;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copy_of_any_length_is_exact() {
        let from: [u8; 64] = core::array::from_fn(|i| i as u8 + 1);
        for start in 0..9 {
            for len in 0..=50 {
                let mut to = [0u8; 64];
                // SAFETY: both arrays hold the range.
                let n = unsafe { copy_bytes(to.as_mut_ptr().add(3), from.as_ptr().add(start), len) };
                assert_eq!(n, len);
                assert_eq!(to[3..3 + len], from[start..start + len]);
                assert!(to[..3].iter().chain(&to[3 + len..]).all(|b| *b == 0));
            }
        }
    }
}
