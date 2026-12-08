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

use system_types::traits::usercopy::UserCopy;
use x86_64::registers::control::{Cr4, Cr4Flags};

/// Сырая копия: возвращает число скопированных байт (фолт останавливает).
///
/// # Safety
/// Диапазон `src..src+len` валидирован трансляцией; `dst` — кернельный
/// буфер достаточной длины.
unsafe fn raw_copy(dst: *mut u8, src: *const u8, len: usize) -> usize {
    if Cr4::read().contains(Cr4Flags::SUPERVISOR_MODE_ACCESS_PREVENTION) {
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

/// Копирование байтами: rdi=dst, rsi=src, rdx=len -> rax=скопировано.
/// Naked: только caller-saved регистры; фолт рвёт цикл на середине.
#[unsafe(naked)]
unsafe extern "sysv64" fn copy_bytes(dst: *mut u8, src: *const u8, len: usize) -> usize {
    core::arch::naked_asm!(
        "xor eax, eax",
        "test rdx, rdx",
        "je 2f",
        "1:",
        ".globl nomad_usercopy_load",
        "nomad_usercopy_load:",
        "mov r9b, byte ptr [rsi]",
        ".globl nomad_usercopy_store",
        "nomad_usercopy_store:",
        "mov byte ptr [rdi], r9b",
        "inc rax",
        "inc rsi",
        "inc rdi",
        "dec rdx",
        "jnz 1b",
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
    static nomad_usercopy_load: u8;
    static nomad_usercopy_store: u8;
}

/// Адрес фиксапа для #PF на одной из двух инструкций доступа копии.
pub(crate) fn copy_fixup_for(rip: u64) -> Option<u64> {
    let load = &raw const nomad_usercopy_load as u64;
    let store = &raw const nomad_usercopy_store as u64;
    (rip == load || rip == store).then_some(copy_fixup as *const () as u64)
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
