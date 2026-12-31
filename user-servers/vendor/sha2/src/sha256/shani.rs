//! SHA-256 by the processor's own instructions (NOMAD-PATCHES.md).
//!
//! In assembly, because Nomad's servers are built for `x86_64-unknown-none`:
//! their code keeps nothing in vector registers, so the compiler has no way
//! to pass a vector, and nothing here is lost to the caller.

use core::arch::global_asm;
use core::arch::x86_64::{__cpuid, __cpuid_count};
use core::sync::atomic::{AtomicU8, Ordering};

global_asm!(
    r"
    .pushsection .rodata
    .balign 16
.Lnomad_sha2_words:
    .quad 0x0405060700010203, 0x0c0d0e0f08090a0b
    .popsection

    // Four rounds with the message words in \w and the constants at rcx + \at.
    .macro nomad_sha2_rounds w, at
    movdqu xmm0, [rcx + \at]
    paddd xmm0, \w
    sha256rnds2 xmm2, xmm1
    pshufd xmm0, xmm0, 0x0E
    sha256rnds2 xmm1, xmm2
    .endm

    // The next four words into \a, the oldest four, and their rounds.
    .macro nomad_sha2_next a, b, c, d, at
    sha256msg1 \a, \b
    movdqa xmm0, \d
    palignr xmm0, \c, 4
    paddd \a, xmm0
    sha256msg2 \a, \d
    nomad_sha2_rounds \a, \at
    .endm

    // (rdi: the state, rsi: the blocks, rdx: how many, not 0, rcx: K)
    .pushsection .text
    .balign 16
nomad_sha2_blocks:
    movdqu xmm1, [rdi]
    movdqu xmm2, [rdi + 16]
    pshufd xmm1, xmm1, 0xB1
    pshufd xmm2, xmm2, 0x1B
    movdqa xmm7, xmm1
    palignr xmm1, xmm2, 8
    pblendw xmm2, xmm7, 0xF0
    movdqa xmm8, [rip + .Lnomad_sha2_words]
2:
    movdqa xmm9, xmm1
    movdqa xmm10, xmm2
    movdqu xmm3, [rsi]
    movdqu xmm4, [rsi + 16]
    movdqu xmm5, [rsi + 32]
    movdqu xmm6, [rsi + 48]
    pshufb xmm3, xmm8
    pshufb xmm4, xmm8
    pshufb xmm5, xmm8
    pshufb xmm6, xmm8
    nomad_sha2_rounds xmm3, 0
    nomad_sha2_rounds xmm4, 16
    nomad_sha2_rounds xmm5, 32
    nomad_sha2_rounds xmm6, 48
    nomad_sha2_next xmm3, xmm4, xmm5, xmm6, 64
    nomad_sha2_next xmm4, xmm5, xmm6, xmm3, 80
    nomad_sha2_next xmm5, xmm6, xmm3, xmm4, 96
    nomad_sha2_next xmm6, xmm3, xmm4, xmm5, 112
    nomad_sha2_next xmm3, xmm4, xmm5, xmm6, 128
    nomad_sha2_next xmm4, xmm5, xmm6, xmm3, 144
    nomad_sha2_next xmm5, xmm6, xmm3, xmm4, 160
    nomad_sha2_next xmm6, xmm3, xmm4, xmm5, 176
    nomad_sha2_next xmm3, xmm4, xmm5, xmm6, 192
    nomad_sha2_next xmm4, xmm5, xmm6, xmm3, 208
    nomad_sha2_next xmm5, xmm6, xmm3, xmm4, 224
    nomad_sha2_next xmm6, xmm3, xmm4, xmm5, 240
    paddd xmm1, xmm9
    paddd xmm2, xmm10
    add rsi, 64
    dec rdx
    jnz 2b
    pshufd xmm1, xmm1, 0x1B
    pshufd xmm2, xmm2, 0xB1
    movdqa xmm7, xmm1
    pblendw xmm1, xmm2, 0xF0
    palignr xmm2, xmm7, 8
    movdqu [rdi], xmm1
    movdqu [rdi + 16], xmm2
    ret
    .popsection
    "
);

unsafe extern "sysv64" {
    fn nomad_sha2_blocks(state: *mut u32, blocks: *const [u8; 64], count: usize, k: *const u32);
}

/// Whether the processor has the instructions above: 0 — not asked yet,
/// 1 — no, 2 — yes.
static KNOWN: AtomicU8 = AtomicU8::new(0);

fn known() -> bool {
    match KNOWN.load(Ordering::Relaxed) {
        0 => {
            let (ssse3, sse41, sha) = (1 << 9, 1 << 19, 1 << 29);
            let has = __cpuid(0).eax >= 7
                && __cpuid(1).ecx & (ssse3 | sse41) == ssse3 | sse41
                && __cpuid_count(7, 0).ebx & sha != 0;
            KNOWN.store(1 + has as u8, Ordering::Relaxed);
            has
        }
        word => word == 2,
    }
}

pub fn compress(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    if blocks.is_empty() {
        return;
    }
    if !known() {
        return super::soft::compress(state, blocks);
    }
    let k = &crate::consts::K32;
    // SAFETY: the instructions are there; the function reads `count` whole
    // blocks and `k`, and writes the state's 8 words. Vector
    // registers are the caller's to save.
    unsafe { nomad_sha2_blocks(state.as_mut_ptr(), blocks.as_ptr(), blocks.len(), k.as_ptr()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_instructions_agree_with_the_plain_code() {
        let mut blocks = [[0u8; 64]; 9];
        let mut word = 1u32;
        for byte in blocks.iter_mut().flatten() {
            word = word.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *byte = (word >> 24) as u8;
        }
        for n in 0..=blocks.len() {
            let (mut fast, mut plain) = (crate::consts::H256_256, crate::consts::H256_256);
            compress(&mut fast, &blocks[..n]);
            crate::sha256::soft::compress(&mut plain, &blocks[..n]);
            assert_eq!(fast, plain, "{n} blocks");
        }
    }
}
