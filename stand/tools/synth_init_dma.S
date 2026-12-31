# DMA section of the synthetic init (mkimage.zig, syntheticInit).
#
# Regenerate the bytes after an edit and paste them between the
# unknown-syscall and the sleep sections:
#   as --64 -o /tmp/s.o synth_init_dma.S && objcopy -O binary -j .text /tmp/s.o /tmp/s.bin
#   xxd -i < /tmp/s.bin
#
# The kernel does not boot without an IOMMU, so nothing here is skipped:
# any refusal is ud2, and the stand log shows a user fault v=6.
# Syscall arguments: rdi rsi rdx r10 r8 r9. Every argument the ABI defines is
# set; a register left over from the previous call is read as an argument.
        .intel_syntax noprefix
        .text
# The ECAM span is the FrameRange reference with badge 4. Its index
# depends on the machine, the badge does not.
        movabs  r14, 0x3000000000000    # (FrameRange << 48) | 0
        mov     r15d, 128
scan:   mov     rdi, r14
        mov     esi, 1                  # REF
        lea     rdx, [rsp-0x40]         # type, rights, badge, status
        mov     r10d, 32
        mov     eax, 47                 # CAP_INFO
        syscall
        test    rax, rax
        js      next
        cmp     qword ptr [rsp-0x30], 4 # badge
        je      found
next:   inc     r14
        dec     r15d
        jne     scan
        jmp     fail
found:  mov     rdi, r14
        mov     esi, 1                  # REF
        mov     edx, 8                  # BDF 00:01.0
        mov     eax, 48                 # DEVICE_REGISTER
        syscall
        test    rax, rax
        js      fail
        mov     r14, rax
        mov     rdi, r14
        xor     esi, esi                # OWNED
        xor     edx, edx                # address width: the whole window
        mov     eax, 49                 # DMA_ATTACH
        syscall
        test    rax, rax
        jne     fail
        mov     rdi, r14
        xor     esi, esi
        movabs  rdx, 0x3000000000000    # the first owned FrameRange
        xor     r10d, r10d              # OWNED
        mov     r8d, 3                  # READ | WRITE
        mov     eax, 50                 # DMA_MAP
        syscall
        test    rax, rax
        js      fail
        mov     r12, rax
        mov     rdi, r12
        xor     esi, esi
        mov     eax, 51                 # DMA_ADDRESS
        syscall
        test    rax, rax
        js      fail
        mov     rdi, r12
        xor     esi, esi
        mov     eax, 52                 # DMA_UNMAP
        syscall
        test    rax, rax
        je      done
fail:   ud2
done:
