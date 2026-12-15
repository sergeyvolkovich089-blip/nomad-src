// SysV AMD64 continuation (64 bytes followed by 8 bytes of call alignment).
// The snapshot must preserve the caller's stack at
// its original virtual address, including the return address at the saved RSP.
.section .text.posix_fork,"ax",@progbits
.p2align 4
.global posix_fork
.type posix_fork,@function
posix_fork:
    .cfi_startproc
    sub rsp, 72
    .cfi_adjust_cfa_offset 72
    mov [rsp], rbx
    mov [rsp + 8], rbp
    mov [rsp + 16], r12
    mov [rsp + 24], r13
    mov [rsp + 32], r14
    mov [rsp + 40], r15
    lea rax, [rsp + 72]
    mov [rsp + 48], rax
    mov word ptr [rsp + 62], 0
    stmxcsr [rsp + 56]
    fnstcw [rsp + 60]
    mov rdi, rsp
    lea rsi, [rip + __nomad_fork_resume]
    call {submit}
    add rsp, 72
    .cfi_adjust_cfa_offset -72
    ret
    .cfi_endproc
.size posix_fork, .-posix_fork

// Child entry after mappings, TLS and process-local sessions are restored.
// RDI points to the copied continuation. Return directly to the caller of
// posix_fork with zero without unwinding through the parent's submission path.
.section .text.__nomad_fork_resume,"ax",@progbits
.p2align 4
.global __nomad_fork_resume
.hidden __nomad_fork_resume
.type __nomad_fork_resume,@function
__nomad_fork_resume:
    mov rbx, [rdi]
    mov rbp, [rdi + 8]
    mov r12, [rdi + 16]
    mov r13, [rdi + 24]
    mov r14, [rdi + 32]
    mov r15, [rdi + 40]
    ldmxcsr [rdi + 56]
    fldcw [rdi + 60]
    mov rsp, [rdi + 48]
    xor eax, eax
    ret
.size __nomad_fork_resume, .-__nomad_fork_resume
