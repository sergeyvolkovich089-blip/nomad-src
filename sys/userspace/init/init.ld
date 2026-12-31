/* init-пример (п.19/п.21): статический ELF64 для загрузчика nomad.
 *
 * Контракт modules_target (загрузчик): PT_LOAD с p_vaddr, выровненным
 * на 4К; entry = e_entry; юзер-стек мапит загрузчик (USER_STACK_TOP).
 * Никаких релокаций — статический образ по базe 0x40000000.
 */

ENTRY(_start)
BASE = 0x40000000;

SECTIONS
{
    . = BASE;

    .text : ALIGN(0x1000)
    {
        KEEP(*(.text._start))
        *(.text .text.*)
    }

    .rodata : ALIGN(0x1000)
    {
        *(.rodata .rodata.*)
    }

    .data : ALIGN(0x1000)
    {
        *(.data .data.*)
        *(.sdata .sdata.*)
        /* .got внутри data: отдельный LOAD с нестраничным vaddr ломал бы
         * контракт modules_target (p_vaddr % 4096 == 0). */
        *(.got .got.*)
    }

    .bss : ALIGN(0x1000)
    {
        __bss_start = .;
        *(.bss .bss.* COMMON .sbss .sbss.*)
        . = ALIGN(0x1000);
        __bss_end = .;
    }

    /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
