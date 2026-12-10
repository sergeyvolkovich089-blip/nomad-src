/* Номад-ядро: freestanding ELF64.
 *
 * Договорённости с загрузчиком (boot.rs сверяет в kmain):
 *  - LMA = 2 МиБ: загрузчик грузит ELF-сегменты по физическим адресам;
 *  - VMA = LMA + HHDM_BASE: ядро исполняется в HHDM-окне, phys = VMA - base;
 *  - __hhdm_base — символ-значение базы HHDM (boot.rs читает АДРЕС символа,
 *    а не память по нему);
 *  - __boot_stack — boot-стек 16 КиБ в .bss (ранний стек ядра и TSS.rsp0);
 *  - вход __kstart(bootinfo в rdi), загрузчик оставил валидный стек;
 *  - __ap_kstart(cpu_id в rdi) — подъём AP (п.18).
 */
OUTPUT_FORMAT(elf64-x86-64)
ENTRY(__kstart)

HHDM_BASE = 0xFFFF888000000000;
KERNEL_LMA = 0x200000;

MEMORY {
    RAM (rwx)  : ORIGIN = HHDM_BASE + KERNEL_LMA, LENGTH = 512M
    PHYS (rwx) : ORIGIN = KERNEL_LMA,             LENGTH = 512M
}

SECTIONS {
    . = ORIGIN(RAM);
    __kernel_start_virt = .;

    /* Секции выровнены на страницу 4К: контракт загрузчика проверяет
       p_paddr/p_vaddr % 4096 == 0 и mem_pages = ceil(memsz/4096) точен. */
    .text : ALIGN(4096) {
        __text_start = .;
        /* Входные точки — контракт загрузчика, gc-sections их не режет. */
        KEEP(*(.text.__kstart))
        KEEP(*(.text.__ap_kstart))
        *(.text .text.*)
        . = ALIGN(4096);
        __text_end = .;
    } > RAM AT> PHYS

    .rodata : ALIGN(4096) {
        __rodata_start = .;
        *(.rodata .rodata.*)
        . = ALIGN(4096);
        __rodata_end = .;
    } > RAM AT> PHYS

    .data : ALIGN(4096) {
        __data_start = .;
        *(.data .data.*)
        /* GOT/RELRO-части lld добавляет сам — обязаны лечь ДО .bss,
           иначе p_filesz накрывает NOBITS-дыру и .bss перестаёт быть
           нулевой по факту загрузки. */
        *(.data.rel.ro .data.rel.ro.*)
        *(.got .got.*)
        *(.got.plt)
    } > RAM AT> PHYS

    /* AT> PHYS: без него lld ставит .bss p_paddr = p_vaddr (HHDM-видный
       «физадрес») и контракт p_vaddr = LMA + HHDM рушится (смоук 2026-11-29:
       kernel plan BadContract на 4-м сегменте). */
    .bss (NOLOAD) : ALIGN(4096) {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4096);
        __boot_stack_guard = .;
        . += 0x1000;
        __boot_stack_bottom = .;
        /* Шаг 15 (полигон QEMU): крлин-кадр kmain в release достигает
           ~148 КиБ (инлайн format/конструкторов таблиц) — 16 КиБ
           переливались в .rodata ниже .bss (запись в RO → тройной
           фолт ДО первого serial-вывода; поймано смоуком 2026-12-02).
           256 КиБ — с запасом на будущие инлайны; NOLOAD — файл не
           растёт. */
        . += 0x40000;
        __boot_stack_top = .;
        __bss_end = .;
    } > RAM AT> PHYS

    __kernel_end_virt = .;
    __kernel_start_phys = __kernel_start_virt - HHDM_BASE;
    __kernel_end_phys = __kernel_end_virt - HHDM_BASE;
    /* Символ-значение: boot.rs берёт АДРЕС символа (= база HHDM). */
    __hhdm_base = HHDM_BASE;

    /DISCARD/ : {
        *(.eh_frame .eh_frame.*)
        *(.note .note.*)
        *(.comment)
        *(.interp .dynsym .dynstr .dynamic .rela.* .rel.* .gnu.hash .gnu.version*)
        *(.plt .plt.* .iplt .igot.plt)
    }
}