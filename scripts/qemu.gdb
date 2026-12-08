hbreak nomad_kernel::boot::kmain

# Detaching leaves the QEMU pipe target running. Stop it when GDB quits.
define hook-quit
  if $_inferior_thread_count > 0
    with confirm off -- kill
  end
end
