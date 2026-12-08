/* netbsd_compat.h — the NetBSD bus_space vocabulary over drv.h.
 *
 * A NetBSD driver's register access is bus_space_read_1(t, h, o) /
 * bus_space_write_1(t, h, o, v) where `t` is the tag (the bus), `h`
 * the handle (the mapped register file) and `o` the offset. Mapped
 * onto the veneer:
 *
 *   t  — always dropped (the bus is baked into the handle's memory
 *        type; the kernel forces it at map time)
 *   h  — the register file's base (uint8_t *): map your BAR once,
 *        pass its base everywhere
 *   o  — the register offset, bytes
 *
 * What deliberately has no mapping:
 *   bus_space_map / bus_space_unmap — a driver does not map its own
 *     registers; the frame grant does (drv.h's config window, the
 *     BAR windows when the kernel grant lands)
 *   bus_space_barrier / bus_space_read_multi / _region — the port's
 *     own fences and loops; write them in C, they are driver code
 *   bus_dmatag_* — DMA is SYS_POOL_ALLOC + SYS_DMA_MAP under two
 *     capabilities; the DMA helper set is its own future header
 */

#ifndef MIMOZA_NETBSD_COMPAT_H
#define MIMOZA_NETBSD_COMPAT_H

#include <stdint.h>
#include "drv.h"

#define bus_space_read_1(t, h, o)  drv_mmio_r8((h), (o))
#define bus_space_read_2(t, h, o)  drv_mmio_r16((const uint16_t *)(h), (o))
#define bus_space_read_4(t, h, o)  drv_mmio_r32((const uint32_t *)(h), (o))

#define bus_space_write_1(t, h, o, v) drv_mmio_w8((h), (o), (v))
#define bus_space_write_2(t, h, o, v) drv_mmio_w16((uint16_t *)(h), (o), (v))
#define bus_space_write_4(t, h, o, v) drv_mmio_w32((uint32_t *)(h), (o), (v))

#endif /* MIMOZA_NETBSD_COMPAT_H */
