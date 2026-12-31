/* The ACPI namespace walked into the platform device table. */
#ifndef NOMAD_ACPI_DISCOVER_H
#define NOMAD_ACPI_DISCOVER_H

#include "plat_table.h"

#include <uacpi/status.h>

/* Appends every present device that has a _HID and fixed resources in its
 * _CRS. A device whose AML fails, or that does not fit whole, is left out.
 * Call after uacpi_namespace_initialize. */
uacpi_status acpi_discover(struct pltb_table *out);

#endif
