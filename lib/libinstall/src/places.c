/* Where a system can go, from the file server's list of disks. */
#include <nomad/install.h>
#include <stdio.h>
#include <string.h>

/* GUIDs as they lie on a disk. */
static const uint8_t type_efi[16] = {0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11,
                                     0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b};
static const uint8_t type_nomad[16] = {0xa4, 0xae, 0xc5, 0xe6, 0x10, 0x51, 0xfa, 0x45,
                                       0x82, 0xe7, 0x1b, 0x72, 0x9b, 0xd0, 0xa6, 0xfb};
static const uint8_t type_microsoft_reserved[16] = {0x16, 0xe3, 0xc9, 0xe3, 0x5c, 0x0b, 0xb8, 0x4d,
                                                    0x81, 0x7d, 0xf9, 0x2d, 0xf0, 0x02, 0x15, 0xae};
static const uint8_t type_microsoft_recovery[16] = {0xa4, 0xbb, 0x94, 0xde, 0xd1, 0x06, 0x40, 0x4d,
                                                    0xa1, 0x6a, 0xbf, 0xd5, 0x01, 0x79, 0xd6, 0xac};

static bool is(const struct nm_fs_disk_row *row, const uint8_t type[16]) {
    return row->kind == NM_FS_DISK_PART && memcmp(row->type_guid, type, 16) == 0;
}

bool nm_install_loaders(const struct nm_fs_disk_row *row) {
    return is(row, type_efi);
}

static bool named(const struct nm_fs_disk_row *row, const char *name) {
    return strncmp((const char *)row->name, name, sizeof row->name) == 0;
}

static struct nm_fs_replaced_part replaced(const struct nm_fs_disk_row *row) {
    struct nm_fs_replaced_part part = {.start = row->start, .bytes = row->bytes};
    memcpy(part.guid, row->guid, sizeof part.guid);
    return part;
}

/* Our boot partition is right before our root volume; one of the two may
 * stand alone after somebody's tidying. */
static bool our_boot(const struct nm_fs_disk_row *row) {
    return is(row, type_efi) && named(row, "Nomad boot");
}

unsigned nm_install_places(const struct nm_fs_disk_row *rows, unsigned count, uint64_t least,
                           struct nm_install_place *out, unsigned max) {
    unsigned n = 0;
    for (unsigned disk = 0; disk < count; disk++) {
        const struct nm_fs_disk_row *head = &rows[disk];
        if (head->kind != NM_FS_DISK_WHOLE || head->flags & (NM_FS_DISK_READ_ONLY | NM_FS_DISK_IN_USE))
            continue;
        unsigned end = disk + 1;
        while (end < count && rows[end].kind != NM_FS_DISK_WHOLE)
            end++;
        for (enum nm_place_kind kind = NM_PLACE_NOMAD; kind <= NM_PLACE_WHOLE; kind++) {
            if (kind == NM_PLACE_WHOLE) {
                if (head->bytes >= least && n < max)
                    out[n++] = (struct nm_install_place){.kind = kind, .disk = disk, .end = end, .row = disk, .bytes = head->bytes};
                continue;
            }
            for (unsigned i = disk + 1; i < end && head->flags & NM_FS_DISK_DIVIDES; i++) {
                const struct nm_fs_disk_row *row = &rows[i];
                struct nm_install_place place = {
                    .kind = kind, .disk = disk, .end = end, .row = i, .start = row->start, .bytes = row->bytes};
                bool pair = our_boot(row) && i + 1 < end && is(&rows[i + 1], type_nomad) &&
                            rows[i + 1].start == row->start + row->bytes;
                bool second = i > disk + 1 && our_boot(&rows[i - 1]) && is(row, type_nomad) &&
                              row->start == rows[i - 1].start + rows[i - 1].bytes;
                switch (kind) {
                case NM_PLACE_NOMAD:
                    if (!pair)
                        continue;
                    place.bytes += rows[i + 1].bytes;
                    place.count = 2;
                    place.replaced[0] = replaced(row);
                    place.replaced[1] = replaced(&rows[i + 1]);
                    break;
                case NM_PLACE_FREE:
                    if (row->kind != NM_FS_DISK_FREE)
                        continue;
                    break;
                default:
                    /* Others' loaders and recovery are not offered: who
                     * wants them gone takes the whole disk. */
                    if (row->kind != NM_FS_DISK_PART || pair || second || is(row, type_efi) ||
                        is(row, type_microsoft_reserved) || is(row, type_microsoft_recovery))
                        continue;
                    place.count = 1;
                    place.replaced[0] = replaced(row);
                }
                if (place.bytes >= least && n < max)
                    out[n++] = place;
            }
        }
    }
    return n;
}

const char *nm_install_content(const struct nm_fs_disk_row *row) {
    if (is(row, type_microsoft_reserved))
        return "Windows, reserved";
    if (is(row, type_microsoft_recovery))
        return "Windows recovery";
    if (is(row, type_nomad))
        return "Nomad";
    if (our_boot(row)) /* not the one other systems start from */
        return "Nomad, loader";
    switch (row->content) {
    case NM_FS_FORMAT_HLFS: return "Nomad (HLFS)";
    case NM_FS_FORMAT_FAT: return is(row, type_efi) ? "loaders (EFI)" : "FAT";
    case NM_FS_FORMAT_EXFAT: return "exFAT";
    case NM_FS_CONTENT_NTFS: return "Windows (NTFS)";
    case NM_FS_CONTENT_BITLOCKER: return "Windows, encrypted (BitLocker)";
    case NM_FS_CONTENT_EXT: return "Linux (ext)";
    case NM_FS_CONTENT_BTRFS: return "Linux (btrfs)";
    case NM_FS_CONTENT_XFS: return "Linux (XFS)";
    case NM_FS_CONTENT_LUKS: return "Linux, encrypted (LUKS)";
    case NM_FS_CONTENT_LVM: return "Linux (LVM)";
    case NM_FS_CONTENT_SWAP: return "Linux swap";
    default: return is(row, type_efi) ? "loaders (EFI)" : "unknown data";
    }
}

void nm_install_size(char *out, size_t cap, uint64_t bytes) {
    static const char units[][3] = {"MB", "GB", "TB", "PB"};
    unsigned unit = 0;
    uint64_t scale = 1000000;
    while (unit + 1 < sizeof units / sizeof *units && bytes >= scale * 1000) {
        scale *= 1000;
        unit++;
    }
    uint64_t tenths = bytes / (scale / 10);
    if (unit > 0 && tenths < 100)
        snprintf(out, cap, "%llu.%llu %s", (unsigned long long)(tenths / 10), (unsigned long long)(tenths % 10), units[unit]);
    else
        snprintf(out, cap, "%llu %s", (unsigned long long)((tenths + 5) / 10), units[unit]);
}

const char *nm_install_why(uint64_t status) {
    switch (status) {
    case NM_FS_E_NOT_FOUND: return "it is not there any more (has the disk changed?)";
    case NM_FS_E_BUSY: return "the disk is in use: close what has its files open";
    case NM_FS_E_READ_ONLY: return "the disk cannot be written, or this system runs from it";
    case NM_FS_E_PERM: return "not permitted";
    case NM_FS_E_NOSPC: return "too little space";
    case NM_FS_E_UNSUPPORTED: return "the installer's files are damaged, or the disk's table is";
    case NM_FS_E_IO: return "the disk failed";
    default: return "the file server refused";
    }
}
