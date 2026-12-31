//===-- Map of error numbers to strings for Nomad ---------------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// The codes of libc/nomad/include/llvm-libc-macros/generic-error-number-macros.h.
//
//===----------------------------------------------------------------------===//

#ifndef LLVM_LIBC_SRC___SUPPORT_STRINGUTIL_TABLES_NOMAD_PLATFORM_ERRORS_H
#define LLVM_LIBC_SRC___SUPPORT_STRINGUTIL_TABLES_NOMAD_PLATFORM_ERRORS_H

#include "hdr/errno_macros.h"
#include "src/__support/StringUtil/message_mapper.h"
#include "src/__support/macros/config.h"
#include "stdc_errors.h"

namespace LIBC_NAMESPACE_DECL {

LIBC_INLINE_VAR constexpr MsgTable<37> NOMAD_ERRORS = {
    MsgMapping(EPERM, "Operation not permitted"),
    MsgMapping(ENOENT, "No such file or directory"),
    MsgMapping(ESRCH, "No such process"),
    MsgMapping(EINTR, "Interrupted system call"),
    MsgMapping(EIO, "Input/output error"),
    MsgMapping(ENXIO, "No such device or address"),
    MsgMapping(E2BIG, "Argument list too long"),
    MsgMapping(ENOEXEC, "Exec format error"),
    MsgMapping(EBADF, "Bad file descriptor"),
    MsgMapping(ECHILD, "No child processes"),
    MsgMapping(EAGAIN, "Resource temporarily unavailable"),
    MsgMapping(ENOMEM, "Cannot allocate memory"),
    MsgMapping(EACCES, "Permission denied"),
    MsgMapping(EFAULT, "Bad address"),
    MsgMapping(ENOTBLK, "Block device required"),
    MsgMapping(EBUSY, "Device or resource busy"),
    MsgMapping(EEXIST, "File exists"),
    MsgMapping(EXDEV, "Invalid cross-device link"),
    MsgMapping(ENODEV, "No such device"),
    MsgMapping(ENOTDIR, "Not a directory"),
    MsgMapping(EISDIR, "Is a directory"),
    MsgMapping(EINVAL, "Invalid argument"),
    MsgMapping(ENFILE, "Too many open files in system"),
    MsgMapping(EMFILE, "Too many open files"),
    MsgMapping(ENOTTY, "Inappropriate ioctl for device"),
    MsgMapping(ETXTBSY, "Text file busy"),
    MsgMapping(EFBIG, "File too large"),
    MsgMapping(ENOSPC, "No space left on device"),
    MsgMapping(ESPIPE, "Illegal seek"),
    MsgMapping(EROFS, "Read-only file system"),
    MsgMapping(EMLINK, "Too many links"),
    MsgMapping(EPIPE, "Broken pipe"),
    MsgMapping(ENAMETOOLONG, "File name too long"),
    MsgMapping(ENOSYS, "Function not implemented"),
    MsgMapping(ENOTEMPTY, "Directory not empty"),
    MsgMapping(ELOOP, "Too many levels of symbolic links"),
    MsgMapping(ENOTSUP, "Operation not supported"),
};

LIBC_INLINE_VAR constexpr MsgTable<37> NOMAD_ERRNO_NAMES = {
    MsgMapping(EPERM, "EPERM"),
    MsgMapping(ENOENT, "ENOENT"),
    MsgMapping(ESRCH, "ESRCH"),
    MsgMapping(EINTR, "EINTR"),
    MsgMapping(EIO, "EIO"),
    MsgMapping(ENXIO, "ENXIO"),
    MsgMapping(E2BIG, "E2BIG"),
    MsgMapping(ENOEXEC, "ENOEXEC"),
    MsgMapping(EBADF, "EBADF"),
    MsgMapping(ECHILD, "ECHILD"),
    MsgMapping(EAGAIN, "EAGAIN"),
    MsgMapping(ENOMEM, "ENOMEM"),
    MsgMapping(EACCES, "EACCES"),
    MsgMapping(EFAULT, "EFAULT"),
    MsgMapping(ENOTBLK, "ENOTBLK"),
    MsgMapping(EBUSY, "EBUSY"),
    MsgMapping(EEXIST, "EEXIST"),
    MsgMapping(EXDEV, "EXDEV"),
    MsgMapping(ENODEV, "ENODEV"),
    MsgMapping(ENOTDIR, "ENOTDIR"),
    MsgMapping(EISDIR, "EISDIR"),
    MsgMapping(EINVAL, "EINVAL"),
    MsgMapping(ENFILE, "ENFILE"),
    MsgMapping(EMFILE, "EMFILE"),
    MsgMapping(ENOTTY, "ENOTTY"),
    MsgMapping(ETXTBSY, "ETXTBSY"),
    MsgMapping(EFBIG, "EFBIG"),
    MsgMapping(ENOSPC, "ENOSPC"),
    MsgMapping(ESPIPE, "ESPIPE"),
    MsgMapping(EROFS, "EROFS"),
    MsgMapping(EMLINK, "EMLINK"),
    MsgMapping(EPIPE, "EPIPE"),
    MsgMapping(ENAMETOOLONG, "ENAMETOOLONG"),
    MsgMapping(ENOSYS, "ENOSYS"),
    MsgMapping(ENOTEMPTY, "ENOTEMPTY"),
    MsgMapping(ELOOP, "ELOOP"),
    MsgMapping(ENOTSUP, "ENOTSUP"),
};

LIBC_INLINE_VAR constexpr auto PLATFORM_ERRORS = STDC_ERRORS + NOMAD_ERRORS;

LIBC_INLINE_VAR constexpr auto PLATFORM_ERRNO_NAMES =
    STDC_ERRNO_NAMES + NOMAD_ERRNO_NAMES;

} // namespace LIBC_NAMESPACE_DECL

#endif // LLVM_LIBC_SRC___SUPPORT_STRINGUTIL_TABLES_NOMAD_PLATFORM_ERRORS_H
