# dlmalloc 0.2.14

The allocator core comes from the dlmalloc-rs crate bundled with the Rust
toolchain. The MIT and Apache 2.0 license files accompany the source.

This copy builds the custom allocator interface for Nomad. Local changes
disable the platform and global allocator modules and expose usable size and
the trim threshold to libposix. The libposix adapter maps segments through
the userspace memory APIs.
