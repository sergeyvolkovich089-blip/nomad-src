# Every shell of the Terminal window runs this, then $HOME/session.nsh.
# nsh builtins: path add|try|first|del|set DIR..., env NAME=value, env del NAME.
path set /system/binaries /system/giraffa/bin /system/posix/bin
# The compilers, once the SDK is there (ports/compilers/README.md).
path try ~/sdk/bin
env LANG=C.UTF-8
