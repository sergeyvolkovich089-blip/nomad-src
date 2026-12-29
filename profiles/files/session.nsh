# Every session runs this at login, then /home/<user>/session.nsh.
# nsh builtins: path add|try|first|del|set DIR..., env NAME=value, env del NAME.
path set /system/binaries
path try /games/nethack /apps/lynx /apps/jove /system/posix/bin
env LANG=C.UTF-8
