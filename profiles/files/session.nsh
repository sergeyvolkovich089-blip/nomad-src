# Every session runs this at login, then /home/<user>/session.nsh.
# nsh builtins: path add|first|del|set DIR..., env NAME=value, env del NAME.
path set /system/binaries /games/nethack /apps/lynx /apps/jove
env LANG=C.UTF-8
