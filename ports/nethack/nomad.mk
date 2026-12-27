# NetHack's game half for nomad: the tty port over libposix (the POSIX
# world of nomad-clang). Run in the source tree after the host half:
#   make -f nomad.mk CLANG=... OBJ=dir
CFLAGS = -std=gnu99 -O2 -w -DNOTPARMDECL -DANSI_DEFAULT -DNOMAD \
	-DHACKDIR='"/games/nethack"' -DVAR_PLAYGROUND='"/tmp/nethack"' \
	-DDEFAULT_WINDOW_SYS='"tty"' -Iinclude

GAME = allmain alloc apply artifact attrib ball bones botl cmd dbridge decl detect dig display dlb do \
	do_name do_wear dog dogmove dokick dothrow drawing dungeon eat end engrave exper explode \
	extralev files fountain hack hacklib invent isaac64 light lock mail makemon mapglyph mcastu \
	mhitm mhitu minion mklev mkmap mkmaze mkobj mkroom mon mondata monmove monst mplayer mthrowu \
	muse music o_init objects objnam options pager pickup pline polyself potion pray priest quest \
	questpgr read rect region restore rip rnd role rumors save shk shknam sit sounds sp_lev spell \
	steal steed sys teleport timeout topten track trap u_init uhitm vault version vision vis_tab \
	weapon were wield windows wizard worm worn write zap

SRCS = $(GAME:%=src/%.c) \
	sys/unix/unixmain.c sys/unix/unixunix.c sys/share/pmatchregex.c win/tty/getline.c \
	win/tty/termcap.c win/tty/topl.c win/tty/wintty.c sys/share/ioctl.c sys/share/unixtty.c

OBJS = $(addprefix $(OBJ)/,$(notdir $(SRCS:.c=.o)))
VPATH = src sys/unix sys/share win/tty

$(OBJ)/nethack: $(OBJS)
	$(CLANG) link --posix $(OBJS) -o $@

$(OBJ)/%.o: %.c
	@mkdir -p $(@D)
	$(CLANG) compile --posix $(CFLAGS) $< -o $@
