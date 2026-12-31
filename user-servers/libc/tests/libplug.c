/* The dlopen smoke's plugin: a constructor, and a call back into the
 * host executable (exported there by --export-dynamic). */
extern int dl_host_bump(int value);

static int ready;

/* A call into the host: the compiler cannot fold the constructor away. */
__attribute__((constructor)) static void plug_init(void) {
    ready = dl_host_bump(38);
}

/* A block in every thread that comes here: the plugin was opened after
 * the program's threads were laid out. */
static _Thread_local int visits = 40;
static _Thread_local int untouched;

int plug_visit(void) {
    return ++visits + untouched;
}

int plug_answer(void) {
    return dl_host_bump(ready);
}
