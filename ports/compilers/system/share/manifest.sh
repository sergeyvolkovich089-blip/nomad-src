# manifest WORDS-OF-A-COMPILER...: beside the program they linked, its
# manifest: files, up to 1 GiB. One that is there already stays as it is.
manifest() {
    made=a.out link=yes next=
    for word; do
        if [ -n "$next" ]; then
            made=$word next=
            continue
        fi
        case $word in
        -o) next=yes ;;
        -o?*) made=${word#-o} ;;
        -c | -S | -E | -M | -MM | -r | -shared | -fsyntax-only | -v | -V | -qversion | --version | --help | -print-* | -dump*) link= ;;
        esac
    done
    if [ -n "$link" ] && [ -f "$made" ] && [ ! -f "$made.mf" ]; then
        nomad-bundle manifest "$made.mf" "${made##*/}" --grant fs --memory 1024
    fi
}
