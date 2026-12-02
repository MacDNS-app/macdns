# Verifies the `"engine_abort_restore"` arm extracted from `agent_ffi.rs` by
# lib/region.awk ("<lineno>\t<code>"):
#   - must invoke `.abort_restore(` outside string literals
#   - must never mutate or reference `is_restoring_services` inline
#
# Output: "<file>\t<line>\t<message>" per violation.

BEGIN {
    first_line = 0
    has_abort = 0
}

{
    _tab = index($0, "\t")
    _line = substr($0, 1, _tab - 1) + 0
    _code = il_blank_strings(substr($0, _tab + 1))
    if (first_line == 0) first_line = _line
    if (_code ~ /[.]abort_restore[ \t]*[(]/) has_abort = 1
    if (_code ~ /(^|[^A-Za-z0-9_])is_restoring_services([^A-Za-z0-9_]|$)/) {
        printf("%s\t%d\tengine_abort_restore touches is_restoring_services inline instead of delegating to .abort_restore()\n",
            subject, _line)
    }
}

END {
    if (first_line > 0 && !has_abort) {
        printf("%s\t%d\tengine_abort_restore arm no longer calls .abort_restore()\n",
            subject, first_line)
    }
}
