# Finds the Swift bindings of one (producer, free) pair and rejects incomplete or
# unsupported ones rather than silently skipping them. The only supported shape
# is the CoreJSONExport helper, whose own release is J21-ffi-helper.awk's job:
# `CoreJSONExport(call: core.sym("producer"), release: core.sym("free"))`, with
# each argument on one line.
#
# A property binding (`property = sym("symbol")`, `self.property = ...`,
# `let property[: Type] = sym("symbol")`) of the producer or the free function
# is reported as `producer` or `free`, so the rule can reject it. Any other
# `sym("producer")` or `sym("free")`, and any `sym(` whose argument is not a
# string literal on the same line, is an error.
# Output: <file> <line> <producer|free|helper|error> <property, producer or
# diagnostic>, tab-separated.

BEGIN {
    binding_re = "(^|[^A-Za-z0-9_.])((let|var)[ \t]+[A-Za-z_][A-Za-z0-9_]*([ \t]*:[ \t]*[^=;,{}]+)?|(self[.])?[A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*sym([ \t]*[(]|[ \t]*$)"
    sym_re = "(^|[^A-Za-z0-9_])sym[ \t]*[(]"
    export_re = "(^|[^A-Za-z0-9_.])CoreJSONExport[ \t]*(<[^<>()]*>)?[ \t]*[(]"
    receiver = "[A-Za-z_][A-Za-z0-9_]*[ \t]*[.][ \t]*$"
}

function export_begin() {
    cdepth = 1
    c_file = FILENAME
    c_line = FNR
    c_call = ""
    c_release = ""
}

function export_end() {
    cdepth = 0
    if (c_call != producer) return
    if (c_release == freefn) {
        printf("%s\t%d\thelper\t%s\n", c_file, c_line, producer)
    } else if (c_release == "") {
        printf("%s\t%d\terror\tCoreJSONExport binds %s without release: sym(\"%s\")\n", c_file, c_line, producer, freefn)
    } else {
        printf("%s\t%d\terror\tCoreJSONExport releases %s through %s instead of %s\n",
            c_file, c_line, producer, c_release, freefn)
    }
}

# Advances the open construction's paren depth over counted[from, to).
function export_advance(counted, from, to) {
    if (cdepth <= 0 || to <= from) return
    cdepth += il_delta(substr(counted, from, to - from), "(", ")")
    if (cdepth <= 0) export_end()
}

function sym_occurrence(code, counted, pos, len,   prefix, tail, symbol) {
    prefix = substr(counted, 1, pos - 1)
    if (prefix ~ /=[ \t]*$/) return
    tail = substr(code, pos + len)
    if (!match(tail, /^[ \t]*"[A-Za-z_][A-Za-z0-9_]*"[ \t]*[)]/)) {
        printf("%s\t%d\terror\tunsupported sym binding: expected sym(\"symbol\") with the literal on the same line\n",
            FILENAME, FNR)
        return
    }
    symbol = substr(tail, RSTART, RLENGTH)
    sub(/^[ \t]*"/, "", symbol)
    sub(/".*$/, "", symbol)
    if (cdepth > 0 && prefix ~ ("(^|[^A-Za-z0-9_])call[ \t]*:[ \t]*" receiver)) {
        c_call = symbol
    } else if (cdepth > 0 && prefix ~ ("(^|[^A-Za-z0-9_])release[ \t]*:[ \t]*" receiver)) {
        c_release = symbol
    } else if (symbol == producer || symbol == freefn) {
        printf("%s\t%d\terror\tunsupported sym binding for %s: bind it through CoreJSONExport(call: core.sym(\"producer\"), release: core.sym(\"free\"))\n",
            FILENAME, FNR, symbol)
    }
}

# Walks one line in order, so a construction opened or closed mid-line scopes
# exactly the sym() calls inside its parentheses.
function scan_helper(code, counted,   i, rest, s_at, s_len, e_at, e_len, at) {
    i = 1
    while (1) {
        rest = substr(counted, i)
        s_at = 0
        e_at = 0
        if (match(rest, sym_re)) {
            s_at = (substr(rest, RSTART, 3) == "sym") ? RSTART : RSTART + 1
            s_len = RLENGTH - (s_at - RSTART)
        }
        if (cdepth <= 0 && match(rest, export_re)) {
            e_at = RSTART
            e_len = RLENGTH
        }
        if (s_at == 0 && e_at == 0) break
        if (e_at > 0 && (s_at == 0 || e_at < s_at)) {
            at = i + e_at - 1
            export_begin()
            i = at + e_len
            continue
        }
        at = i + s_at - 1
        export_advance(counted, i, at)
        sym_occurrence(code, counted, at, s_len)
        export_advance(counted, at, at + s_len)
        i = at + s_len
    }
    export_advance(counted, i, length(counted) + 1)
}

FNR == 1 && cdepth > 0 {
    printf("%s\t%d\terror\tunterminated CoreJSONExport construction\n", c_file, c_line)
    cdepth = 0
}

{
    il_guard_raw($0, FILENAME, FNR)
    code = il_decomment($0)
    counted = il_blank_strings(code)
    scan_helper(code, counted)
    while (match(counted, binding_re)) {
        end = RSTART + RLENGTH
        name = substr(counted, RSTART, RLENGTH)
        sub(/^[^A-Za-z0-9_]*/, "", name)
        sub(/^(let|var)[ \t]+/, "", name)
        sub(/^self[.]/, "", name)
        sub(/[ \t]*[:=].*$/, "", name)
        tail = substr(code, end)
        if (substr(counted, end - 1, 1) == "(" && match(tail, /^[ \t]*"[A-Za-z_][A-Za-z0-9_]*"[ \t]*[)]/)) {
            symbol = substr(tail, RSTART, RLENGTH)
            sub(/^[ \t]*"/, "", symbol)
            sub(/".*$/, "", symbol)
            key = FILENAME SUBSEP name
            if (key in symbols && symbols[key] != symbol) ambiguous[key] = 1
            symbols[key] = symbol
            if (symbol == producer || symbol == freefn) {
                files[key] = FILENAME
                lines[key] = FNR
                names[key] = name
                kinds[key] = (symbol == producer ? "producer" : "free")
            }
        } else {
            printf("%s\t%d\terror\tunsupported sym binding for %s: expected property = sym(\"symbol\") on one line\n",
                FILENAME, FNR, name)
        }
        code = substr(code, end)
        counted = substr(counted, end)
    }
}

END {
    if (cdepth > 0) {
        printf("%s\t%d\terror\tunterminated CoreJSONExport construction\n", c_file, c_line)
    }
    for (key in kinds) {
        if (ambiguous[key]) {
            printf("%s\t%d\terror\tunsupported ambiguous sym binding for %s\n",
                files[key], lines[key], names[key])
        } else {
            printf("%s\t%d\t%s\t%s\n", files[key], lines[key], kinds[key], names[key])
        }
    }
}
