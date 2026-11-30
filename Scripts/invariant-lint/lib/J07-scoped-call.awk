# Reports every call matching `call_re` that is not lexically inside the body
# of the function matching `fn_re`. With `lock_re` set, the call must also sit
# inside the closure that a `lock_re` call opens within that body, so a lock
# taken elsewhere in the file, or one that closes before the call, never counts.
#
# A declaration (`func <callee>(`) is not a call. When no call is inside, prints
# one line for `subject` with `missing`, so the rule cannot pass because the
# call vanished.
#
# Output: "<file>\t<lineno>\t<code>".

FNR == 1 {
    depth = 0
    fn_arm = 0
    fn_level = 0
    lk_arm = 0
    lk_level = 0
}

# Fills `out` with the start of every match of `re` in `s`, in order.
function positions(s, re, out,   n, off, rest) {
    n = 0
    off = 0
    rest = s
    while (match(rest, re)) {
        out[++n] = off + RSTART
        off += RSTART + RLENGTH - 1
        rest = substr(rest, RSTART + RLENGTH)
    }
    return n
}

function inside() {
    return (lock_re != "") ? lk_level > 0 : fn_level > 0
}

{
    il_guard_raw($0, FILENAME, FNR)
    code = il_decomment($0)
    blank = il_blank_strings(code)

    fn_pos = (fn_level == 0 && !fn_arm && match(blank, fn_re)) ? RSTART : 0
    lk_pos = (lock_re != "" && match(blank, lock_re)) ? RSTART : 0
    split("", calls)
    ncall = positions(blank, call_re, calls)

    k = 1
    n = length(blank)
    for (i = 1; i <= n; i++) {
        if (i == fn_pos) fn_arm = 1
        if (i == lk_pos && fn_level > 0 && lk_level == 0) lk_arm = 1
        while (k <= ncall && calls[k] == i) {
            if (substr(blank, 1, i - 1) !~ /func[ ]+$/) {
                if (inside()) {
                    found++
                } else {
                    printf("%s\t%d\t%s\n", FILENAME, FNR, il_trim(code))
                }
            }
            k++
        }
        c = substr(blank, i, 1)
        if (c == "{") {
            depth++
            if (fn_arm) {
                fn_arm = 0
                fn_level = depth
            } else if (lk_arm) {
                lk_arm = 0
                lk_level = depth
            }
        } else if (c == "}") {
            if (depth == lk_level) lk_level = 0
            if (depth == fn_level) {
                fn_level = 0
                lk_arm = 0
                lk_level = 0
            }
            depth--
        }
    }
}

END {
    if (found == 0) printf("%s\t1\t%s\n", subject, missing)
}
