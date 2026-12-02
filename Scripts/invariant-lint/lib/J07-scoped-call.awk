# Reports every match of `call_re` that is not lexically inside the body of the
# Rust function matching `fn_re` in `subject`. With `lock_re` set, the match
# must also sit inside `fn_re` AFTER `lock_re` was bound to a named local guard
# (`let _guard = ...`) at the same brace depth whose scope has not closed,
# whose binding actually preserves the guard and exits on Err (e.g.
# `match ... { Ok(g) => g, Err(_) => return ... }` or direct
# `?`/`.unwrap()`/`.expect(...)`, never `.ok()`, bare Result, `Ok(_g) => ()`,
# non-exiting `Err` arms, or `.is_ok()`), and is never referenced again before
# the call (forbidding `drop(...)`, moves into aliases, or helper calls).
#
# A declaration (`fn <callee>(`) is not a call. When `match_strings` is non-zero,
# `call_re` is matched against comment-stripped code (for JSON op string literals
# such as `"prepare_full_config_save"`); otherwise it is matched against
# string-blanked code so a mention in a log string never counts.
#
# When no match is inside the permitted scope, prints one line for `subject`
# with `missing`, so the rule cannot pass because the code vanished.
#
# Output: "<file>\t<lineno>\t<code>".

FNR == 1 {
    depth = 0
    fn_arm = 0
    fn_level = 0
    lock_level = 0
    lock_var = ""
    let_var = ""
    let_is_ok = 0
    let_depth = 0
    let_eq = 0
    pre_lock_buf = ""
    pending_lock = 0
    pending_match = 0
    pending_let_else = 0
    pending_buf = ""
    match_started = 0
    match_ended = 0
    match_bad = 0
    match_full = ""
    match_tail = ""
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

# Fills `out_pos`, `out_name`, `out_eq`, and `out_is_ok` with every named
# `let <ident> =` or `let Ok(<ident>) =` binding on `s`.
function let_bindings(s, out_pos, out_name, out_eq, out_is_ok,   n, off, rest, seg, re) {
    re = "(^|[^A-Za-z0-9_])let[ \t]+((Ok[ \t]*[(][ \t]*(mut[ \t]+)?(_[A-Za-z0-9_]+|[A-Za-z][A-Za-z0-9_]*)[ \t]*[)])|((mut[ \t]+)?(_[A-Za-z0-9_]+|[A-Za-z][A-Za-z0-9_]*)([ \t]*:[^=]+)?))[ \t]*="
    n = 0
    off = 0
    rest = s
    while (match(rest, re)) {
        n++
        out_pos[n] = off + RSTART
        out_eq[n] = off + RSTART + RLENGTH - 1
        seg = substr(rest, RSTART, RLENGTH)
        if (seg ~ /(^|[^A-Za-z0-9_])let[ \t]+Ok[ \t]*[(]/) {
            out_is_ok[n] = 1
            sub(/^.*let[ \t]+Ok[ \t]*[(][ \t]*(mut[ \t]+)?/, "", seg)
            sub(/[ \t]*[)][ \t]*=$/, "", seg)
        } else {
            out_is_ok[n] = 0
            sub(/^.*let[ \t]+(mut[ \t]+)?/, "", seg)
            sub(/[ \t]*(:.*)?=$/, "", seg)
        }
        out_name[n] = seg
        off += RSTART + RLENGTH - 1
        rest = substr(rest, RSTART + RLENGTH)
    }
    return n
}

# Returns 1 when a single top-level statement begins with an unconditional
# diverging expression (`return`, `panic!`, or `unreachable!`).
function stmt_diverges(stmt,   t) {
    t = il_trim(stmt)
    return (t ~ /^(return|((std|core)::)?(panic!|unreachable!))([^A-Za-z0-9_]|$)/)
}

# Returns 1 when `block` is a single brace-enclosed `{ ... }` block containing
# an unconditional top-level diverging statement at arm brace depth 0 (never
# nested inside an `if`, `match`, closure, or inner block).
function block_diverges_unconditionally(block,   b, n, i, c, bd, pd, bk, stmt) {
    b = il_trim(block)
    n = length(b)
    if (n < 2 || substr(b, 1, 1) != "{" || substr(b, n, 1) != "}") {
        return 0
    }
    bd = 0
    for (i = 1; i <= n; i++) {
        c = substr(b, i, 1)
        if (c == "{") {
            bd++
        } else if (c == "}") {
            bd--
            if (bd < 0 || (bd == 0 && i < n)) return 0
        }
    }
    if (bd != 0) return 0

    b = substr(b, 2, n - 2)
    n = length(b)
    bd = 0
    pd = 0
    bk = 0
    stmt = ""
    for (i = 1; i <= n; i++) {
        c = substr(b, i, 1)
        if (bd == 0 && pd == 0 && bk == 0) {
            if (c == ";") {
                if (stmt_diverges(stmt)) return 1
                stmt = ""
            } else if (c == "{") {
                bd++
            } else if (c == "(") {
                pd++
            } else if (c == "[") {
                bk++
            } else if (c == "}" || c == ")" || c == "]") {
                return 0
            } else {
                stmt = stmt c
            }
        } else {
            if (c == "{") {
                bd++
            } else if (c == "}") {
                bd--
                if (bd < 0) return 0
                if (bd == 0 && pd == 0 && bk == 0) {
                    if (stmt_diverges(stmt)) return 1
                    stmt = ""
                }
            } else if (c == "(") {
                pd++
            } else if (c == ")") {
                pd--
                if (pd < 0) return 0
            } else if (c == "[") {
                bk++
            } else if (c == "]") {
                bk--
                if (bk < 0) return 0
            }
        }
    }
    if (bd != 0 || pd != 0 || bk != 0) return 0
    if (stmt_diverges(stmt)) return 1
    return 0
}

# Returns 1 when a non-`Ok` match arm RHS unconditionally diverges at depth 0.
function rhs_diverges_unconditionally(rhs,   r) {
    r = il_trim(rhs)
    if (substr(r, 1, 1) == "{") {
        return block_diverges_unconditionally(r)
    }
    return stmt_diverges(r)
}

# Validates one top-level match arm of `match file_lock::acquire(...) { ... }`.
# Every `Ok(...)` arm must bind an identifier without an `if` guard and return
# it unchanged; every non-`Ok` (`Err(...)` / `_`) arm must unconditionally
# diverge at arm top level.
function check_match_arm(arm, counts,   p, lhs, rhs, pat, ident) {
    arm = il_trim(arm)
    if (arm == "") return 1
    p = index(arm, "=>")
    if (p == 0) return 0
    lhs = il_trim(substr(arm, 1, p - 1))
    rhs = il_trim(substr(arm, p + 2))
    if (lhs ~ /^Ok[ \t]*[(]/) {
        if (lhs ~ /[)][ \t]+if([^A-Za-z0-9_]|$)/) return 0
        if (lhs !~ /^Ok[ \t]*[(][^)]*[)]$/) return 0
        pat = lhs
        sub(/^Ok[ \t]*[(][ \t]*/, "", pat)
        sub(/[ \t]*[)]$/, "", pat)
        if (pat !~ /^(mut[ \t]+)?(_[A-Za-z0-9_]+|[A-Za-z][A-Za-z0-9_]*)$/) {
            return 0
        }
        ident = pat
        sub(/^mut[ \t]+/, "", ident)
        if (rhs != ident) return 0
        counts["ok"]++
        return 1
    }
    if (!rhs_diverges_unconditionally(rhs)) {
        return 0
    }
    counts["err"]++
    return 1
}

# Splits a match body (comment-stripped and string-blanked) into top-level arms
# and verifies every `Ok` arm preserves the guard and every `Err`/`_` arm exits.
function match_arms_valid(full_body,   i, n, c, bd, pd, arm, p, rhs_trim, counts) {
    counts["ok"] = 0
    counts["err"] = 0
    bd = 0
    pd = 0
    arm = ""
    n = length(full_body)
    for (i = 1; i <= n; i++) {
        c = substr(full_body, i, 1)
        if (c == "{") {
            bd++
            arm = arm c
        } else if (c == "}") {
            bd--
            arm = arm c
            if (bd == 0 && pd == 0) {
                p = index(arm, "=>")
                if (p > 0) {
                    rhs_trim = il_trim(substr(arm, p + 2))
                    if (substr(rhs_trim, 1, 1) == "{") {
                        if (!check_match_arm(arm, counts)) return 0
                        arm = ""
                    }
                }
            }
        } else if (c == "(") {
            pd++
            arm = arm c
        } else if (c == ")") {
            pd--
            arm = arm c
        } else if (c == "," && bd == 0 && pd == 0) {
            if (!check_match_arm(arm, counts)) return 0
            arm = ""
        } else {
            arm = arm c
        }
    }
    if (il_trim(arm) != "") {
        if (!check_match_arm(arm, counts)) return 0
    }
    return (counts["ok"] > 0 && counts["err"] > 0)
}

# Verifies that a direct `let _g = file_lock::acquire(...)<tail>;` binding
# unwraps the Result so a failed acquisition exits before the critical section
# (only `?`, `.unwrap()`, or `.expect(...)`; never `.ok()`, bare Result, or `.is_ok()`).
function direct_lock_suffix_valid(tail,   t) {
    t = il_trim(tail)
    if (t == "?") return 1
    if (t ~ /^[.]unwrap[ \t]*[(][ \t]*[)]$/) return 1
    if (t ~ /^[.]expect[ \t]*[(][^()]*[)]$/) return 1
    return 0
}

# Verifies `else { ... }` after `let Ok(guard) = file_lock::acquire(...)`:
# the `else` block must unconditionally diverge at top level.
function let_else_suffix_valid(tail,   t) {
    t = il_trim(tail)
    if (t !~ /^else[ \t]*[{]/) return 0
    sub(/^else[ \t]*/, "", t)
    return block_diverges_unconditionally(t)
}

function inside() {
    return (lock_re != "") ? lock_level > 0 : fn_level > 0
}

{
    il_guard_raw($0, FILENAME, FNR)
    code = il_decomment($0)
    blank = il_blank_strings(code)
    haystack = (match_strings + 0) ? code : blank

    fn_pos = (FILENAME == subject && fn_level == 0 && !fn_arm && match(blank, fn_re)) ? RSTART : 0
    lk_pos = 0
    lk_end = 0
    if (lock_re != "" && match(blank, lock_re)) {
        lk_pos = RSTART
        lk_end = RSTART + RLENGTH - 1
    }

    split("", let_pos)
    split("", let_names)
    split("", let_eq_pos)
    split("", let_ok_flags)
    nlet = (lock_re != "") ? let_bindings(blank, let_pos, let_names, let_eq_pos, let_ok_flags) : 0

    split("", calls)
    ncall = positions(haystack, call_re, calls)

    let_eq = 0
    skip_until = 0
    if (pending_lock) {
        if (pending_match && match_started && !match_ended) {
            match_full = match_full " "
        } else if (!pending_match) {
            pending_buf = pending_buf " "
        }
    } else if (let_var != "" && depth == let_depth) {
        pre_lock_buf = pre_lock_buf " "
    }

    k = 1
    l = 1
    n = length(blank)
    for (i = 1; i <= n; i++) {
        if (i == fn_pos) fn_arm = 1
        while (l <= nlet && let_pos[l] == i) {
            if (fn_level > 0 && !pending_lock) {
                let_var = let_names[l]
                let_is_ok = let_ok_flags[l]
                let_depth = depth
                let_eq = let_eq_pos[l]
                pre_lock_buf = ""
            }
            l++
        }
        if (i == lk_pos && fn_level > 0 && lock_level == 0 && !pending_lock && let_var != "" && depth == let_depth) {
            pre_trim = il_trim(pre_lock_buf)
            if (!let_is_ok && pre_trim == "match") {
                pending_lock = 1
                pending_match = 1
                pending_let_else = 0
                match_started = 0
                match_ended = 0
                match_bad = 0
                match_full = ""
                match_tail = ""
                skip_until = lk_end
            } else if (let_is_ok && pre_trim == "") {
                pending_lock = 1
                pending_match = 0
                pending_let_else = 1
                pending_buf = ""
                skip_until = lk_end
            } else if (!let_is_ok && pre_trim == "") {
                pending_lock = 1
                pending_match = 0
                pending_let_else = 0
                pending_buf = ""
                skip_until = lk_end
            }
        }
        c = substr(blank, i, 1)
        if (lock_level > 0 && lock_var != "") {
            lv_len = length(lock_var)
            if (substr(blank, i, lv_len) == lock_var &&
                (i == 1 || substr(blank, i - 1, 1) !~ /[A-Za-z0-9_]/) &&
                (i + lv_len > n || substr(blank, i + lv_len, 1) !~ /[A-Za-z0-9_]/)) {
                lock_level = 0
                lock_var = ""
            }
        }
        while (k <= ncall && calls[k] == i) {
            if ((match_strings + 0) || substr(blank, 1, i - 1) !~ /fn[ \t]+$/) {
                if (inside()) {
                    found++
                } else {
                    printf("%s\t%d\t%s\n", FILENAME, FNR, il_trim(code))
                }
            }
            k++
        }
        if (pending_lock && i > skip_until) {
            if (pending_match) {
                if (!match_started) {
                    if (c == "{") {
                        match_started = 1
                    } else if (c !~ /[ \t]/) {
                        match_bad = 1
                    }
                } else if (!match_ended) {
                    if (depth == let_depth + 1 && c == "}") {
                        match_ended = 1
                    } else {
                        match_full = match_full c
                    }
                } else if (depth == let_depth && c != ";") {
                    match_tail = match_tail c
                }
            } else if (!(depth == let_depth && c == ";")) {
                pending_buf = pending_buf c
            }
        } else if (!pending_lock && let_var != "" && depth == let_depth && i > let_eq) {
            if (c != ";" && c != "{" && c != "}") {
                pre_lock_buf = pre_lock_buf c
            }
        }
        if (c == "{") {
            depth++
            if (fn_arm) {
                fn_arm = 0
                fn_level = depth
            }
        } else if (c == "}") {
            if (lock_level > 0 && depth == lock_level) {
                lock_level = 0
                lock_var = ""
            }
            if (let_var != "" && depth == let_depth) {
                let_var = ""
                let_is_ok = 0
                pending_lock = 0
                pending_let_else = 0
                pre_lock_buf = ""
            }
            if (depth == fn_level) {
                fn_level = 0
                lock_level = 0
                lock_var = ""
                let_var = ""
                let_is_ok = 0
                pending_lock = 0
                pending_let_else = 0
                pre_lock_buf = ""
            }
            depth--
        } else if (c == ";") {
            if (pending_lock && depth == let_depth) {
                if (pending_match) {
                    if (!match_bad && match_started && match_ended && il_trim(match_tail) == "" && match_arms_valid(match_full)) {
                        lock_level = let_depth
                        lock_var = let_var
                    }
                } else if (pending_let_else) {
                    if (let_else_suffix_valid(pending_buf)) {
                        lock_level = let_depth
                        lock_var = let_var
                    }
                } else if (direct_lock_suffix_valid(pending_buf)) {
                    lock_level = let_depth
                    lock_var = let_var
                }
                pending_lock = 0
                pending_let_else = 0
                let_var = ""
                let_is_ok = 0
                pre_lock_buf = ""
            } else if (!pending_lock && let_var != "" && depth == let_depth) {
                let_var = ""
                let_is_ok = 0
                pre_lock_buf = ""
            }
        }
    }
}

END {
    if (found == 0) printf("%s\t1\t%s\n", subject, missing)
}
