# Enforces J17 on the Rust agent lifecycle module (lifecycle.rs):
#   1. `struct LifecycleState` declares `is_starting_services`,
#      `is_stopping_services`, and `is_restoring_services`.
#   2. `impl Drop for LifecycleTransitionGuard` resets all three to `false`
#      and calls `notify_all()`.
#   3. Every function assigning any of the three flags to `true` binds a
#      function-scoped `LifecycleTransitionGuard::new(..., LifecycleFlag::<V>)`
#      to a named local variable (not `let _ =` and not inside an inner block).
#   4. Any function calling `.disarm()` on a guard is tracked: `Starting` and
#      `Stopping` guards may never be disarmed, and whenever a `Restoring` guard
#      is disarmed, both `finish_restore_after_license_check` and `abort_restore`
#      must exist and bind a function-scoped named
#      `LifecycleTransitionGuard::new(..., LifecycleFlag::Restoring)` without
#      disarming it. Any `abort_restore*` function must also bind a
#      function-scoped named `LifecycleFlag::Restoring` guard without disarming.
#
# Output (tab separated, for report_stream):
#   <file>\t<lineno>\t<message>
# plus a "<assignments> <pairs>" summary written to `stats_out`, so the rule
# cannot pass vacuously if the Rust transition assignments vanish.

BEGIN {
    nflags = 3
    flag[1] = "is_starting_services"
    variant[1] = "Starting"
    flag[2] = "is_stopping_services"
    variant[2] = "Stopping"
    flag[3] = "is_restoring_services"
    variant[3] = "Restoring"

    for (i = 1; i <= nflags; i++) {
        decl_re[i] = "(^|[^A-Za-z0-9_])" flag[i] "[ \t]*:[ \t]*bool([^A-Za-z0-9_]|$)"
        assign_re[i] = "(^|[^A-Za-z0-9_])" flag[i] "[ \t]*=[ \t]*true([^A-Za-z0-9_]|$)"
        clear_re[i] = "(^|[^A-Za-z0-9_])" flag[i] "[ \t]*=[ \t]*false([^A-Za-z0-9_]|$)"
        variant_re[i] = "LifecycleFlag::" variant[i] "([^A-Za-z0-9_]|$)"
        state_has[i] = 0
        drop_resets[i] = 0
        drop_arm_count[i] = 0
        drop_arm_conflict[i] = 0
    }
    drop_has_guard = 0

    state_found = 0
    state_arm = 0
    state_level = 0

    drop_found = 0
    drop_arm = 0
    drop_level = 0
    drop_notifies = 0
    drop_body = ""

    depth = 0
    top = 0
    fn_pending = 0
    fn_pending_age = 0
    fn_pending_name = ""
    fn_pending_line = 0
    guard_open = 0
    guard_parens = 0
    guard_frame = 0
    let_pending = 0
    let_depth = 0

    restoring_disarmed = 0
    restoring_disarm_line = 0
    finish_restore_seen = 0
    finish_restore_line = 0
    finish_restore_has_guard = 0
    finish_restore_disarmed = 0
    abort_restore_seen = 0

    assignments = 0
    pairs = 0

    FN_RE = "(^|[^A-Za-z0-9_])fn[ \t]+[A-Za-z_][A-Za-z0-9_]*"
    TYPE_RE = "(^|[^A-Za-z0-9_])(struct|enum|trait|impl)[ \t]+"
    NAMED_LET_RE = "(^|[^A-Za-z0-9_])let[ \t]+(mut[ \t]+)?(_[A-Za-z0-9_]+|[A-Za-z][A-Za-z0-9_]*)[ \t]*(:[^=]+)?="
    GUARD_NEW_RE = "LifecycleTransitionGuard::new[ \t]*[(]"
}

# Returns the top-level text of a match arm RHS: if `rhs` is a single `{ ... }`
# block, strips its outer braces and drops any nested `{ ... }` blocks so a
# conditional reset (`if cond { state.flag = false; }`) cannot pass.
function drop_arm_top_text(rhs,   r, n, i, c, bd, out) {
    r = il_trim(rhs)
    n = length(r)
    if (n >= 2 && substr(r, 1, 1) == "{" && substr(r, n, 1) == "}") {
        if (il_brace_end(r, 1, 0) != n) return ""
        r = substr(r, 2, n - 2)
        n = length(r)
        bd = 0
        out = ""
        for (i = 1; i <= n; i++) {
            c = substr(r, i, 1)
            if (c == "{") {
                bd++
                out = out " "
            } else if (c == "}") {
                bd--
                if (bd < 0) return ""
                out = out " "
            } else if (bd == 0) {
                out = out c
            }
        }
        return (bd == 0) ? out : ""
    }
    if (r ~ /^if([^A-Za-z0-9_]|$)/) return ""
    return r
}

# Validates one top-level arm of `match self.flag { ... }` inside `Drop`:
# rejects any match guard (`if` before `=>`), tracks how many arms cover each
# variant, and requires each `LifecycleFlag::<V>` arm to reset only its own
# flag to `false` at top level.
function check_drop_arm(arm,   p, lhs, rhs, top_rhs, k, j) {
    arm = il_trim(arm)
    if (arm == "") return
    p = index(arm, "=>")
    if (p == 0) return
    lhs = il_trim(substr(arm, 1, p - 1))
    rhs = il_trim(substr(arm, p + 2))
    if (lhs ~ /(^|[^A-Za-z0-9_])if([^A-Za-z0-9_]|$)/) {
        drop_has_guard = 1
        return
    }
    k = 0
    for (j = 1; j <= nflags; j++) {
        if (lhs == "LifecycleFlag::" variant[j]) {
            k = j
            break
        }
    }
    if (k == 0) {
        for (j = 1; j <= nflags; j++) {
            if (lhs ~ variant_re[j]) drop_arm_count[j]++
        }
        return
    }
    drop_arm_count[k]++
    for (j = 1; j <= nflags; j++) {
        if (j != k && (rhs ~ clear_re[j] || rhs ~ assign_re[j])) {
            drop_arm_conflict[k] = 1
            return
        }
        if (j == k && rhs ~ assign_re[j]) {
            drop_arm_conflict[k] = 1
            return
        }
    }
    top_rhs = drop_arm_top_text(rhs)
    if (top_rhs ~ clear_re[k]) {
        drop_resets[k] = 1
    }
}

# Extracts `match self.flag { ... }` from `impl Drop for LifecycleTransitionGuard`
# and checks every top-level arm.
function check_drop_match(body,   open_pos, close_pos, inner, i, n, c, bd, pd, arm, p, rhs_trim) {
    if (!match(body, /(^|[^A-Za-z0-9_])match[ \t]+self[.]flag[ \t]*[{]/)) {
        return 0
    }
    open_pos = RSTART + RLENGTH - 1
    close_pos = il_brace_end(body, open_pos, 0)
    if (close_pos == 0) return 0
    inner = substr(body, open_pos + 1, close_pos - open_pos - 1)
    bd = 0
    pd = 0
    arm = ""
    n = length(inner)
    for (i = 1; i <= n; i++) {
        c = substr(inner, i, 1)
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
                        check_drop_arm(arm)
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
            check_drop_arm(arm)
            arm = ""
        } else {
            arm = arm c
        }
    }
    if (il_trim(arm) != "") check_drop_arm(arm)
    return 1
}

function push_frame(base, name, lineno,   i) {
    top++
    frame_base[top] = base
    frame_file[top] = FILENAME
    frame_name[top] = name
    frame_line[top] = lineno
    frame_disarm[top] = 0
    frame_clears_restoring[top] = 0
    frame_notifies[top] = 0
    for (i = 1; i <= nflags; i++) {
        asg[top, i] = 0
        grd[top, i] = 0
    }
}

function pop_frame(   i) {
    for (i = 1; i <= nflags; i++) {
        if (asg[top, i] == 0) continue
        assignments++
        if (grd[top, i]) {
            pairs++
            continue
        }
        printf("%s\t%d\t%s\n", frame_file[top], asg[top, i],
            flag[i] " is set true with no function-scoped LifecycleTransitionGuard::new(..., LifecycleFlag::" variant[i] "); an early return or panic leaves the transition stuck")
    }
    if (frame_disarm[top] > 0) {
        if (grd[top, 3]) {
            restoring_disarmed = 1
            if (restoring_disarm_line == 0) restoring_disarm_line = frame_disarm[top]
        }
        for (i = 1; i <= 2; i++) {
            if (grd[top, i]) {
                printf("%s\t%d\t%s\n", frame_file[top], frame_disarm[top],
                    frame_name[top] " disarms a LifecycleTransitionGuard for LifecycleFlag::" variant[i] "; only LifecycleFlag::Restoring may hand off ownership")
            }
        }
        if (!grd[top, 1] && !grd[top, 2] && !grd[top, 3]) {
            printf("%s\t%d\t%s\n", frame_file[top], frame_disarm[top],
                frame_name[top] " calls .disarm() without a function-scoped LifecycleTransitionGuard")
        }
    }
    if (frame_name[top] == "finish_restore_after_license_check") {
        finish_restore_seen = 1
        finish_restore_line = frame_line[top]
        finish_restore_has_guard = grd[top, 3]
        finish_restore_disarmed = (frame_disarm[top] > 0)
    }
    if (frame_name[top] == "abort_restore") {
        abort_restore_seen = 1
    }
    if (frame_name[top] ~ /^abort_restore/) {
        if (!grd[top, 3]) {
            printf("%s\t%d\t%s\n", frame_file[top], frame_line[top],
                frame_name[top] " receives disarmed LifecycleFlag::Restoring ownership without a function-scoped LifecycleTransitionGuard::new(..., LifecycleFlag::Restoring)")
        } else if (frame_disarm[top] > 0) {
            printf("%s\t%d\t%s\n", frame_file[top], frame_disarm[top],
                frame_name[top] " disarms its LifecycleFlag::Restoring guard, leaving is_restoring_services stuck")
        }
    }
    top--
}

FNR == 1 {
    while (top > 0) pop_frame()
    depth = 0
    fn_pending = 0
    guard_open = 0
    let_pending = 0
}

{
    il_guard_raw($0, FILENAME, FNR)
    code = il_decomment($0)
    counted = il_blank_strings(code)
    start_depth = depth

    if (!state_arm && state_level == 0 && counted ~ /(^|[^A-Za-z0-9_])struct[ \t]+LifecycleState([^A-Za-z0-9_]|$)/) {
        state_arm = 1
        state_found = 1
    }
    if (state_arm && index(counted, "{") > 0) {
        o = index(counted, "{")
        state_level = start_depth + il_delta(substr(counted, 1, o), "{", "}")
        state_arm = 0
    }

    if (!drop_arm && drop_level == 0 && counted ~ /(^|[^A-Za-z0-9_])impl[ \t]+Drop[ \t]+for[ \t]+LifecycleTransitionGuard([^A-Za-z0-9_]|$)/) {
        drop_arm = 1
        drop_found = 1
    }
    if (drop_arm && index(counted, "{") > 0) {
        o = index(counted, "{")
        drop_level = start_depth + il_delta(substr(counted, 1, o), "{", "}")
        drop_arm = 0
    }

    if (state_level == 0 && drop_level == 0) {
        if (match(counted, FN_RE)) {
            fn_pending = 1
            fn_pending_age = 0
            fn_pending_line = FNR
            fn_pending_name = substr(counted, RSTART, RLENGTH)
            sub(/^[^A-Za-z0-9_]?fn[ \t]+/, "", fn_pending_name)
        } else if (fn_pending) {
            fn_pending_age++
            if (fn_pending_age > 25 || counted ~ TYPE_RE) fn_pending = 0
        }

        if (fn_pending && index(counted, ";") > 0 && index(counted, "{") == 0) {
            fn_pending = 0
        } else if (fn_pending && index(counted, "{") > 0) {
            o = index(counted, "{")
            push_frame(start_depth + il_delta(substr(counted, 1, o), "{", "}"), fn_pending_name, fn_pending_line)
            fn_pending = 0
        }
    }

    if (state_level > 0) {
        for (i = 1; i <= nflags; i++) {
            if (counted ~ decl_re[i]) state_has[i] = 1
        }
    }

    if (drop_level > 0) {
        drop_body = drop_body " " counted
        if (counted ~ /notify_all[ \t]*[(][ \t]*[)]/) drop_notifies = 1
    }

    if (state_level == 0 && drop_level == 0) {
        for (i = 1; i <= nflags; i++) {
            if (counted ~ assign_re[i]) {
                if (top == 0) {
                    printf("%s\t%d\t%s\n", FILENAME, FNR,
                        flag[i] " is set true outside any function body; the lint cannot verify a function-scoped LifecycleTransitionGuard")
                } else if (asg[top, i] == 0) {
                    asg[top, i] = FNR
                }
            }
        }

        if (top > 0) {
            if (frame_name[top] != "disarm" && counted ~ /[.]disarm[ \t]*[(][ \t]*[)]/) {
                if (frame_disarm[top] == 0) frame_disarm[top] = FNR
            }
            if (counted ~ clear_re[3]) frame_clears_restoring[top] = 1
            if (counted ~ /notify_all[ \t]*[(][ \t]*[)]/) frame_notifies[top] = 1

            line_let_end = 0
            if (match(counted, NAMED_LET_RE)) {
                prefix = substr(counted, 1, RSTART - 1)
                ld = start_depth + il_delta(prefix, "{", "}")
                if (ld == frame_base[top]) {
                    line_let_end = RSTART + RLENGTH
                    let_pending = 1
                    let_depth = ld
                }
            }

            if (!guard_open && let_pending && match(counted, GUARD_NEW_RE)) {
                guard_start = RSTART
                between = (line_let_end > 0) ? substr(counted, line_let_end, guard_start - line_let_end) : substr(counted, 1, guard_start - 1)
                if (index(between, ";") == 0) {
                    prefix = substr(counted, 1, guard_start - 1)
                    gd = start_depth + il_delta(prefix, "{", "}")
                    if (gd == frame_base[top]) {
                        guard_open = 1
                        guard_frame = top
                        rest = substr(counted, guard_start)
                        for (i = 1; i <= nflags; i++) {
                            if (rest ~ variant_re[i]) grd[guard_frame, i] = 1
                        }
                        guard_parens = il_delta(rest, "(", ")")
                        if (guard_parens <= 0) guard_open = 0
                    }
                }
            } else if (guard_open) {
                for (i = 1; i <= nflags; i++) {
                    if (counted ~ variant_re[i]) grd[guard_frame, i] = 1
                }
                guard_parens += il_delta(counted, "(", ")")
                if (guard_parens <= 0) guard_open = 0
            }
        }
    }

    depth += il_delta(counted, "{", "}")
    if (let_pending && index(counted, ";") > 0 && depth <= let_depth) let_pending = 0
    if (state_level > 0 && depth < state_level) state_level = 0
    if (drop_level > 0 && depth < drop_level) drop_level = 0
    while (top > 0 && depth < frame_base[top]) {
        if (guard_open && guard_frame == top) guard_open = 0
        pop_frame()
    }
}

END {
    while (top > 0) pop_frame()

    if (!state_found) {
        printf("%s\t1\tstruct LifecycleState not found; the Rust lifecycle flags moved\n", subject)
    } else {
        for (i = 1; i <= nflags; i++) {
            if (!state_has[i]) {
                printf("%s\t1\tLifecycleState no longer declares %s: bool\n", subject, flag[i])
            }
        }
    }

    if (!drop_found) {
        printf("%s\t1\timpl Drop for LifecycleTransitionGuard not found; the RAII guard moved\n", subject)
    } else {
        if (!check_drop_match(drop_body)) {
            printf("%s\t1\timpl Drop for LifecycleTransitionGuard no longer matches self.flag to reset each transition flag\n", subject)
        } else {
            if (drop_has_guard) {
                printf("%s\t1\timpl Drop for LifecycleTransitionGuard match self.flag must not use match guards (if before =>)\n", subject)
            }
            for (i = 1; i <= nflags; i++) {
                if (drop_arm_count[i] > 1) {
                    printf("%s\t1\timpl Drop for LifecycleTransitionGuard has duplicate match arms for LifecycleFlag::%s\n",
                        subject, variant[i])
                } else if (drop_arm_conflict[i]) {
                    printf("%s\t1\timpl Drop for LifecycleTransitionGuard LifecycleFlag::%s arm touches another transition flag instead of only resetting %s = false\n",
                        subject, variant[i], flag[i])
                } else if (drop_arm_count[i] != 1 || !drop_resets[i]) {
                    printf("%s\t1\timpl Drop for LifecycleTransitionGuard no longer resets %s = false for LifecycleFlag::%s\n",
                        subject, flag[i], variant[i])
                }
            }
        }
        if (!drop_notifies) {
            printf("%s\t1\timpl Drop for LifecycleTransitionGuard no longer calls notify_all()\n", subject)
        }
    }

    if (restoring_disarmed) {
        if (!finish_restore_seen) {
            printf("%s\t%d\ta LifecycleFlag::Restoring guard is disarmed, but finish_restore_after_license_check was not found to reclaim ownership\n",
                subject, restoring_disarm_line)
        } else if (!finish_restore_has_guard) {
            printf("%s\t%d\tfinish_restore_after_license_check receives disarmed LifecycleFlag::Restoring ownership with no function-scoped LifecycleTransitionGuard::new(..., LifecycleFlag::Restoring); an early return or panic leaves is_restoring_services stuck\n",
                subject, finish_restore_line)
        } else if (finish_restore_disarmed) {
            printf("%s\t%d\tfinish_restore_after_license_check disarms its LifecycleFlag::Restoring guard, leaving is_restoring_services stuck\n",
                subject, finish_restore_line)
        }
        if (!abort_restore_seen) {
            printf("%s\t%d\ta LifecycleFlag::Restoring guard is disarmed, but abort_restore was not found to reclaim ownership\n",
                subject, restoring_disarm_line)
        }
    }

    if (stats_out != "") printf("%d %d\n", assignments, pairs) > stats_out
}
