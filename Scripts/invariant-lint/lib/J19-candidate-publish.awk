# Verifies data flow inside `save_full_config_prepared` (J19):
#   1. Extracts the local variable name bound to
#      `build_runtime_policy_snapshot*(&accepted_config)` (not hardcoded).
#   2. Verifies that exact variable is not shadowed (`let [mut] <var>`) or
#      reassigned/mutated (`<var> = ...`, `&mut <var>`, Option mutators)
#      between construction and publication, and flows directly into
#      `self.publish_policy_snapshot(...)` on the live-apply path, rather than
#      publishing another snapshot such as `previous_policy`.
#
# Input: lines of `save_full_config_prepared` produced by lib/region.awk
#        ("<lineno>\t<code>").
# Output: "<file>\t<line>\t<message>" per violation.

BEGIN {
    first_line = 0
    body = ""
}

{
    _tab = index($0, "\t")
    _line = substr($0, 1, _tab - 1) + 0
    _code = il_blank_strings(substr($0, _tab + 1))
    if (first_line == 0) first_line = _line
    body = body " " _code
}

# Returns 1 when `var` is shadowed (`let [mut] <var>`), reassigned (`<var> =`),
# mutably borrowed (`&mut <var>`), or mutated in place via Option methods
# anywhere in `src`.
function var_rebound(src, var) {
    if (src ~ ("(^|[^A-Za-z0-9_])let[ \t]+(mut[ \t]+)?" var "([^A-Za-z0-9_]|$)")) return 1
    if (src ~ ("(^|[^A-Za-z0-9_.])" var "[ \t]*=([^=>]|$)")) return 1
    if (src ~ ("&[ \t]*mut[ \t]+" var "([^A-Za-z0-9_]|$)")) return 1
    if (src ~ ("(^|[^A-Za-z0-9_.])" var "[ \t]*[.](replace|insert|take|get_or_insert|get_or_insert_with|get_or_insert_default)[ \t]*[(]")) return 1
    return 0
}

function cand_flows_into_publish(src, var,   off, rest, seg, param, after, before_if, before_pub, pat_chain, pat_direct, pat_iflet) {
    # Shape 1: direct call `self.publish_policy_snapshot(&var)` / `self.publish_policy_snapshot(var)`.
    pat_direct = "self[.]publish_policy_snapshot[ \t]*[(][ \t]*(&[ \t]*)?" var "([ \t]*[.](as_deref|as_ref|as_slice)[ \t]*[(][ \t]*[)])*[ \t]*[)]"
    off = 0
    rest = src
    while (match(rest, pat_direct)) {
        before_pub = substr(src, 1, off + RSTART - 1)
        if (!var_rebound(before_pub, var)) return 1
        off += RSTART + RLENGTH - 1
        rest = substr(rest, RSTART + RLENGTH)
    }

    # Shape 2: strictly value-preserving Option/ref adapter chain on `var`
    # (`.as_deref()`, `.as_ref()`, `.as_slice()` only — never `.and(`, `.or(`,
    # `.or_else(`, or `.map(` that could substitute another snapshot) flowing
    # into `.is_some_and(|param| self.publish_policy_snapshot(param))`.
    pat_chain = "(^|[^A-Za-z0-9_])" var "([ \t]*[.](as_deref|as_ref|as_slice)[ \t]*[(][ \t]*[)])*[ \t]*[.]is_some_and[ \t]*[(][ \t]*[|][ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*[|][ \t]*([{][ \t]*)?self[.]publish_policy_snapshot[ \t]*[(]"
    off = 0
    rest = src
    while (match(rest, pat_chain)) {
        seg = substr(rest, RSTART, RLENGTH)
        after = substr(rest, RSTART + RLENGTH)
        before_pub = substr(src, 1, off + RSTART - 1)
        param = seg
        sub(/[ \t]*[|][ \t]*([{][ \t]*)?self[.]publish_policy_snapshot[ \t]*[(]$/, "", param)
        sub(/^.*[|][ \t]*/, "", param)
        if (param != "_" && !var_rebound(before_pub, var) &&
            after ~ ("^[ \t]*(&[ \t]*)?" param "([ \t]*[.](as_deref|as_ref|as_slice)[ \t]*[(][ \t]*[)])*[ \t]*[)]")) {
            return 1
        }
        off += RSTART + RLENGTH - 1
        rest = after
    }

    # Shape 3: `if let Some(param) = var(.as_deref()|.as_ref())* { ... self.publish_policy_snapshot(param) ... }`
    # without shadowing or reassigning `var` or `param` before the publish call.
    pat_iflet = "(^|[^A-Za-z0-9_])if[ \t]+let[ \t]+Some[ \t]*[(][ \t]*(ref[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*[)][ \t]*=[ \t]*(&[ \t]*)?" var "([ \t]*[.](as_deref|as_ref|as_slice)[ \t]*[(][ \t]*[)])*[ \t]*[{]"
    off = 0
    rest = src
    while (match(rest, pat_iflet)) {
        seg = substr(rest, RSTART, RLENGTH)
        after = substr(rest, RSTART + RLENGTH)
        before_if = substr(src, 1, off + RSTART - 1)
        param = seg
        sub(/^.*Some[ \t]*[(][ \t]*(ref[ \t]+)?/, "", param)
        sub(/[ \t]*[)].*$/, "", param)
        if (param != "_" && !var_rebound(before_if, var) &&
            match(after, "^[^{}]*self[.]publish_policy_snapshot[ \t]*[(][ \t]*(&[ \t]*)?" param "([ \t]*[.](as_deref|as_ref|as_slice)[ \t]*[(][ \t]*[)])*[ \t]*[)]")) {
            before_pub = substr(after, 1, RLENGTH)
            if (!var_rebound(before_pub, param)) {
                return 1
            }
        }
        off += RSTART + RLENGTH - 1
        rest = after
    }

    return 0
}

END {
    if (first_line == 0) exit 0

    cand_var = ""
    cand_is_mut = 0
    after_build = ""
    build_re = "(^|[^A-Za-z0-9_])let[ \t]+(mut[ \t]+)?(_[A-Za-z0-9_]+|[A-Za-z][A-Za-z0-9_]*)[ \t]*(:[^=;]+)?=[^{;]*build_runtime_policy_snapshot[A-Za-z0-9_]*[ \t]*[(][ \t]*&[ \t]*accepted_config[ \t]*[)]"
    if (match(body, build_re)) {
        seg = substr(body, RSTART, RLENGTH)
        after_build = substr(body, RSTART + RLENGTH)
        if (seg ~ /(^|[^A-Za-z0-9_])let[ \t]+mut[ \t]+/) cand_is_mut = 1
        sub(/^.*let[ \t]+(mut[ \t]+)?/, "", seg)
        sub(/[ \t]*(:[^=]+)?=.*$/, "", seg)
        cand_var = il_trim(seg)
    }

    if (cand_var == "") {
        printf("%s\t%d\tsave_full_config_prepared no longer builds candidate_policy via build_runtime_policy_snapshot(&accepted_config)\n",
            subject, first_line)
        exit 0
    }

    if (cand_is_mut) {
        printf("%s\t%d\tsave_full_config_prepared no longer publishes the candidate policy snapshot (%s) immutably (let mut is forbidden)\n",
            subject, first_line, cand_var)
        exit 0
    }

    if (!cand_flows_into_publish(after_build, cand_var)) {
        printf("%s\t%d\tsave_full_config_prepared no longer publishes the candidate policy snapshot (%s) via self.publish_policy_snapshot\n",
            subject, first_line, cand_var)
    }
}
