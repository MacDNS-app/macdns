# Verifies the outgoing host callback payload inside `fn post_darwin_notification(`
# in `agent_ffi.rs` (J16):
#   1. `match kind { ... }` binds a named wire-string variable.
#   2. That variable is not shadowed or reassigned before `call_host(json!({ ... }))`.
#   3. The `json!({ ... })` payload sends `"op": "post_darwin_notification"` AND
#      `"kind": <that variable>` (not `"name"` or a hardcoded string literal).
#
# Input: lines of `post_darwin_notification` extracted by J16-region.awk
#        ("<lineno>\t<code>", comments already stripped).
# Output: "<file>\t<line>\t<message>" per violation.

BEGIN {
    first_line = 0
    body = ""
}

{
    _tab = index($0, "\t")
    _line = substr($0, 1, _tab - 1) + 0
    _code = substr($0, _tab + 1)
    if (first_line == 0) first_line = _line
    body = body " " _code
}

END {
    if (first_line == 0) exit 0

    blank = il_blank_strings(body)
    match_re = "(^|[^A-Za-z0-9_])let[ \t]+(mut[ \t]+)?(_[A-Za-z0-9_]+|[A-Za-z][A-Za-z0-9_]*)[ \t]*(:[^=;]+)?=[ \t]*match[ \t]+kind[ \t]*[{]"
    if (!match(blank, match_re)) {
        printf("%s\t%d\tagent_ffi.rs post_darwin_notification no longer binds the matched wire string from match kind\n",
            subject, first_line)
        exit 0
    }

    seg = substr(blank, RSTART, RLENGTH)
    sub(/^.*let[ \t]+(mut[ \t]+)?/, "", seg)
    sub(/[ \t]*(:[^=]+)?=.*$/, "", seg)
    kind_var = il_trim(seg)

    match_open = RSTART + RLENGTH - 1
    match_close = il_brace_end(blank, match_open, 0)
    if (match_close == 0) {
        printf("%s\t%d\tagent_ffi.rs post_darwin_notification has an unbalanced match kind block\n",
            subject, first_line)
        exit 0
    }

    after_body = substr(body, match_close + 1)
    after_blank = substr(blank, match_close + 1)

    call_re = "(^|[^A-Za-z0-9_])call_host[ \t]*[(][ \t]*json![ \t]*[(][ \t]*[{]"
    if (!match(after_blank, call_re)) {
        printf("%s\t%d\tagent_ffi.rs post_darwin_notification no longer sends a json!({ ... }) payload via call_host\n",
            subject, first_line)
        exit 0
    }

    before_call = substr(after_blank, 1, RSTART - 1)
    if (before_call ~ ("(^|[^A-Za-z0-9_])let[ \t]+(mut[ \t]+)?" kind_var "([^A-Za-z0-9_]|$)") ||
        before_call ~ ("(^|[^A-Za-z0-9_.])" kind_var "[ \t]*=([^=>]|$)")) {
        printf("%s\t%d\tagent_ffi.rs post_darwin_notification rebinds %s before call_host\n",
            subject, first_line, kind_var)
        exit 0
    }

    json_open = RSTART + RLENGTH - 1
    json_close = il_brace_end(after_blank, json_open, 0)
    if (json_close == 0) {
        printf("%s\t%d\tagent_ffi.rs post_darwin_notification has an unbalanced json!({ ... }) payload\n",
            subject, first_line)
        exit 0
    }

    json_obj = ""
    bd = 0
    bk = 0
    pd = 0
    for (i = json_open; i <= json_close; i++) {
        cb = substr(after_blank, i, 1)
        cr = substr(after_body, i, 1)
        if (cb == "{") {
            bd++
            if (bd == 2 && bk == 0 && pd == 0) json_obj = json_obj " _ "
        } else if (cb == "}") {
            bd--
        } else if (cb == "[") {
            bk++
            if (bd == 1 && bk == 1 && pd == 0) json_obj = json_obj " _ "
        } else if (cb == "]") {
            bk--
        } else if (cb == "(") {
            pd++
            if (bd == 1 && bk == 0 && pd == 1) json_obj = json_obj " _ "
        } else if (cb == ")") {
            pd--
        } else if (bd == 1 && bk == 0 && pd == 0) {
            json_obj = json_obj cr
        }
    }
    op_re = "(^|[, \t])\"op\"[ \t]*:[ \t]*\"post_darwin_notification\"([ \t]*,|[ \t]*$)"
    kind_re = "(^|[, \t])\"kind\"[ \t]*:[ \t]*" kind_var "([ \t]*,|[ \t]*$)"

    if (json_obj !~ op_re) {
        printf("%s\t%d\tagent_ffi.rs post_darwin_notification host callback JSON no longer sends \"op\": \"post_darwin_notification\"\n",
            subject, first_line)
    }
    if (json_obj !~ kind_re) {
        printf("%s\t%d\tagent_ffi.rs post_darwin_notification host callback JSON no longer sends \"kind\": %s\n",
            subject, first_line, kind_var)
    }
}
