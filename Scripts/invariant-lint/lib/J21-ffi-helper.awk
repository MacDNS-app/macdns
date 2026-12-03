# J21, Swift side: `CoreJSONExport` is the one place a Swift binding calls a
# core export that returns a Rust-owned C string. It holds the export (`call`)
# and its `dns_*_free_*` function (`release`) as private properties and
# reaches them only in `callAndRelease`, which must bind the result of its one
# `invoke(call)` and release it in a `defer` right after the NULL check.
#
# Every line of the helper's file that names `call` or `release` must be one of
# the shapes below; anything else fails rather than being guessed at:
#   private let call: Call
#   private let release: CoreJSONFreeFn
#   [public] init(call: Call, release: CoreJSONFreeFn) {
#   self.call = call / self.release = release
#   guard let <ptr> = invoke(call) else {      (inside callAndRelease)
#   defer { release(<ptr>) }                   (inside callAndRelease)
# Output: "<lineno>\t<message>" per violation.

BEGIN {
    id = "[A-Za-z_][A-Za-z0-9_]*"
    call_word = "(^|[^A-Za-z0-9_$])call([^A-Za-z0-9_]|$)"
    release_word = "(^|[^A-Za-z0-9_$])release([^A-Za-z0-9_]|$)"
    invoke_call = "(^|[^A-Za-z0-9_.$])invoke[ \t]*[(]"
    in_fn = 0
    depth = 0
}

function violation(lineno, text) {
    printf("%d\t%s\n", lineno, text)
}

{
    il_guard_raw($0, FILENAME, FNR)
    code = il_decomment($0)
    counted = il_blank_strings(code)

    if (counted ~ /(^|[^A-Za-z0-9_])struct[ \t]+CoreJSONExport[ \t]*</) found_struct = 1
    if (counted ~ /(^|[^A-Za-z0-9_.])(free|Darwin[.]free|Glibc[.]free)[ \t]*[(]/ || counted ~ /[.]deallocate[ \t]*[(]/) {
        violation(FNR, "releases a Rust-owned string with free()/deallocate() instead of its dns_*_free_* function")
    }

    entering = 0
    if (!in_fn && counted ~ /(^|[^A-Za-z0-9_])func[ \t]+callAndRelease[ \t]*[(<]/) {
        functions++
        in_fn = 1
        entering = 1
        depth = 0
    }

    if (in_fn) {
        invokes += gsub(invoke_call, "&", counted)
        handled = 0
        if (awaiting_defer && counted !~ /^[ \t]*$/) {
            awaiting_defer = 0
            if (counted ~ ("^[ \t]*defer[ \t]*[{][ \t]*release[ \t]*[(][ \t]*" result "[ \t]*[)][ \t]*[}][ \t]*$")) {
                released++
                handled = 1
            } else {
                violation(FNR, "the statement after the NULL check of invoke(call) must be `defer { release(" result ") }`")
            }
        } else if (match(counted, "^[ \t]*guard[ \t]+let[ \t]+" id "[ \t]*=[ \t]*invoke[ \t]*[(][ \t]*call[ \t]*[)][ \t]*else[ \t]*[{]")) {
            result = counted
            sub(/^[ \t]*guard[ \t]+let[ \t]+/, "", result)
            sub(/[ \t]*=.*$/, "", result)
            bound++
            handled = 1
            else_depth = il_delta(counted, "{", "}")
            if (else_depth <= 0) awaiting_defer = 1
        } else if (else_depth > 0) {
            else_depth += il_delta(counted, "{", "}")
            if (else_depth <= 0) awaiting_defer = 1
        }
    } else {
        handled = (counted ~ /^[ \t]*private[ \t]+let[ \t]+call[ \t]*:[ \t]*Call[ \t]*$/) \
            || (counted ~ /^[ \t]*private[ \t]+let[ \t]+release[ \t]*:[ \t]*CoreJSONFreeFn[ \t]*$/) \
            || (counted ~ /^[ \t]*(public[ \t]+)?init[ \t]*[(][ \t]*call[ \t]*:[ \t]*Call[ \t]*,[ \t]*release[ \t]*:[ \t]*CoreJSONFreeFn[ \t]*[)][ \t]*[{][ \t]*$/) \
            || (counted ~ /^[ \t]*self[.]call[ \t]*=[ \t]*call[ \t]*$/) \
            || (counted ~ /^[ \t]*self[.]release[ \t]*=[ \t]*release[ \t]*$/)
        if (counted ~ /^[ \t]*private[ \t]+let[ \t]+call[ \t]*:/) call_decl = 1
        if (counted ~ /^[ \t]*private[ \t]+let[ \t]+release[ \t]*:[ \t]*CoreJSONFreeFn/) release_decl = 1
    }
    if (!handled && (counted ~ call_word || counted ~ release_word)) {
        violation(FNR, "CoreJSONExport reaches its export or free function outside the shapes this rule proves: " il_trim(code))
    }

    if (in_fn) {
        depth += il_delta(counted, "{", "}")
        if (!entering || index(counted, "{") > 0) {
            if (depth <= 0) in_fn = 0
        }
    }
}

END {
    if (!found_struct) {
        violation(0, "struct CoreJSONExport is gone; the J21 helper rule has lost its subject")
        exit
    }
    if (!call_decl || !release_decl) {
        violation(0, "CoreJSONExport must hold its export and free function as `private let call: Call` and `private let release: CoreJSONFreeFn`")
    }
    if (functions != 1) {
        violation(0, "CoreJSONExport must define exactly one callAndRelease")
    }
    if (invokes != 1 || bound != 1) {
        violation(0, "callAndRelease must call the export once, as `guard let <ptr> = invoke(call) else {`")
    }
    if (released != 1) {
        violation(0, "callAndRelease does not release the export's result in `defer { release(<ptr>) }`")
    }
}
