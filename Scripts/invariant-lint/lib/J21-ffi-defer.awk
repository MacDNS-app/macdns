# J21, Swift side: a Rust-owned C string must be released by its matching
# `dns_*_free_*` function, and the release must be a `defer` so an early return
# on the error paths between the call and the decode cannot leak it.
#
# The Rust side hands this rule an authoritative (producer, free fn) pair. Swift
# reaches both through `dlsym`, so the rule works on the bound function-pointer
# properties rather than the C symbol names:
#
#   fnAllowlistList     = sym("dns_allowlist_list")        -> pvar
#   fnAllowlistFreeJson = sym("dns_allowlist_free_json")   -> fvar
#
# Any `func` body that uses pvar (other than on its own `sym(..)` binding line)
# must carry a `defer` invoking fvar, or a local bound from fvar such as
# `guard .., let freeJson = fnAllowlistFreeJson else`. Local aliases are resolved
# because the real call site frees through one.
#
# Each locally bound producer result must be passed to that release call.
# Unresolved calls and shadowed aliases fail explicitly rather than guessing.
# Input variables: pvar, pipe-separated fvars, producer, freefn.
# Output: "<lineno>\t<message>" per violation.

BEGIN {
    state = "SCAN"
    call_sites = 0
    pvar_re = "(^|[^A-Za-z0-9_])" pvar "([^A-Za-z0-9_]|$)"
    let_re = "(^|[^A-Za-z0-9_])let[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*"
    defer_re = "(^|[^A-Za-z0-9_])defer[ \t]*[{]"
    recv_chain_re = "([A-Za-z_][A-Za-z0-9_]*[ \t]*[?]?[ \t]*[.][ \t]*)*"
}

function region_reset(lineno,   key, n, i, parts) {
    fn_line = lineno
    uses_producer = 0
    sym_bound_here = 0
    defers = ""
    for (key in pvar_prop) delete pvar_prop[key]
    for (key in fvar_prop) delete fvar_prop[key]
    for (key in producer_alias) delete producer_alias[key]
    for (key in free_alias) delete free_alias[key]
    for (key in results) delete results[key]
    for (key in declared) delete declared[key]
    for (key in receivers) delete receivers[key]
    pvar_prop[pvar] = 1
    producer_alias[pvar] = 1
    n = split(fvars, parts, "|")
    for (i = 1; i <= n; i++) {
        if (parts[i] != "") {
            fvar_prop[parts[i]] = 1
            free_alias[parts[i]] = 1
        }
    }
    producer_calls = 0
    result_count = 0
    ddepth = 0
    unresolved = ""
    unsafe_free = 0
}

function region_end(   ptr, alias, ok, free_re) {
    if (uses_producer && !(sym_bound_here && producer_calls == 0)) {
        call_sites++
        if (unresolved != "") printf("%d\t%s\n", fn_line, unresolved)
        if (producer_calls == 0 || producer_calls != result_count) {
            printf("%d\t%s\n", fn_line,
                "unsupported " producer " call shape: every producer result must have a distinct local let binding")
        }
        for (ptr in results) {
            ok = 0
            for (alias in free_alias) {
                if (alias in fvar_prop) {
                    free_re = "(^|[^A-Za-z0-9_.])" recv_chain_re alias "[ \t]*[?]?[ \t]*[(][ \t]*" ptr "[ \t]*[)]"
                } else {
                    free_re = "(^|[^A-Za-z0-9_.])(self[.])?" alias "[ \t]*[?]?[ \t]*[(][ \t]*" ptr "[ \t]*[)]"
                }
                if (defers ~ free_re) ok = 1
            }
            if (!ok) {
                printf("%d\t%s\n", results[ptr],
                    "calls " producer " without a `defer` releasing the result " ptr " through " freefn)
            }
        }
        if (unsafe_free) {
            printf("%d\t%s\n", fn_line,
                "releases the " producer " result with free()/deallocate() instead of " freefn)
        }
    }
    state = "SCAN"
}

function record_receiver(chain,   recv, root_recv) {
    recv = chain
    sub(/[.][ \t]*[A-Za-z_][A-Za-z0-9_]*$/, "", recv)
    sub(/^self[ \t]*[.][ \t]*/, "", recv)
    if (match(recv, /^[A-Za-z_][A-Za-z0-9_]*/)) {
        root_recv = substr(recv, 1, RLENGTH)
        if (root_recv != "self" && root_recv != "Self") receivers[root_recv] = 1
    }
}

function scan_bindings(code,   rest, binding, id, rhs, chain, has_receiver, is_self_recv, source, suffix, matches_prod, matches_free, relevant) {
    rest = code
    while (match(rest, let_re)) {
        binding = substr(rest, RSTART, RLENGTH)
        sub(/^.*let[ \t]+/, "", binding)
        sub(/[ \t]*=.*/, "", binding)
        id = binding
        rhs = substr(rest, RSTART + RLENGTH)
        if (!match(rhs, "^" recv_chain_re "[A-Za-z_][A-Za-z0-9_]*")) {
            rest = rhs
            continue
        }
        chain = substr(rhs, 1, RLENGTH)
        suffix = il_trim(substr(rhs, RLENGTH + 1))
        has_receiver = (index(chain, ".") > 0)
        is_self_recv = (chain ~ /^self[ \t]*[.][ \t]*[A-Za-z_][A-Za-z0-9_]*$/)
        source = chain
        sub(/^.*[.][ \t]*/, "", source)
        matches_prod = ((!has_receiver || is_self_recv) && (source in producer_alias)) || (has_receiver && (source in pvar_prop))
        matches_free = ((!has_receiver || is_self_recv) && (source in free_alias)) || (has_receiver && (source in fvar_prop))
        relevant = (id in producer_alias || id in free_alias || id in results || id in receivers || matches_prod || matches_free)
        if (relevant && (id in declared || id in producer_alias || id in free_alias || id in results || id in receivers)) {
            unresolved = "unsupported FFI ownership scope: alias is shadowed or reassigned: " id
        }
        declared[id] = 1
        if (matches_prod) {
            if (has_receiver) record_receiver(chain)
            if (suffix ~ /^[?]?[ \t]*[(]/) {
                results[id] = FNR
                result_count++
            } else if (suffix == "" || suffix ~ /^(,|else([^A-Za-z0-9_]|$)|[;}])/) {
                producer_alias[id] = 1
            } else {
                unresolved = "unsupported producer alias binding: " id
            }
        }
        if (matches_free) {
            if (has_receiver) record_receiver(chain)
            if (suffix == "" || suffix ~ /^(,|else([^A-Za-z0-9_]|$)|[;}])/) {
                free_alias[id] = 1
            } else {
                unresolved = "unsupported free alias binding: " id
            }
        }
        rest = rhs
    }
}

function scan_defers(code,   rest, o, e, prefix) {
    rest = code
    if (ddepth > 0) {
        e = il_brace_end(rest, 1, ddepth)
        if (e == 0) {
            defers = defers " " rest
            ddepth += il_delta(rest, "{", "}")
            return
        }
        defers = defers " " substr(rest, 1, e)
        rest = substr(rest, e + 1)
        ddepth = 0
    }
    while (match(rest, defer_re)) {
        prefix = substr(rest, RSTART, RLENGTH)
        o = RSTART + index(prefix, "{") - 1
        rest = substr(rest, o)
        e = il_brace_end(rest, 1, 0)
        if (e == 0) {
            defers = defers " " rest
            ddepth = il_delta(rest, "{", "}")
            return
        }
        defers = defers " " substr(rest, 1, e)
        rest = substr(rest, e + 1)
    }
}

function alias_shadowed(code, alias, header,   rest, signature) {
    if (code ~ "(^|[^A-Za-z0-9_.])(let|var)[ \t]+" alias "[ \t]*:") return 1
    if (header && code ~ "(^|[^A-Za-z0-9_.])" alias "[ \t]*:") return 1
    rest = code
    while (match(rest, /[{][^{}]*[ \t]in([^A-Za-z0-9_]|$)/)) {
        signature = substr(rest, RSTART, RLENGTH)
        if (signature ~ "(^|[^A-Za-z0-9_])" alias "([^A-Za-z0-9_]|$)") return 1
        rest = substr(rest, RSTART + RLENGTH)
    }
    return 0
}

function scan_scope_aliases(code, header,   alias) {
    for (alias in producer_alias) {
        if (alias_shadowed(code, alias, header)) unresolved = "unsupported FFI ownership scope: alias is shadowed or reassigned: " alias
    }
    for (alias in free_alias) {
        if (alias_shadowed(code, alias, header)) unresolved = "unsupported FFI ownership scope: alias is shadowed or reassigned: " alias
    }
    for (alias in results) {
        if (alias_shadowed(code, alias, header)) unresolved = "unsupported FFI ownership scope: alias is shadowed or reassigned: " alias
    }
    for (alias in receivers) {
        if (alias_shadowed(code, alias, header)) unresolved = "unsupported FFI ownership scope: alias is shadowed or reassigned: " alias
    }
}

function scan_body_line(code,   is_sym_bind, alias, rest, call_re, assign_re) {
    is_sym_bind = (ddepth == 0 && code !~ defer_re && code ~ /=[ \t]*sym[ \t]*[(]/)
    if (is_sym_bind && code ~ pvar_re) sym_bound_here = 1
    if (code ~ pvar_re && !is_sym_bind) uses_producer = 1
    if (!is_sym_bind) {
        for (alias in producer_alias) {
            if (alias in pvar_prop) {
                assign_re = "(^|[^A-Za-z0-9_.])" recv_chain_re alias "[ \t]*=[^=]"
            } else {
                assign_re = "(^|[^A-Za-z0-9_.])(self[.])?" alias "[ \t]*=[^=]"
            }
            if (code ~ assign_re) unresolved = "unsupported FFI ownership scope: alias is shadowed or reassigned: " alias
        }
        for (alias in free_alias) {
            if (alias in fvar_prop) {
                assign_re = "(^|[^A-Za-z0-9_.])" recv_chain_re alias "[ \t]*=[^=]"
            } else {
                assign_re = "(^|[^A-Za-z0-9_.])(self[.])?" alias "[ \t]*=[^=]"
            }
            if (code ~ assign_re) unresolved = "unsupported FFI ownership scope: alias is shadowed or reassigned: " alias
        }
        for (alias in receivers) {
            assign_re = "(^|[^A-Za-z0-9_.])(self[.])?" alias "[ \t]*=[^=]"
            if (code ~ assign_re) unresolved = "unsupported FFI ownership scope: alias is shadowed or reassigned: " alias
        }
        scan_bindings(code)
        scan_scope_aliases(code, 0)
    }
    for (alias in producer_alias) {
        rest = code
        if (alias in pvar_prop) {
            call_re = "(^|[^A-Za-z0-9_.])" recv_chain_re alias "[ \t]*[?]?[ \t]*[(]"
        } else {
            call_re = "(^|[^A-Za-z0-9_.])(self[.])?" alias "[ \t]*[?]?[ \t]*[(]"
        }
        while (match(rest, call_re)) {
            producer_calls++
            rest = substr(rest, RSTART + RLENGTH)
        }
    }
    scan_defers(code)
    if (code ~ /(^|[^A-Za-z0-9_])func[ \t]+[A-Za-z0-9_]+/) unresolved = "unsupported FFI ownership scope: nested function scope"
    if (code ~ /[.]deallocate[ ]*[(]/ || code ~ /(Darwin|Glibc)[.]free[ ]*[(]/) unsafe_free = 1
    if (!("free" in free_alias) && code ~ /(^|[^A-Za-z0-9_.])free[ ]*[(]/) unsafe_free = 1
}

FNR == 1 {
    state = "SCAN"
}

{
    il_guard_raw($0, FILENAME, FNR)
    code = il_decomment($0)
    counted = il_blank_strings(code)

    if (state == "INBODY") {
        scan_body_line(counted)
        depth += il_delta(counted, "{", "}")
        if (depth <= 0) region_end()
        next
    }

    if (state == "PENDING") {
        scan_scope_aliases(counted, 1)
        o = index(counted, "{")
        if (o == 0) next
        state = "INBODY"
        depth = il_delta(substr(counted, o), "{", "}")
        scan_body_line(substr(counted, o))
        if (depth <= 0) region_end()
        next
    }

    if (counted ~ /(^|[^A-Za-z0-9_])func[ \t]+[A-Za-z0-9_]+/) {
        region_reset(FNR)
        scan_scope_aliases(counted, 1)
        o = index(counted, "{")
        if (o > 0) {
            state = "INBODY"
            depth = il_delta(substr(counted, o), "{", "}")
            scan_body_line(substr(counted, o))
            if (depth <= 0) region_end()
        } else {
            state = "PENDING"
        }
    }
}

END {
    if (call_sites == 0) {
        printf("0\t%s\n",
            "no Swift call site uses " pvar " (bound to " producer \
            ") — the J21 defer rule has lost its anchor")
    }
}
