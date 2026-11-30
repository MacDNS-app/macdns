# J21, pure-Rust crate guard: `macdns-config` is a pure rlib with zero FFI
# exports. Any `extern "C"` (including `"C-unwind"`) or `#[no_mangle]` /
# `#[unsafe(no_mangle)]` attribute in its source is a violation, including across
# line boundaries and interleaved comments.
#
# Tracks Rust lexical state across lines: line comments (`//`), nested block
# comments (`/* ... */`), ordinary/byte/C strings (`"..."`, `b"..."`, `c"..."`),
# raw strings (`r#"..."#`, `br#"..."#`, `cr#"..."#`), char literals, and
# lifetimes. Uses `index()` over ASCII tables instead of regex matching on
# single-byte slices so macOS BSD awk never hits `towc` multibyte errors on
# UTF-8 characters.
#
# Output: "<file>\t<lineno>\t<message>" per violation.

BEGIN {
    ID_START = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_"
    ID_CONT = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"
    DIGITS = "0123456789"
    ASCII_PRINT = "\t\r !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~"
}

FNR == 1 {
    block_depth = 0
    in_str = 0
    str_esc = 0
    str_line_cont = 0
    str_is_plain = 0
    in_raw_str = 0
    raw_hashes = 0
    raw_is_plain = 0
    str_start_line = 0
    str_capture = 0
    str_overflow = 0
    str_buf = ""
    seen_extern = 0
    extern_line = 0
    attr_state = 0
    attr_depth = 0
    attr_line = 0
    attr_tokens = ""
}

function append_str_char(ch) {
    if (!str_capture || str_overflow) return
    if (length(str_buf) >= 16) {
        str_overflow = 1
        return
    }
    str_buf = str_buf ch
}

function emit_token(kind, val, lineno,   tok) {
    # Track `extern` followed by `"C"` or `"C-unwind"` across newlines/comments.
    if (seen_extern) {
        if (kind == "STRING" && (val == "C" || val == "C-unwind")) {
            printf("%s\t%d\t%s\n", FILENAME, extern_line,
                "extern \"C\" is forbidden in macdns-config; FFI exports belong only in macdns-resolver")
            seen_extern = 0
        } else if (kind == "IDENT" && val == "extern") {
            extern_line = lineno
        } else {
            seen_extern = 0
        }
    } else if (kind == "IDENT" && val == "extern") {
        seen_extern = 1
        extern_line = lineno
    }

    # Track `#[...]` and `#![...]` attributes across newlines/comments.
    if (attr_state == 0) {
        if (kind == "PUNCT" && val == "#") {
            attr_state = 1
            attr_line = lineno
        }
        return
    }
    if (attr_state == 1) {
        if (kind == "PUNCT" && val == "!") {
            attr_state = 10
            return
        }
        if (kind == "PUNCT" && val == "[") {
            attr_state = 2
            attr_depth = 1
            attr_tokens = ""
            return
        }
        if (kind == "PUNCT" && val == "#") {
            attr_line = lineno
            return
        }
        attr_state = 0
        return
    }
    if (attr_state == 10) {
        if (kind == "PUNCT" && val == "[") {
            attr_state = 2
            attr_depth = 1
            attr_tokens = ""
            return
        }
        if (kind == "PUNCT" && val == "#") {
            attr_state = 1
            attr_line = lineno
            return
        }
        attr_state = 0
        return
    }

    # Inside attribute `#[ ... ]` (`attr_state == 2`).
    if (kind == "PUNCT" && val == "[") {
        attr_depth++
    } else if (kind == "PUNCT" && val == "]") {
        attr_depth--
        if (attr_depth == 0) {
            if (attr_tokens == "no_mangle" \
                || attr_tokens ~ /^unsafe \( no_mangle( ,)? \)$/ \
                || attr_tokens ~ /^cfg_attr \( .* (, |\( )no_mangle( \)| ,)/) {
                printf("%s\t%d\t%s\n", FILENAME, attr_line,
                    "#[no_mangle] is forbidden in macdns-config; FFI exports belong only in macdns-resolver")
            }
            attr_state = 0
            attr_tokens = ""
            return
        }
    }

    if (length(attr_tokens) < 4096) {
        tok = (kind == "IDENT" || kind == "PUNCT") ? val : kind
        attr_tokens = (attr_tokens == "") ? tok : (attr_tokens " " tok)
    }
}

{
    line = $0
    n = length(line)
    i = 1
    while (i <= n) {
        c = substr(line, i, 1)
        nextc = (i < n) ? substr(line, i + 1, 1) : ""

        # Nested block comment: /* ... */
        if (block_depth > 0) {
            if (c == "/" && nextc == "*") {
                block_depth++
                i += 2
            } else if (c == "*" && nextc == "/") {
                block_depth--
                i += 2
            } else {
                i++
            }
            continue
        }

        # Raw string literal: r#"..."# (no backslash escapes)
        if (in_raw_str) {
            if (c == "\"" && i + raw_hashes <= n) {
                matched = 1
                for (h = 1; h <= raw_hashes; h++) {
                    if (substr(line, i + h, 1) != "#") {
                        matched = 0
                        break
                    }
                }
                if (matched) {
                    in_raw_str = 0
                    emit_token(raw_is_plain ? "STRING" : "BSTRING", str_overflow ? "" : str_buf, str_start_line)
                    i += 1 + raw_hashes
                    continue
                }
            }
            append_str_char(c)
            i++
            continue
        }

        # Ordinary / byte / C string literal: "..."
        if (in_str) {
            if (str_line_cont) {
                if (c == " " || c == "\t") {
                    i++
                    continue
                }
                str_line_cont = 0
            }
            if (str_esc) {
                str_esc = 0
                append_str_char("\\")
                append_str_char(c)
                i++
                continue
            }
            if (c == "\\") {
                str_esc = 1
                i++
                continue
            }
            if (c == "\"") {
                in_str = 0
                emit_token(str_is_plain ? "STRING" : "BSTRING", str_overflow ? "" : str_buf, str_start_line)
                i++
                continue
            }
            append_str_char(c)
            i++
            continue
        }

        # Whitespace
        if (c == " " || c == "\t" || c == "\r") {
            i++
            continue
        }

        # Line and block comments
        if (c == "/" && nextc == "/") {
            break
        }
        if (c == "/" && nextc == "*") {
            block_depth = 1
            i += 2
            continue
        }

        # Ordinary string literal
        if (c == "\"") {
            in_str = 1
            str_esc = 0
            str_line_cont = 0
            str_is_plain = 1
            str_start_line = FNR
            str_buf = ""
            str_overflow = 0
            str_capture = seen_extern
            i++
            continue
        }

        # Char literal ('a', '\'', '\u{...}', '"', '—') vs lifetime ('a, 'static)
        if (c == "'") {
            if (nextc == "\\" && i + 2 <= n) {
                j = i + 3
                while (j <= n && substr(line, j, 1) != "'") {
                    j++
                }
                if (j <= n) {
                    emit_token("OTHER", "CHAR", FNR)
                    i = j + 1
                    continue
                }
            } else if (i + 2 <= n && nextc != "'" && nextc != "\\" && substr(line, i + 2, 1) == "'") {
                emit_token("OTHER", "CHAR", FNR)
                i += 3
                continue
            } else if (nextc != "" && index(ASCII_PRINT, nextc) == 0) {
                j = i + 2
                while (j <= n && j <= i + 5 && substr(line, j, 1) != "'") {
                    j++
                }
                if (j <= n && substr(line, j, 1) == "'") {
                    emit_token("OTHER", "CHAR", FNR)
                    i = j + 1
                    continue
                }
            }
            j = i + 1
            while (j <= n && index(ID_CONT, substr(line, j, 1)) > 0) {
                j++
            }
            emit_token("OTHER", "LIFETIME", FNR)
            i = j
            continue
        }

        # Identifier, raw identifier (r#ident), or prefixed string/char literal
        if (index(ID_START, c) > 0) {
            j = i + 1
            while (j <= n && index(ID_CONT, substr(line, j, 1)) > 0) {
                j++
            }
            id = substr(line, i, j - i)

            if (id == "r" || id == "br" || id == "cr") {
                k = j
                hashes = 0
                while (k <= n && substr(line, k, 1) == "#") {
                    hashes++
                    k++
                }
                if (k <= n && substr(line, k, 1) == "\"") {
                    in_raw_str = 1
                    raw_hashes = hashes
                    raw_is_plain = (id == "r")
                    str_start_line = FNR
                    str_buf = ""
                    str_overflow = 0
                    str_capture = (raw_is_plain && seen_extern)
                    i = k + 1
                    continue
                }
                if (id == "r" && hashes == 1 && k <= n && index(ID_START, substr(line, k, 1)) > 0) {
                    m = k + 1
                    while (m <= n && index(ID_CONT, substr(line, m, 1)) > 0) {
                        m++
                    }
                    emit_token("IDENT", "r#" substr(line, k, m - k), FNR)
                    i = m
                    continue
                }
            }

            if ((id == "b" || id == "c") && j <= n && substr(line, j, 1) == "\"") {
                in_str = 1
                str_esc = 0
                str_line_cont = 0
                str_is_plain = 0
                str_start_line = FNR
                str_buf = ""
                str_overflow = 0
                str_capture = 0
                i = j + 1
                continue
            }

            if (id == "b" && j <= n && substr(line, j, 1) == "'") {
                i = j
                continue
            }

            emit_token("IDENT", id, FNR)
            i = j
            continue
        }

        # Numeric literal
        if (index(DIGITS, c) > 0) {
            j = i + 1
            while (j <= n && index(ID_CONT, substr(line, j, 1)) > 0) {
                j++
            }
            emit_token("OTHER", "NUM", FNR)
            i = j
            continue
        }

        # ASCII punctuation vs non-ASCII byte
        if (index(ASCII_PRINT, c) > 0) {
            emit_token("PUNCT", c, FNR)
        } else {
            emit_token("OTHER", "NONASCII", FNR)
        }
        i++
    }

    # End-of-line transitions for multi-line strings.
    if (in_str) {
        if (str_esc) {
            str_esc = 0
            str_line_cont = 1
        } else {
            append_str_char("\n")
        }
    } else if (in_raw_str) {
        append_str_char("\n")
    }
}
