# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Hailstorm contributors
# Struttura di un file di tipo noto. Stesso vocabolario di src/custodian/validate.py.

const INTERO, INTESTAZIONE, TRONCO, DANNEGGIATO, NON_VERIFICABILE =
    "complete", "header-size", "truncated", "damaged", "not checkable"

"b'...' come repr() di Python per i byte."
function byte_py(b)
    q = UInt8('\'') in b && !(UInt8('"') in b) ? '"' : '\''
    s = join(c == UInt8('\\') ? "\\\\" : c == UInt8(q) ? "\\$q" : c == 9 ? "\\t" : c == 10 ? "\\n" : c == 13 ? "\\r" :
             32 <= c < 127 ? string(Char(c)) : "\\x" * string(c; base = 16, pad = 2) for c in b)
    "b$q$s$q"
end

const SENZA_PARSER = (NON_VERIFICABILE, "no structural parser for this type")

"-> (struttura, dettaglio), oppure NON_CONVERTITO quando il controllo esiste solo in Python."
function struttura(percorso, tipo)
    c = get(CONTROLLI, tipo, nothing)
    c === nothing && return tipo in SOLO_PYTHON ? (NON_CONVERTITO, "") : SENZA_PARSER
    try
        c(percorso, filesize(percorso))
    catch e
        e isa Union{BoundsError,InexactError,ArgumentError,OverflowError} || rethrow()
        (DANNEGGIATO, "parser error: $(nameof(typeof(e)))")
    end
end

testa(p, n) = open(f -> read(f, n), p)

function _png(p, size)
    d = read(p)
    uguale(d, 1, b"\x89PNG\r\n\x1a\n") || return (DANNEGGIATO, "bad signature")
    pos, primo, fine = 8, nothing, false
    while pos + 8 <= size
        ln, t = Int(be(d, pos + 1, 4)), d[pos + 5:pos + 8]
        primo === nothing && (primo = t)
        pos + 12 + ln > size && return (TRONCO, "chunk $(byte_py(t)) runs past end of file")
        crc(d, pos + 5, ln + 4) == be(d, pos + 9 + ln, 4) || return (DANNEGGIATO, "CRC mismatch in chunk $(byte_py(t))")
        pos += 12 + ln
        t == codeunits("IEND") && (fine = true; break)
    end
    primo == codeunits("IHDR") || return (DANNEGGIATO, "first chunk is not IHDR")
    fine ? (INTERO, "all chunk CRCs ok, IEND present") : (TRONCO, "no IEND chunk")
end

_gif(p, size) = open(f -> leggi(f, max(0, size - 1), 1), p) == UInt8[0x3b] ? (INTERO, "") : (TRONCO, "no GIF trailer 0x3B")

function _rtf(p, size)
    d = read(p)
    k = count(==(UInt8('{')), d) - count(==(UInt8('}')), d)
    (k == 0 ? INTERO : TRONCO, "brace depth $k")
end

function _7z(p, size)
    h = testa(p, 32)
    serve = 32 + big(le(h, 13, 8)) + le(h, 21, 8)
    size < serve ? (TRONCO, "header says $serve bytes, file has $size") : (INTESTAZIONE, "size from header; members not decompressed")
end

_rar(p, size) = contiene(open(f -> leggi(f, max(0, size - 64), 64), p), UInt8[0xc4, 0x3d, 0x7b, 0, 0x40, 7, 0]) ?
    (INTERO, "RAR4 end-of-archive block present") : (INTESTAZIONE, "signature ok; end block not confirmed (RAR5 needs a walker)")

function _sqlite(p, size)
    h = testa(p, 100)
    ps = Int(be(h, 17, 2))
    pag = ps == 1 ? 65536 : ps
    (pag < 512 || !ispow2(pag)) && return (DANNEGGIATO, "page size $pag not a power of two in 512..65536")
    n = Int(be(h, 29, 4))
    n > 0 && size < n * pag && return (TRONCO, "header says $n pages of $pag B = $(n * pag), file has $size")
    (INTESTAZIONE, "page count matches; integrity_check not run (sqlite3 absent)")
end

function _gguf(p, size)
    h = testa(p, 24)
    v, nt, nk = le(h, 5, 4), le(h, 9, 8), le(h, 17, 8)
    v in 1:3 || return (DANNEGGIATO, "unknown GGUF version $v")
    nt > 1_000_000 || nk > 1_000_000 ? (DANNEGGIATO, "implausible tensor/kv counts") : (INTESTAZIONE, "v$v, $nt tensors, $nk kv; tail unproven")
end

function _mp4(p, size)
    tipi, pos = Vector{UInt8}[], big(0)
    open(p) do f
        while pos + 8 <= size && length(tipi) < 64
            h = leggi(f, Int(pos), 16)
            length(h) < 8 && break
            ln, t = big(be(h, 1, 4)), h[5:8]
            ln == 1 ? (ln = big(be(h, 9, 8))) : ln == 0 && (ln = size - pos)
            push!(tipi, t)
            ln < 8 && return (DANNEGGIATO, "box $(byte_py(t)) with length $ln")
            pos += ln
        end
        codeunits("moov") in tipi || return (TRONCO, "moov atom not found (index box missing: carve ended before it)")
        pos != size ? (TRONCO, "last box ends at $pos, file is $size") : (INTERO, "box walk reaches end; moov present")
    end
end

function _mp3(p, size)
    d = testa(p, min(size, 1 << 20))
    pos, n = 0, 0
    if uguale(d, 1, "ID3")
        pos = 10 + (Int(d[7]) << 21 | Int(d[8]) << 14 | Int(d[9]) << 7 | Int(d[10]))
    end
    while pos + 4 <= length(d) && n < 5
        sinc = d[pos + 1] == 0xff && d[pos + 2] & 0xe0 == 0xe0
        n += sinc
        pos += sinc ? 417 : 1
    end
    n >= 3 ? (INTESTAZIONE, "$n frame syncs found; stream end not verified") : (DANNEGGIATO, "no consistent MPEG frame sync")
end

function _riff(p, size)
    ln = Int(le(testa(p, 12), 5, 4)) + 8
    size < ln ? (TRONCO, "RIFF header says $ln bytes, file has $size") : (size == ln ? INTERO : INTESTAZIONE, "RIFF size $ln")
end

function _voc(p, size)
    d = read(p)
    size < 26 && return (TRONCO, "header is 26 bytes")
    pos, ver, chk = Int(le(d, 21, 2)), le(d, 23, 2) % UInt16, le(d, 25, 2)
    ~ver + 0x1234 == chk || return (DANNEGGIATO, "version checksum mismatch")
    n = 0
    while pos < size
        t = d[pos + 1]
        if t == 0
            extra = size - pos - 1
            return (INTERO, "$n blocks, terminator present" * (extra > 0 ? ", $extra bytes after it" : ""))
        end
        t > 9 && return (DANNEGGIATO, "unknown block type $t at $pos")
        pos + 4 > size && break
        pos += 4 + Int(le(d, pos + 2, 3))
        n += 1
    end
    pos == size && n > 0 ? (INTESTAZIONE, "$n blocks reach the end, no terminator") : (TRONCO, "block $n runs past end of file")
end

function _lzh(p, size)
    d, pos, n = read(p), 0, 0
    while pos < size && d[pos + 1] != 0
        pos + 21 > size && return (TRONCO, "member $(n + 1): header cut")
        uguale(d, pos + 3, "-lh") && d[pos + 7] == UInt8('-') || return (DANNEGGIATO, "no member header at $pos")
        liv = d[pos + 21]
        liv == 0 || return (INTESTAZIONE, "header level $liv: not walked")
        fine = pos + 2 + Int(d[pos + 1])
        fine > size && return (TRONCO, "member $(n + 1): header cut")
        sum(Int, @view d[pos + 3:fine]; init = 0) & 0xff == d[pos + 2] || return (DANNEGGIATO, "member $(n + 1): header checksum mismatch")
        pos = fine + Int(le(d, pos + 8, 4))
        pos > size && return (TRONCO, "member $(n + 1) runs past end of file")
        n += 1
    end
    pos >= size ? (INTESTAZIONE, "$n members, no end mark") :
        (INTERO, "$n members, header checksums ok, end mark present; data not decompressed")
end

function _dosmz(p, size)
    h = testa(p, 28)
    length(h) < 28 && return (TRONCO, "MZ header cut")
    ult, pag, par = Int(le(h, 3, 2)), Int(le(h, 5, 2)), Int(le(h, 9, 2))
    serve = pag * 512 - (ult > 0 ? 512 - ult : 0)
    (ult > 511 || pag == 0 || par * 16 > serve) && return (DANNEGGIATO, "implausible MZ header")
    size < serve ? (TRONCO, "MZ header says $serve bytes, file has $size") :
        (INTESTAZIONE, "MZ image $serve bytes" * (size > serve ? ", $(size - serve) bytes appended" : ""))
end

function _pcxlib(p, size)
    d = read(p)
    size < 154 && return (TRONCO, "directory cut")
    primo = Int(le(d, 143, 4))
    (primo < 154 || (primo - 128) % 26 != 0) && return (DANNEGGIATO, "first member offset $primo does not fit the directory")
    primo > size && return (TRONCO, "directory cut")
    n, atteso = (primo - 128) ÷ 26, primo
    for i in 0:n-1
        off = Int(le(d, 143 + 26i, 4))
        off == atteso || return (DANNEGGIATO, "member $(i + 1) starts at $off, expected $atteso")
        atteso += Int(le(d, 147 + 26i, 4))
        atteso > size && return (TRONCO, "member $(i + 1) of $n runs past end of file")
    end
    (atteso == size ? INTERO : INTESTAZIONE, "$n members, contiguous to $atteso")
end

function _testo(p, size)
    b = testa(p, 65536)
    isvalid(String, b) ? (INTERO, "valid UTF-8 (text has no structure to prove more)") : (INTERO, "not UTF-8; treated as 8-bit text")
end

const CONTROLLI = Dict{String,Function}("png" => _png, "gif" => _gif, "rtf" => _rtf, "7z" => _7z, "rar" => _rar, "sqlite" => _sqlite,
    "gguf" => _gguf, "hdf5" => (p, s) -> (INTESTAZIONE, "HDF5 superblock present; not walked"), "mp4" => _mp4, "heic" => _mp4,
    "mp3" => _mp3, "wav" => _riff, "avi" => _riff, "webp" => _riff, "voc" => _voc, "lzh" => _lzh, "dos-mz" => _dosmz,
    "pcxlib" => _pcxlib, (t => _testo for t in ("text", "markdown", "python", "shell", "csv", "eml", "html"))...)
# servono Pillow, zipfile, olefile, pypdf o un parser JSON/XML: restano in Python
const SOLO_PYTHON = Set(["jpeg", "pdf", "zip", "docx", "xlsx", "pptx", "odt", "ods", "odp", "jar", "apk", "npz", "pytorch",
    "doc", "xls", "ppt", "msg", "gzip", "tar", "safetensors", "json", "xml", NON_CONVERTITO])
