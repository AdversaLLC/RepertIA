# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Hailstorm contributors
"""
Riconoscimento e controllo della struttura dei file recuperati, dai byte. Conversione di src/custodian/identify.py e di
parte di src/custodian/validate.py: il riferimento resta Python, e tools/confronto_julia.py confronta le due versioni.
Non scrive niente e non carica mai un modello. Quello che non è convertito risponde NON_CONVERTITO, non una stima.
"""
module Esame

using Zlib_jll

include("nucleo.jl")

const TESTA = 4096
const NON_CONVERTITO = "non convertito"

# -- lettura ----------------------------------------------------------------------

le(b, i, n) = foldl((a, k) -> a | UInt64(b[i + k]) << 8k, 0:n-1; init = UInt64(0))      # i parte da 1
be(b, i, n) = foldl((a, k) -> a << 8 | UInt64(b[i + k]), 0:n-1; init = UInt64(0))
uguale(b, i, x) = length(b) >= i + length(x) - 1 && all(k -> b[i + k - 1] == x[k], eachindex(x))
uguale(b, i, x::AbstractString) = uguale(b, i, codeunits(x))
contiene(b, x) = findfirst(x, b) !== nothing
crc(b, da, n, c = UInt32(0)) = GC.@preserve b ccall((:crc32_z, libz), Culong, (Culong, Ptr{UInt8}, Csize_t), c, pointer(b, da), n) % UInt32

function leggi(f, pos, n)
    seek(f, pos)
    read(f, n)
end

# -- testo come lo vede Python ------------------------------------------------------

const SPAZI = Set(Char.([9:13; 28:32; 0x85; 0xa0; 0x1680; 0x2000:0x200a; 0x2028; 0x2029; 0x202f; 0x205f; 0x3000]))
const FINE_RIGA = Set(Char.([10, 11, 12, 13, 28, 29, 30, 0x85, 0x2028, 0x2029]))

utf8_ignore(b) = String(filter(isvalid, String(copy(b))))

"Le prime n righe di str.splitlines()."
function righe(s, n)
    out, buf, prec = String[], IOBuffer(), '\0'
    for c in s
        if c == '\n' && prec == '\r'
            prec = c
            continue
        end
        if c in FINE_RIGA
            push!(out, String(take!(buf)))
            length(out) == n && return out
        else
            print(buf, c)
        end
        prec = c
    end
    position(buf) > 0 && push!(out, String(take!(buf)))
    out
end

const RE_HTML = r"<html|<!doctype html"i
const RE_IMPORT = r"(*LF)^(import|from) \w+"m
const RE_POSTA = r"(*LF)^(From |Return-Path:|Received:|Subject:)"m
const RE_TITOLO = r"(*LF)^#{1,6} "m

function stima_testo(testa)
    s = lstrip(in(SPAZI), utf8_ignore(testa))
    inizio = first(s, 60)
    startswith(s, '{') || startswith(s, '[') ? "json" :
    startswith(s, '<') ? (occursin(RE_HTML, s) ? "html" : "xml") :
    startswith(s, "#!") ? (occursin("python", inizio) ? "python" : "shell") :
    occursin(RE_IMPORT, s) || occursin("def ", s) ? "python" :
    occursin(RE_POSTA, s) ? "eml" :
    occursin(RE_TITOLO, s) || occursin("](http", s) ? "markdown" :
    count(==(','), s) > 3 && '\n' in s && all(r -> isempty(r) || ',' in r, righe(s, 5)) ? "csv" : "text"
end

# -- contenitori ---------------------------------------------------------------------

"Nomi dei membri dalla directory centrale -> [(nome, metodo, crc, compressi, posizione)], o nothing se non è leggibile."
function membri_zip(f, size)
    size < 22 && return nothing
    coda0 = max(0, size - 22 - 65535)
    coda = leggi(f, coda0, size - coda0)
    k = length(coda) - 21
    if !(uguale(coda, k, UInt8[0x50, 0x4b, 5, 6]) && coda[k + 20] == 0 && coda[k + 21] == 0)
        r = findlast(UInt8[0x50, 0x4b, 5, 6], coda)
        (r === nothing || first(r) + 21 > length(coda)) && return nothing
        k = first(r)
    end
    fine = coda0 + k - 1
    dim, off = Int(le(coda, k + 12, 4)), Int(le(coda, k + 16, 4))
    spost = fine - dim - off
    if fine >= 20
        loc = leggi(f, fine - 20, 20)
        if uguale(loc, 1, UInt8[0x50, 0x4b, 6, 7])
            fine >= 76 || return nothing
            z = leggi(f, fine - 76, 56)
            if uguale(z, 1, UInt8[0x50, 0x4b, 6, 6])
                dim, off = Int(le(z, 41, 8)), Int(le(z, 49, 8))
                spost = fine - dim - off - 76
            end
        end
    end
    (off + spost < 0 || dim < 0) && return nothing
    d = leggi(f, off + spost, dim)
    out, i = Tuple{Vector{UInt8},Int,UInt32,Int,Int}[], 1
    while i <= dim
        i + 45 <= length(d) && uguale(d, i, UInt8[0x50, 0x4b, 1, 2]) || return nothing
        n, m, c = Int(le(d, i + 28, 2)), Int(le(d, i + 30, 2)), Int(le(d, i + 32, 2))
        nome = d[i + 46:min(end, i + 45 + n)]
        z = findfirst(==(0x00), nome)
        z === nothing || (nome = nome[1:z - 1])
        # come zipfile: versione richiesta oltre la 6.3, o nome dichiarato UTF-8 che non lo è, e l'archivio si rifiuta
        (d[i + 6] > 63 || (d[i + 9] & 0x08 != 0 && !isvalid(String, nome))) && return nothing
        push!(out, (nome, Int(le(d, i + 10, 2)), le(d, i + 16, 4) % UInt32, Int(le(d, i + 20, 4)), Int(le(d, i + 42, 4)) + spost))
        i += 46 + n + m + c
    end
    out
end

function tipo_zip(f, size)
    m = try membri_zip(f, size) catch; nothing end
    m === nothing && return "zip"
    nomi = Set(String(copy(x[1])) for x in m)
    alcuni(p) = any(p, nomi)
    if "[Content_Types].xml" in nomi
        return alcuni(startswith("word/")) ? "docx" : alcuni(startswith("xl/")) ? "xlsx" : alcuni(startswith("ppt/")) ? "pptx" : "zip"
    end
    if "mimetype" in nomi
        x = m[findlast(x -> x[1] == codeunits("mimetype"), m)]
        x[2] == 0 || return NON_CONVERTITO               # compresso: contro la norma ODF, serve inflate
        h = leggi(f, x[5], 30)
        dati = leggi(f, x[5] + 30 + Int(le(h, 27, 2)) + Int(le(h, 29, 2)), x[4])
        mt = length(dati) == x[4] && crc(dati, 1, length(dati)) == x[3] ? String(dati[1:min(end, 80)]) : ""
        occursin("opendocument.text", mt) && return "odt"
        occursin("opendocument.spreadsheet", mt) && return "ods"
        occursin("opendocument.presentation", mt) && return "odp"
    end
    "META-INF/MANIFEST.MF" in nomi && return "AndroidManifest.xml" in nomi ? "apk" : "jar"
    "AndroidManifest.xml" in nomi && return "apk"
    alcuni(endswith("data.pkl")) && alcuni(contains("/data/")) && return "pytorch"
    !isempty(nomi) && all(endswith(".npy"), nomi) && return "npz"
    "zip"
end

function tipo_mz(f, h)
    if length(h) >= 64
        off = Int(le(h, 61, 4))
        off >= 4 && uguale(leggi(f, off, 4), 1, "PE\0\0") && return "pe"
    end
    "dos-mz"
end

function safetensors(h, size)
    n = le(h, 1, 8)
    2 <= n <= 100_000_000 && n + 8 <= size && uguale(h, 9, "{")
end

function onnx(h)
    length(h) >= 8 && h[1] == 0x08 || return false
    b = [0x41 <= c <= 0x5a ? c + 0x20 : c for c in h[1:min(end, 256)]]
    contiene(b, codeunits("onnx")) || contiene(b, codeunits("pytorch")) || h[3] == 0x12
end

# -- tipo dal contenuto ----------------------------------------------------------------

function firma(f, h, size)
    in4(xs...) = any(x -> uguale(h, 1, x), xs)
    b(i) = length(h) >= i ? h[i] : 0x00
    uguale(h, 1, UInt8[0xff, 0xd8, 0xff]) ? "jpeg" :
    uguale(h, 1, b"\x89PNG\r\n\x1a\n") ? "png" :
    in4("GIF87a", "GIF89a") ? "gif" :
    in4("II*\0", "MM\0*") ? "tiff" :
    in4("BM") && size > 26 ? "bmp" :
    in4("RIFF") && uguale(h, 9, "WEBP") ? "webp" :
    in4("RIFF") && uguale(h, 9, "WAVE") ? "wav" :
    in4("RIFF") && uguale(h, 9, "AVI ") ? "avi" :
    uguale(h, 5, "ftyp") ? (any(m -> uguale(h, 9, m), ("heic", "heix", "mif1", "msf1")) ? "heic" : "mp4") :
    in4(UInt8[0x1a, 0x45, 0xdf, 0xa3]) ? "mkv" :
    in4("fLaC") ? "flac" :
    in4("OggS") ? "ogg" :
    in4("ID3") || (length(h) > 2 && h[1] == 0xff && h[2] & 0xe0 == 0xe0 && h[2] & 0x06 != 0) ? "mp3" :
    in4("%PDF-") ? "pdf" :
    in4("{\\rtf") ? "rtf" :
    in4("PK\x03\x04") ? tipo_zip(f, size) :
    in4(UInt8[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]) ? NON_CONVERTITO :        # OLE: serve olefile
    in4(UInt8[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) ? "7z" :
    in4("Rar!\x1a\x07\0", "Rar!\x1a\x07\x01\0") ? "rar" :
    in4(UInt8[0x1f, 0x8b]) ? "gzip" :
    in4("BZh") ? "bzip2" :
    in4(UInt8[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]) ? "xz" :
    uguale(h, 258, "ustar") && length(h) > 262 ? "tar" :
    in4("SQLite format 3\0") ? "sqlite" :
    in4(b"\x89HDF\r\n\x1a\n") ? "hdf5" :
    in4("GGUF") ? "gguf" :
    in4("!BDN") ? "pst" :
    in4(b"\x93NUMPY") ? "npy" :
    in4("MZ") ? tipo_mz(f, h) :
    in4("Creative Voice File\x1a") ? "voc" :
    uguale(h, 3, "-lh") && b(7) == UInt8('-') && b(6) in codeunits("01234567dx") && length(h) >= 21 && h[21] <= 2 ? "lzh" :
    in4(b"\x01\xcaCopyright (c) Genus Microprogramming") ? "pcxlib" :
    in4(b"\x7fELF") ? "elf" :
    in4(UInt8[0xcf, 0xfa, 0xed, 0xfe], UInt8[0xce, 0xfa, 0xed, 0xfe], UInt8[0xca, 0xfe, 0xba, 0xbe]) ? "macho" :
    in4(UInt8[0, 0, 1, 0]) ? "ico" :
    contiene(h[1:min(end, 32)], codeunits("OpenTimestamps")) ? "ots" :
    b(1) == 0x80 && length(h) > 2 && 2 <= h[2] <= 5 ? "pickle" :
    size >= 16 && safetensors(h, size) ? "safetensors" :
    onnx(h) ? "onnx" :
    in4("-----BEGIN PGP") ? "pgp" : nothing
end

"-> (certo, stima, entropia, stampabili): «certo» è provato dai byte, «stima» no, e i due restano separati."
function riconosci(percorso)
    size = filesize(percorso)
    open(percorso) do f
        h = read(f, TESTA)
        e, p = entropy(h), _ratio_printable(h)
        certo = firma(f, h, size)
        stima = certo !== nothing ? nothing : tre(p) >= 0.95 ? stima_testo(h) : tre(e) > 7.9 ? "random-like" : "binary"
        (; certo, stima, entropia = tre(e), stampabili = tre(p))
    end
end

"round(x, 3) come Python: arrotonda il valore esatto, non il prodotto già arrotondato."
tre(x) = Float64(round(BigInt, big(x) * 1000)) / 1000

include("struttura.jl")

end
