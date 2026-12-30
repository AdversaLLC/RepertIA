# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Hailstorm contributors
# Funzioni pure di src/custodian/identify.py: stessi risultati, anche dove Python e Julia si comportano in modo diverso.

# data-table: le classi e le estensioni di CLASSES in identify.py
const CLASSI = Dict{String,Tuple{String,Vector{String}}}(
    "jpeg" => ("Images", ["jpg", "jpeg"]), "png" => ("Images", ["png"]), "gif" => ("Images", ["gif"]),
    "tiff" => ("Images", ["tif", "tiff"]), "bmp" => ("Images", ["bmp"]), "webp" => ("Images", ["webp"]),
    "heic" => ("Images", ["heic", "heif"]), "ico" => ("Icons", ["ico"]), "svg" => ("Images", ["svg"]),
    "pdf" => ("Documents", ["pdf"]), "docx" => ("Documents", ["docx"]), "xlsx" => ("Spreadsheets", ["xlsx"]),
    "pptx" => ("Presentations", ["pptx"]), "odt" => ("Documents", ["odt"]), "ods" => ("Spreadsheets", ["ods"]),
    "odp" => ("Presentations", ["odp"]), "doc" => ("Documents", ["doc"]), "xls" => ("Spreadsheets", ["xls"]),
    "ppt" => ("Presentations", ["ppt"]), "msg" => ("Email", ["msg"]), "rtf" => ("Documents", ["rtf"]),
    "eml" => ("Email", ["eml"]), "mbox" => ("Email", ["mbox"]), "pst" => ("Email", ["pst"]),
    "zip" => ("Archives", ["zip"]), "7z" => ("Archives", ["7z"]), "rar" => ("Archives", ["rar"]),
    "gzip" => ("Archives", ["gz", "tgz"]), "bzip2" => ("Archives", ["bz2"]), "xz" => ("Archives", ["xz"]),
    "tar" => ("Archives", ["tar"]), "jar" => ("Archives", ["jar"]), "apk" => ("Archives", ["apk"]),
    "mp4" => ("Video", ["mp4", "m4v", "m4a", "mov", "3gp"]), "avi" => ("Video", ["avi"]), "mkv" => ("Video", ["mkv", "webm"]),
    "mp3" => ("Audio", ["mp3"]), "wav" => ("Audio", ["wav"]), "flac" => ("Audio", ["flac"]), "ogg" => ("Audio", ["ogg", "oga"]),
    "sqlite" => ("Databases", ["db", "sqlite", "sqlite3"]), "hdf5" => ("AI-Models", ["h5", "hdf5"]),
    "gguf" => ("AI-Models", ["gguf"]), "safetensors" => ("AI-Models", ["safetensors"]), "onnx" => ("AI-Models", ["onnx"]),
    "pytorch" => ("AI-Models", ["pt", "pth", "bin"]), "pickle" => ("AI-Models", ["pkl", "pickle"]),
    "npy" => ("AI-Models", ["npy"]), "npz" => ("AI-Models", ["npz"]),
    "voc" => ("Audio", ["voc"]), "lzh" => ("Archives", ["lzh", "lha"]), "pcxlib" => ("Images", ["pcl"]),
    "dos-mz" => ("Executables", ["exe", "ovl", "com", "sys"]),
    "pe" => ("Executables", ["exe", "dll", "sys"]), "elf" => ("Executables", ["so", "elf", ""]), "macho" => ("Executables", ["dylib", ""]),
    "python" => ("Code", ["py"]), "javascript" => ("Code", ["js", "mjs"]), "shell" => ("Code", ["sh"]),
    "json" => ("Data", ["json"]), "xml" => ("Data", ["xml"]), "html" => ("Documents", ["html", "htm"]),
    "csv" => ("Data", ["csv"]), "markdown" => ("Text", ["md"]), "text" => ("Text", ["txt", "log"]),
    "ots" => ("Attestations", ["ots"]), "pgp" => ("Attestations", ["asc", "gpg", "sig"]),
    "unknown" => ("_UNKNOWN", String[]))

function _ratio_printable(b)
    isempty(b) && return 0.0
    count(c -> 32 <= c < 127 || c == 9 || c == 10 || c == 13, b) / length(b)
end

"Entropia in bit per byte. La somma è compensata (Neumaier) come sum() di Python 3.12 e successivi."
function entropy(b)
    isempty(b) && return 0.0
    conti = zeros(Int, 256)
    for c in b
        conti[c + 1] += 1
    end
    n, s, comp = length(b), 0.0, 0.0
    for c in conti
        c == 0 && continue
        x = (c / n) * log2(c / n)
        t = s + x
        comp += abs(s) >= abs(x) ? (s - t) + x : (x - t) + s
        s = t
    end
    -(s + comp)
end

class_for(t) = t == "random-like" ? "_ENCRYPTED_OR_COMPRESSED" : get(CLASSI, t, CLASSI["unknown"])[1]

# «İ» in Python diventa due caratteri: qui si fa lo stesso, altrimenti «gİf» passerebbe per «gif»
minuscole(s) = lowercase(replace(s, 'İ' => "i̇"))

function ext_mismatch(t, ext)
    (!haskey(CLASSI, t) || t in ("text", "binary", "unknown") || isempty(ext)) && return false
    e = lstrip(minuscole(ext), '.')
    t == "pytorch" && e == "zip" && return false
    t == "zip" && e in ("docx", "xlsx", "pptx", "odt", "ods", "odp", "jar", "apk") && return false
    !(e in CLASSI[t][2])
end
