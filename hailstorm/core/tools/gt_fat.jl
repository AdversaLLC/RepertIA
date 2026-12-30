# Ground-truth generator for FAT flatten scenarios (spec 008). Uses a real formatter (mkfs.fat)
# and a real FAT implementation (mtools); ground truth comes from mtools' own reports, never
# from Hailstorm's parser.
#
#   julia tools/gt_fat.jl OUTDIR --fat 16 --size-kib 32768 --spc 4 --files 300 --depth 4 \
#        --scenario move|move_churn|copydel --churn 0 --seed 1
#
# Writes OUTDIR/image.img and OUTDIR/truth.json. Licence: AGPL-3.0-or-later.

using Random, JSON3, SHA

function argval(args, key, default)
    i = findfirst(==(key), args)
    i === nothing ? default : args[i+1]
end

const MT = Dict("MTOOLS_SKIP_CHECK" => "1", "LC_ALL" => "C.UTF-8")
mt(cmd) = run(setenv(cmd, merge(ENV, MT)))
mtread(cmd) = read(setenv(cmd, merge(ENV, MT)), String)

"First cluster of each path, from mshowfat (\"::/a/b <5-7,9>\")."
function first_clusters(img, paths)
    out = Dict{String,Int}()
    for chunk in Iterators.partition(paths, 200)
        txt = mtread(`mshowfat -i $img $(collect(chunk))`)
        for line in split(txt, '\n'; keepempty = false)
            m = match(r"^(::.*?) <(\d+)", line)
            m === nothing || (out[m.captures[1]] = parse(Int, m.captures[2]))
        end
    end
    out
end

const WORDS = ["Reports", "Invoices", "Client A", "Client B", "Photos 2024", "Drafts", "code",
               "notes", "Archive", "old stuff", "Final versions", "tax", "Projects Q3", "misc",
               "Contracts", "scans", "My Documents", "backup", "src", "Legal"]
const EXTS = [".txt", ".md", ".csv", ".log", ".dat"]

function main(args)
    out = abspath(args[1]); mkpath(out)
    fat = parse(Int, argval(args, "--fat", "16"))
    sizek = parse(Int, argval(args, "--size-kib", "32768"))
    spc = parse(Int, argval(args, "--spc", "4"))
    nfiles = parse(Int, argval(args, "--files", "300"))
    depth = parse(Int, argval(args, "--depth", "4"))
    scen = argval(args, "--scenario", "move")
    churn = parse(Int, argval(args, "--churn", "0"))
    seed = parse(Int, argval(args, "--seed", "1"))
    rng = Xoshiro(seed)
    img = joinpath(out, "image.img"); isfile(img) && rm(img)
    host = mktempdir()
    mt(`mkfs.fat -C -F $fat -S 512 -s $spc -i $(string(seed; base=16, pad=8)) $img $sizek`)

    # folder tree under /Projects (names mix long and short to exercise long-name slots)
    dirs = ["/Projects"]
    mt(`mmd -i $img ::/Projects`)
    for i in 1:max(6, nfiles ÷ 12)
        parent = dirs[rand(rng, 1:length(dirs))]
        count(==('/'), parent) >= depth && continue
        name = rand(rng) < 0.5 ? "$(rand(rng, WORDS)) $i" : "d$(i)"
        p = parent * "/" * name
        mt(`mmd -i $img ::$p`); push!(dirs, p)
    end
    files = Dict{String,Any}[]
    used = Set{String}()
    for f in 1:nfiles
        d = dirs[rand(rng, 1:length(dirs))]
        base = rand(rng) < 0.15 ? "common" : (rand(rng) < 0.5 ? "File number $f" : "f$f")
        name = base * rand(rng, EXTS)
        p = d * "/" * name
        p in used && (name = base * "_$f" * rand(rng, EXTS); p = d * "/" * name)
        push!(used, p)
        size = rand(rng) < 0.2 ? rand(rng, 1:400) : rand(rng, 401:24000)
        tag = "HSGT|fid=$f|path=$p|"
        body = repeat(tag, cld(size, length(tag)))[1:size]
        hp = joinpath(host, "f$f"); write(hp, body)
        mt(`mcopy -i $img $hp ::$p`)
        push!(files, Dict{String,Any}("fid" => f, "before_path" => p, "size" => size,
                                      "sha256" => bytes2hex(sha256(body))))
    end
    fc = first_clusters(img, ["::" * f["before_path"] for f in files])
    dc = first_clusters(img, ["::" * d for d in dirs])
    for f in files
        f["before_cluster"] = fc["::" * f["before_path"]]
    end

    # flatten
    mt(`mmd -i $img ::/FLAT`)
    taken = Set{String}()
    for f in shuffle(rng, files)
        nm = basename(f["before_path"]); stem, ext = splitext(nm); k = 1
        while lowercase(nm) in taken
            nm = "$stem ($k)$ext"; k += 1
        end
        push!(taken, lowercase(nm))
        dst = "/FLAT/" * nm
        if scen == "copydel"
            hp = joinpath(host, "x"); isfile(hp) && rm(hp)
            mt(`mcopy -i $img ::$(f["before_path"]) $hp`)
            mt(`mdel -i $img ::$(f["before_path"])`)
            mt(`mcopy -i $img $hp ::$dst`)
        else
            mt(`mmove -i $img ::$(f["before_path"]) ::$dst`)
        end
        f["now_path"] = dst
    end
    for d in sort(dirs; by = d -> -count(==('/'), d))
        mt(`mrd -i $img ::$d`)
    end
    # later activity: create and delete files in a new folder
    if churn > 0
        mt(`mmd -i $img ::/CHURN`)
        full = false
        for r in 1:churn, k in 1:20
            full && break
            hp = joinpath(host, "c"); write(hp, rand(rng, UInt8, rand(rng, 200:(fat == 12 ? 3000 : 16000))))
            try
                mt(`mcopy -i $img $hp ::/CHURN/c$(r)_$k.bin`)
            catch
                full = true      # volume full: activity stops, as it would on a real disk
            end
        end
        lst = [l for l in split(mtread(`mdir -i $img -b ::/CHURN`), '\n') if endswith(l, ".bin")]
        for l in shuffle(rng, lst)[1:length(lst) ÷ 2]
            mt(`mdel -i $img $l`)
        end
    end
    nc = first_clusters(img, ["::" * f["now_path"] for f in files])
    for f in files
        f["now_cluster"] = nc["::" * f["now_path"]]
    end
    # live listing as mtools sees it (AC4)
    live = String[]
    for l in split(mtread(`mdir -i $img -/ -a -b ::/`), '\n'; keepempty = false)
        endswith(l, "/") || push!(live, l)
    end
    lc = first_clusters(img, live)
    livelist = [Dict("path" => replace(l, r"^::" => ""), "first_cluster" => get(lc, l, 0)) for l in live]
    truth = Dict("scenario" => scen, "fat" => fat, "size_kib" => sizek, "spc" => spc, "seed" => seed,
                 "churn_rounds" => churn, "files" => files,
                 "dirs" => [Dict("path" => d, "cluster" => dc["::" * d]) for d in dirs],
                 "live" => livelist,
                 "image_sha256" => bytes2hex(open(sha256, img)))
    open(io -> JSON3.pretty(io, truth), joinpath(out, "truth.json"), "w")
    rm(host; recursive = true)
    println("wrote $img ($(length(files)) files, $(length(dirs)) folders, scenario $scen, churn $churn)")
end

main(ARGS)
