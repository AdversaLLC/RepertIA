# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Hailstorm contributors
# Uso: julia --project=julia/Regole julia/Regole/decidi.jl swi|scryer < casi.tsv > motivi.tsv
include("src/Regole.jl")
function main()
    kb = Regole.base(Symbol(ARGS[1]))
    for r in eachline(stdin)
        t, b, s, p, c, e, st = split(r, '\t')
        println(join(Regole.motivi(kb, t, parse(Int, b), s, isempty(p) ? nothing : p, c == "1", e, parse(Float64, st)), ','))
    end
end
main()
