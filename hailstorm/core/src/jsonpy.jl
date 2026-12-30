# Canonical JSON identical to Python's json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
# for the value types the ledger uses (String, Integer, Bool, nothing, Dict, Vector).
# The custody ledger's hash covers this text, so it must match recsort.py byte for byte.

function pyjson_string(io::IO, s::AbstractString)
    print(io, '"')
    for c in s
        u = UInt32(c)
        if c == '"'
            print(io, "\\\"")
        elseif c == '\\'
            print(io, "\\\\")
        elseif c == '\n'
            print(io, "\\n")
        elseif c == '\r'
            print(io, "\\r")
        elseif c == '\t'
            print(io, "\\t")
        elseif c == '\b'
            print(io, "\\b")
        elseif c == '\f'
            print(io, "\\f")
        elseif u < 0x20 || u > 0x7e
            if u < 0x10000
                print(io, "\\u", string(u; base = 16, pad = 4))
            else  # surrogate pair, as Python writes it
                v = u - 0x10000
                print(io, "\\u", string(0xd800 + (v >> 10); base = 16, pad = 4),
                          "\\u", string(0xdc00 + (v & 0x3ff); base = 16, pad = 4))
            end
        else
            print(io, c)
        end
    end
    print(io, '"')
end

pyjson(io::IO, x::AbstractString) = pyjson_string(io, x)
pyjson(io::IO, x::Bool) = print(io, x ? "true" : "false")
pyjson(io::IO, x::Integer) = print(io, x)
pyjson(io::IO, ::Nothing) = print(io, "null")
function pyjson(io::IO, x::AbstractDict)
    print(io, '{')
    for (i, k) in enumerate(sort!(collect(String.(keys(x)))))
        i > 1 && print(io, ',')
        pyjson_string(io, k)
        print(io, ':')
        pyjson(io, x[k])
    end
    print(io, '}')
end
function pyjson(io::IO, x::AbstractVector)
    print(io, '[')
    for (i, v) in enumerate(x)
        i > 1 && print(io, ',')
        pyjson(io, v)
    end
    print(io, ']')
end
pyjson(x) = sprint(pyjson, x)
