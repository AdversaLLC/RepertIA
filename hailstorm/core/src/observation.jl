# Observation: the only thing a plugin may emit (council, Theo). Folder links and versions are
# derived from Observations; plugins never assert a path or a tier.

const INTEGRITY = ("pass", "fail", "not checked")

struct Observation
    id::String                   # deterministic: hash of plugin, structure, offset, length, assertion
    plugin::String
    plugin_version::String
    structure::String            # e.g. "fat.dirent", "fat.orphan_dir"
    image_sha256::String
    offset::Int                  # byte offset in the image
    length::Int
    integrity::String            # pass | fail | not checked
    integrity_note::String
    identity::String             # namespaced key, e.g. "fat:<volume>:clus:1234"
    order_anchor::String         # USN, LSN, xid, or "none"
    assertion::Dict{String,Any}  # what the bytes say, nothing more
    contradicts::Vector{String}
end

struct ObservationError <: Exception
    msg::String
end
Base.showerror(io::IO, e::ObservationError) = print(io, "ObservationError: ", e.msg)

"""
    make_observation(; plugin, plugin_version, structure, image_sha256, offset, length,
                     integrity, identity, assertion, integrity_note="", order_anchor="none")

Builds and validates an Observation; throws ObservationError on a missing or invalid field (AC1).
"""
function make_observation(; plugin, plugin_version, structure, image_sha256, offset, length,
                          integrity, identity, assertion, integrity_note = "",
                          order_anchor = "none", contradicts = String[])
    o = Observation("", String(plugin), String(plugin_version), String(structure),
                    String(image_sha256), Int(offset), Int(length), String(integrity),
                    String(integrity_note), String(identity), String(order_anchor),
                    Dict{String,Any}(String(k) => v for (k, v) in assertion),
                    String.(contradicts))
    validate(o)
    id = "o" * bytes2hex(sha256(pyjson(Dict{String,Any}(
        "p" => o.plugin, "s" => o.structure, "off" => o.offset, "len" => o.length,
        "a" => o.assertion))))[1:16]
    Observation(id, o.plugin, o.plugin_version, o.structure, o.image_sha256, o.offset,
                o.length, o.integrity, o.integrity_note, o.identity, o.order_anchor,
                o.assertion, o.contradicts)
end

function validate(o::Observation)
    for (name, v) in (("plugin", o.plugin), ("plugin_version", o.plugin_version),
                      ("structure", o.structure), ("identity", o.identity),
                      ("order_anchor", o.order_anchor))
        isempty(v) && throw(ObservationError("$name is empty"))
    end
    occursin(r"^[0-9a-f]{64}$", o.image_sha256) || throw(ObservationError("image_sha256 is not a SHA-256"))
    o.offset >= 0 || throw(ObservationError("offset < 0"))
    o.length > 0 || throw(ObservationError("length must be > 0"))
    o.integrity in INTEGRITY || throw(ObservationError("integrity must be pass, fail or not checked"))
    isempty(o.assertion) && throw(ObservationError("assertion is empty"))
    for v in values(o.assertion)
        v isa Union{AbstractString,Integer,Bool,Nothing} ||
            throw(ObservationError("assertion values must be strings, integers, booleans or null"))
    end
    o
end

function obs_dict(o::Observation)
    Dict{String,Any}("id" => o.id, "plugin" => o.plugin, "plugin_version" => o.plugin_version,
        "structure" => o.structure, "image_sha256" => o.image_sha256, "offset" => o.offset,
        "length" => o.length, "integrity" => o.integrity, "integrity_note" => o.integrity_note,
        "identity" => o.identity, "order_anchor" => o.order_anchor,
        "assertion" => o.assertion, "contradicts" => o.contradicts)
end
