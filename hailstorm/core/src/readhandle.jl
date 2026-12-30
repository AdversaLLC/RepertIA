# Read-only access to the image. Plugins receive a RegionHandle and can only read inside it:
# there is no write method and no path to reopen the file (council, Rosa).

struct ImageHandle
    io::IOStream
    size::Int
    sha256::String
    lock::ReentrantLock
end

function open_image(path::AbstractString)
    isfile(path) || error("not a file: $path")
    io = open(path, "r")          # read-only open; the file is never opened for writing
    sha = open(p -> bytes2hex(sha256(p)), path, "r")
    ImageHandle(io, filesize(path), sha, ReentrantLock())
end
Base.close(h::ImageHandle) = close(h.io)

struct RegionHandle
    img::ImageHandle
    start::Int
    len::Int
end
whole(h::ImageHandle) = RegionHandle(h, 0, h.size)
subregion(r::RegionHandle, off::Integer, len::Integer) =
    RegionHandle(r.img, r.start + off, max(0, min(len, r.len - off)))

"""
    read_at(r, off, n) -> Vector{UInt8}

Bytes [off, off+n) of the region; shorter at the region's end, empty outside it. Never throws on
a range from damaged metadata.
"""
function read_at(r::RegionHandle, off::Integer, n::Integer)
    (off < 0 || n <= 0 || off >= r.len) && return UInt8[]
    n = min(Int(n), r.len - Int(off), 64 * 1024 * 1024)   # cap one read at 64 MiB
    lock(r.img.lock) do
        seek(r.img.io, r.start + off)
        read(r.img.io, n)
    end
end
image_offset(r::RegionHandle, off::Integer) = r.start + Int(off)
