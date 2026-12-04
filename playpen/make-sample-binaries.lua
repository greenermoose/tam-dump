local function bytes(count)
    local result = {}
    for value = 0, count - 1 do
        result[#result + 1] = string.char(value)
    end
    return table.concat(result)
end

local directory = assert(arg[1], "expected output directory")
local function write(name, ...)
    local file = assert(io.open(directory .. "/" .. name, "wb"))
    assert(file:write(...))
    assert(file:close())
end

-- Little-endian uint32 0x12345678, uint64 0xdeadbeefcafebabe and 42,
-- and the IEEE 754 binary32 representation of 3.14159.
local header = "\120\086\052\018\190\186\254\202\239\190\173\222" ..
    "\042\000\000\000\000\000\000\000\208\015\073\064"
write("sample.bin", "TAMDUMP\0", header, ("\0"):rep(64),
    "Hello from Tamlinux! Testing tam-dump in tam-last and kernel VT.\n",
    ("Repeating block!"):rep(6), bytes(256))

local base = "TAMDUMP DIFF SAMPLE\n" .. bytes(64) .. ("\0"):rep(32)
write("sample-diff-a.bin", base)
write("sample-diff-b.bin", base:sub(1, 3), "X", base:sub(5, 20),
    "INSERTED", base:sub(21))
