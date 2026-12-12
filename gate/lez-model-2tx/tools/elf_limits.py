# Re-implements lee/program_loader/src/lib.rs:140-165 (segment_count, loadable_memory)
# at LEZ 347821138182b9daf09b5a8472ef003d959f51b2 and checks the caps at :19,:27,:30.
import struct, sys, hashlib
MAX_PROGRAM_SEGMENTS, MAX_SEGMENT_DATA_LEN, MAX_LOAD_SEGMENTS, MAX_LOADABLE_MEMORY = 20, 96*1024, 8, 4 << 20
for path in sys.argv[1:]:
    elf = open(path, 'rb').read()
    table, = struct.unpack_from('<I', elf, 28); entry_len, = struct.unpack_from('<H', elf, 42); n, = struct.unpack_from('<H', elf, 44)
    segs = mem = 0
    for i in range(n):
        h = table + i * entry_len
        if struct.unpack_from('<I', elf, h)[0] == 1:
            segs += 1; mem += struct.unpack_from('<I', elf, h + 20)[0]
    count = -(-len(elf) // MAX_SEGMENT_DATA_LEN)
    print(f"{path}\n  bytes {len(elf)} sha256 {hashlib.sha256(elf).hexdigest()}\n  segment accounts {count}/{MAX_PROGRAM_SEGMENTS}  PT_LOAD {segs}/{MAX_LOAD_SEGMENTS}  loadable {mem}/{MAX_LOADABLE_MEMORY} ({100*mem/MAX_LOADABLE_MEMORY:.2f}%)  ok={count<=MAX_PROGRAM_SEGMENTS and segs<=MAX_LOAD_SEGMENTS and mem<=MAX_LOADABLE_MEMORY}")
