#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Turn rustc's assembly into what the kernel build expects: kasm.py in out target

Resolves the GOT and PLT (a module has neither), uses the kernel's return
macro, merges the per-function sections. Refuses anything that must not appear
in a kernel module: indirect branches (retpolines, IBT, CFI), vector registers
outside of our own inline assembly, and large stack frames.
"""
import re
import sys

MAX_FRAME = 1280     # the kernel itself warns at 2048
LIBCALLS = {"memcpy", "memmove", "memset", "memcmp", "bcmp"}
SAVED = {"rbx": "ebx|bx|bl|bh", **{f"r{i}": f"r{i}d|r{i}w|r{i}b" for i in range(12, 16)}}


def direct_calls(fn):
    """LLVM keeps the address of a library function it calls repeatedly in a
    callee-saved register. Find out which function that is at every indirect
    call, by data flow over the whole function, and call it directly."""
    label = {m[1]: i for i, l in enumerate(fn) if (m := re.match(r"(\.L\w+):", l))}
    state = [None] * len(fn)        # register -> symbol, known on entry of the line
    work = [(0, {})]
    while work:
        i, s = work.pop()
        while i < len(fn):
            if state[i] is not None:
                merged = {r: v for r, v in state[i].items() if s.get(r) == v}
                if merged == state[i]:
                    break
                s = merged
            state[i], s, l = dict(s), dict(s), fn[i].strip()
            m = re.match(r"leaq\s+(\w+)\(%rip\), %(\w+)$", l)
            if m and m[1] in LIBCALLS and m[2] in SAVED:
                s[m[2]] = m[1]
            elif not re.match(r"(call|jmp|push|cmp|test)", l):
                for r in list(s):   # written to, as the last operand or in a way we need not understand
                    if re.search(rf"%({r}|{SAVED[r]})$", l) or re.match(r"(xchg|cmpxchg|xadd|pop|leave)", l):
                        del s[r]
            j = re.match(r"j\w+\s+(\.L\w+)$", l)
            if j and j[1] in label:
                work.append((label[j[1]], s))
            if re.match(r"(jmp|ret|RET|ud2)", l):
                break
            i += 1
    for i, l in enumerate(fn):
        m = re.match(r"\s*callq?\s+\*%(\w+)$", l)
        if m and state[i] and m[1] in state[i]:
            fn[i] = f"\tcallq\t{state[i][m[1]]}"
    return fn


def main(src, dst, target):
    x86 = target.startswith("x86")
    lines, skip = [], False
    for l in open(src):
        l = l.rstrip()
        if re.match(r"\s*\.(section|text|data|bss)\b", l):
            skip = ".debug_" in l
        if skip:
            continue
        if re.match(r"\s*\.(ascii|asciz|string)\b", l):
            lines.append(l)
            continue
        if l.strip() in ("#APP", "#NO_APP", "//APP", "//NO_APP"):
            continue
        l = re.sub(r"\s*#.*$" if x86 else r"\s*//.*$", "", l)
        s = l.strip()
        if not s or re.match(r"\.(file|loc|ident|cfi_\w+|addrsig|addrsig_sym)\b", s):
            continue
        if x86:
            l = re.sub(r"(call|jmp)q?\s+\*(\S+)@GOTPCREL\(%rip\)", r"\1\t\2", l)
            l = re.sub(r"movq\s+(\S+)@GOTPCREL\(%rip\)\s*,", r"leaq\t\1(%rip),", l)
            l = l.replace("@PLT", "")
            if s in ("retq", "ret"):
                l = "\tRET"
        l = re.sub(r"\.prefalign\b.*", ".p2align\t4", l)  # newer than most assemblers
        l = re.sub(r"^(\s*\.section\s+)\.data\.rel\.ro[^,]*", r"\1.data", l)
        l = re.sub(r"^(\s*\.section\s+)\.(text|data|bss)\.[^,]*", r"\1.\2", l)
        l = re.sub(r"^(\s*\.section\s+)\.rodata\b.*", r'\1.rodata,"a",' + ("@" if x86 else "%") + "progbits", l)
        lines.append(l)

    out, bad, fn, name = [], [], None, ""
    for l in lines:
        if m := re.match(r"(\w[\w.$]*):", l):
            name = m[1]
            fn = [l]
            continue
        if fn is None:
            out.append(l)
            continue
        fn.append(l)
        if re.match(r"\s*\.(size|section|text|data)\b", l):
            out += direct_calls(fn) if x86 else fn
            fn = None
    out += fn or []

    name = ""
    for l in out:
        s = l.strip()
        if re.match(r"\.(ascii|asciz|string)\b", s):
            continue
        if m := re.match(r"(\w[\w.$]*):", l):
            name = m[1]
        why = None
        if x86:
            if re.match(r"(call|jmp)q?\s+\*", s):
                why = "indirect branch"
            elif "@GOT" in s:
                why = "GOT reference"
            elif "%xmm" in s:
                why = "SSE register"
            elif (m := re.match(r"subq\s+\$(\d+), %rsp", s)) and int(m[1]) > MAX_FRAME:
                why = "stack frame too large"
        else:
            if re.match(r"(blr|br)\s", s):
                why = "indirect branch"
            elif ":got" in s:
                why = "GOT reference"
            elif not s.startswith(".") and re.search(r"\b[vqd]\d+\b", s):
                why = "vector register"
            elif (m := re.match(r"sub\s+sp, sp, #(\d+)", s)) and int(m[1]) > MAX_FRAME:
                why = "stack frame too large"
        if why:
            bad.append(f"wg_tcp: {name}: {why}: {s}")
    if bad:
        sys.exit("\n".join(bad[:20]))

    # objtool wants to see that this does not return
    for i in range(len(out) - 1, -1, -1):
        if re.match(r"\s*(callq?|jmp|b|bl)\s+k_panic$", out[i]):
            out[i] = ("\tcallq\tk_panic\n\tud2" if x86 else "\tbl\tk_panic\n\tbrk\t#0x1")

    head = ["/* SPDX-License-Identifier: GPL-2.0 */",
            "/* Generated by core/build.sh from core/src, do not edit. */",
            "#include <linux/linkage.h>"]
    if x86:
        head += ["#ifndef RET", "#define RET ret", "#endif",
                 "#ifdef CONFIG_UML\t/* modules may be out of reach of the kernel, see shim.c */"]
        head += [f"#define {f} wgt_{f}" for f in sorted(LIBCALLS)] + ["#endif"]
    with open(dst, "w") as f:
        f.write("\n".join(head + out) + "\n")


main(*sys.argv[1:])
