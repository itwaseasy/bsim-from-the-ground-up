#!/usr/bin/env python3
"""Replace Ghidra's FUN_<address> names in a DumpBSimFeatures file with the real
names from an unstripped copy of the binary.

Usage: name_funcs.py [--base 0x100000] app.unstripped app.tsv > app_named.tsv

--base is for ELF files linked at address 0 (PIE, shared libraries). nm shows their
addresses as linked, but Ghidra by default loads them at 0x100000 (0x10000 if 32-bit).
"""
import argparse
import subprocess
import sys

# nm symbol types: ifunc, local, weak, global. Least preferred first: if several names
# share an address, the last one wins. ifunc comes first because the code there is only the
# resolver that picks an implementation: strlen_ifunc describes it better than strlen.
FUNCTION_TYPES = "itWT"


def symbol_names(binary: str, base: int) -> dict[str, str]:
    """Map Ghidra default names (FUN_<addr>) to nm function names."""
    nm = subprocess.run(["nm", "--defined-only", binary],
                        capture_output=True, text=True, check=True)
    names = {}
    for wanted in FUNCTION_TYPES:
        for line in nm.stdout.splitlines():
            match line.split():
                case [addr, kind, name] if kind == wanted:
                    names[f"FUN_{int(addr, 16) + base:08x}"] = name
    return names


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Rename FUN_<address> functions using an unstripped binary's symbols.")
    parser.add_argument("binary", help="unstripped binary to read symbols from")
    parser.add_argument("features", help="DumpBSimFeatures output (TSV)")
    parser.add_argument("--base", type=lambda s: int(s, 0), default=0,
                        help="Ghidra's load address for a PIE or shared library, usually 0x100000")
    args = parser.parse_args()

    names = symbol_names(args.binary, args.base)
    unnamed = renamed = 0
    with open(args.features) as f:
        for line in f:
            entry, func, rest = line.split("\t", 2)
            unnamed += func.startswith("FUN_")
            renamed += func in names
            sys.stdout.write(f"{entry}\t{names.get(func, func)}\t{rest}")

    print(f"renamed {renamed} of {unnamed} FUN_ functions", file=sys.stderr)
    if unnamed and not renamed:
        sys.exit("no address matched: wrong binary, or --base needed (see --help)")


if __name__ == "__main__":
    main()
