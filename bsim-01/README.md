# Part 1: how Ghidra's analysis affects the matching

```
demo.c                  the "library", 6 small functions
main.c                  a program that uses it
DumpBSimFeatures.java   writes the BSim features of every function to a file
CompareBSim.java        compares functions from 2 such files with BSim's own code
ShowProgramFacts.java   prints what Ghidra knows about memory blocks and functions
PrintC.java             prints the decompiled C of a function
name_funcs.py           puts the real names back into the features of a stripped binary
```

## How to run

You need gcc on x86-64 Linux, Ghidra 12.2 and Python 3.10 or newer. Like in the post, the commands expect this folder in `~/bsim-01` and Ghidra in `./ghidra`.

Build the binaries:

```bash
PIN="-O2 -fno-stack-clash-protection -fcf-protection=none -U_FORTIFY_SOURCE -fno-asynchronous-unwind-tables"
gcc $PIN -fPIC -c ~/bsim-01/demo.c -o demo.o
gcc $PIN -static -o app ~/bsim-01/main.c demo.o
cp app app.unstripped && strip app
```

Import both files into Ghidra and compare them:

```bash
headless() { ./ghidra/support/analyzeHeadless proj demo -scriptPath ~/bsim-01 "$@"; }

mkdir -p proj
headless -import demo.o -postScript DumpBSimFeatures.java demo_o.tsv
headless -import app    -postScript DumpBSimFeatures.java app.tsv

python3 ~/bsim-01/name_funcs.py app.unstripped app.tsv > app_named.tsv
headless -readOnly -postScript CompareBSim.java demo_o.tsv app_named.tsv \
    name_len die checked_div hash_name next_id report
```

`DumpBSimFeatures.java` can also change what Ghidra knows before it computes the features, for example mark a function as non-returning or forget its prototype. All the options are described at the top of the script. Always use them together with `-process <file> -noanalysis -readOnly`, otherwise the change is saved into the project.

## If your addresses are different

I built the binaries on Debian 13.8 with gcc 14.2, binutils 2.44 and glibc 2.41 (`libc6-dev` 2.41-12+deb13u6). Another glibc version moves some functions in `app`, so the addresses can be different from the ones in the post. To find a function in your build, look into `app_named.tsv`:

```bash
grep -w checked_div app_named.tsv | cut -f1,2
```
