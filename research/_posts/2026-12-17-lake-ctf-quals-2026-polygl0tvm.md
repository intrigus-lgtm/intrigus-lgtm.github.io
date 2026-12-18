---
layout: isl-research-post
title: "Lake CTF Quals 2026 – polygl0tVM – Writeup"
excerpt: "How to solve the polygl0tVM challenge from Lake CTF Quals 2026 by using the big hammer (Binary Ninja plugin)."
---

# Lake CTF Quals 2026 – polygl0tVM – Writeup
*TLDR: Using the big hammer (Binary Ninja) to understand four rounds of XORs, scrambles, and transformations implemented in a small VM.* \
Flag: `EPFL{polygl0ts_vm_h4h4_g37_i7??}`.

For this challenge, we are just given a single `chall.jar` file [^java].

[^java]: I initially wanted to look at the three (at the time) pwn challenges, but went "shopping" for challenges after I realized that all three are kernel PWN; ultimately, this challenge caught my eye because I'm somewhat of a Java fan :D

A Java application. So we can decompile it, find the flag check, and reverse it.

Well, almost. The Java application implements a VM, some of its instructions are implemented in a native library, and some of *those* are implemented in Python.

The name is not lying.

## Analyzing the Application

Armed with [Vineflower 1.12.0](https://github.com/Vineflower/vineflower/releases/tag/1.12.0), we can decompile the JAR:

```shell
$ java -jar vineflower-1.12.0.jar chall.jar out-chall
```

The interesting files are:

- `polygl0tVM.java`: the VM interpreter.
- `polygl0tVM.so`: the native methods used for some instructions.
- `prog.bin`: the actual flag checker.

### polygl0tVM.java

The interpreter itself is fairly small. It has eight 32-bit registers, 1024 bytes of memory, a program counter, a comparison flag, and a separate stack with room for 64 return addresses.

On startup, it copies `prog.bin` into memory and starts executing at address zero.

Most instructions are four bytes long:

```text
+--------+-----------+-----------+-----------+
| opcode | operand 0 | operand 1 | operand 2 |
+--------+-----------+-----------+-----------+
   1 B       1 B         1 B         1 B
```

Register indices are masked with `& 7`. Depending on the instruction, the operands can also contain a signed 8-bit immediate or a little-endian 16-bit jump target.

There is one exception to the four-byte instruction size: opcode `0x01` loads a 32-bit immediate from the *next* four bytes. That instruction is therefore eight bytes long.

The Java code handles branches, calls, returns, and input/output directly. Arithmetic is a bit less helpful:

```java
case x0b:
   this.regs[var2] = polygl0tVM.f0(this.regs[var3], this.regs[var4]);
   break;
case x0f:
   this.regs[var2] = polygl0tVM.f3(this.regs[var3], this.regs[var4]);
   break;
```

And the implementations?

```java
static native int f0(int var0, int var1);
static native int f3(int var0, int var1);
```

Great.

There are thirteen such methods, `f0` through `f12`. The first eight work on integers or individual bytes. The remaining five take a `byte[]` and an `int[]`, and return a new `byte[]`.

### polygl0tVM.so

The static initializer extracts `polygl0tVM.so` from the JAR into a temporary file and loads it using `System.load()`.

Time to open the library in Ghidra[^ghidra].

[^ghidra]: I still mostly use Ghidra, but always wanted to play around with Binja's API for defining new architectures as well :)

#### Where Are the JNI Functions?

Java calls native code through the [Java Native Interface (JNI)](https://docs.oracle.com/en/java/javase/17/docs/specs/jni/design.html). One way to bind a native method is to export a function whose name encodes the Java class and method, such as `Java_polygl0tVM_f0`.

There are no such exports here:

```shell
$ nm -D --defined-only polygl0tVM.so
0000000000001b45 T JNI_OnLoad
```

So how does the JVM know which function to call for `f0`?

JNI also supports **explicit registration**. Instead of looking up each method by an exported name, the native library can tell the JVM which function pointer belongs to which Java method.

When `System.load()` loads the library, the JVM calls its `JNI_OnLoad` function. With the JNI types[^jni] applied and the variables renamed, it looks like this:

```c
jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    JNIEnv *env;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK)
        return JNI_ERR;

    jclass cls = (*env)->FindClass(env, "polygl0tVM");
    if (cls == NULL)
        return JNI_ERR;

    if ((*env)->RegisterNatives(env, cls, methods, 13) < 0)
        return JNI_ERR;

    return JNI_VERSION_1_6;
}
```

[^jni]: I just used [extremecoders-re/ghidra-jni](https://github.com/extremecoders-re/ghidra-jni) to help with understanding the JNI functions in Ghidra.

`0x10006`, the constant used in the binary, is `JNI_VERSION_1_6`.

`GetEnv` gives us the current thread's JNI environment. `FindClass` finds the `polygl0tVM` class. Finally, [`RegisterNatives`](https://docs.oracle.com/en/java/javase/17/docs/specs/jni/functions.html#registernatives) associates thirteen entries in a table with native methods declared by that class.

Each entry has this layout:

```c
typedef struct {
    char *name;
    char *signature;
    void *fnPtr;
} JNINativeMethod;
```

We don't _really_ care about the specifics, but this easily allows us to match native functions to their Java declarations.

Once we spend a little time with the binary, we can determine the operations performed by each native method.

| Method | Operation |
| --- | --- |
| `f0` | 32-bit addition |
| `f1` | 32-bit subtraction |
| `f2` | 32-bit multiplication |
| `f3` | XOR |
| `f4` | 32-bit rotate left |
| `f5` | 32-bit rotate right |
| `f6` | Read one byte from a Java array |
| `f7` | Write the low eight bits of an integer to a Java array |

#### Surprise, Python

The remaining methods are wrappers around a common helper, which I named `run_python_fun`.

This helper initializes the CPython runtime, loads an embedded code object using `PyMarshal_ReadObjectFromString`, and executes it using `PyEval_EvalCode`.

So we have Java interpreting a custom VM, calling native code, calling Python.

Before executing the Python code, the helper prepares three variables:

- `a`: a Python `bytes` object containing the `byte[]` from Java.
- `b`: a zero-filled `bytearray` of the same length.
- `c`: a Python list containing the `int[]` from Java.

After execution, it reads `b`, copies it into a new Java `byte[]`, and returns that array.

The shared library depends on `libpython3.13.so.1.0`, and the embedded code objects use Python 3.13 bytecode. As those are marshalled code objects, we cannot directly feed them to Python decompilers as they expect complete `.pyc` files with headers[^rtfm].

[^rtfm]: Actually, with `pycdc` this is possible, but I only realized this while writing this post 🫠

I guess this is the first time I've visited Stack Overflow in a while, but it still [answered my question](https://stackoverflow.com/questions/73439775/how-to-convert-marshall-code-object-to-pyc-file/73454818#73454818) about creating valid `.pyc` files from code objects.

```python
import dis
import marshal
from importlib._bootstrap_external import _code_to_timestamp_pyc
from pathlib import Path
from zipfile import ZipFile

with ZipFile("chall.jar") as jar:
    library = jar.read("polygl0tVM.so")

blobs = {
    "f8":  (0x23c0, 0xcb),
    "f9":  (0x2540, 0xb4),
    "f10": (0x2000, 0x1d2),
    "f11": (0x21e0, 0x1ca),
    "f12": (0x24a0, 0x81),
}

for name, (offset, size) in blobs.items():
    code = marshal.loads(library[offset:offset + size])
    print(f"--- {name} ---")
    dis.dis(code)
    Path(f"{name}.pyc").write_bytes(_code_to_timestamp_pyc(code))
```

Save this as `extract.py` and run it next to `chall.jar` like this:

```shell
$ uv run --python 3.13 extract.py
```

With [pycdc](https://github.com/zrax/pycdc), we can ask it to turn the bytecode back into Python:

```shell
$ pycdc f8.pyc
$ pycdc f9.pyc
```

The offsets above are file offsets in the original library. The operations turn out to be quite small. For `f8`, the Python code is equivalent to:

```python
for i in range(len(a)):
    b[c[i]] = a[i]
```

And `f9` is just:

```python
b[:] = a.translate(bytes(c))
```

In other words, `f8` moves bytes to new positions, while `f9` substitutes byte values using a 256-byte lookup table. Those are two different operations, despite both taking a "table".

For completeness, the other three methods implement:

| Method | Operation |
| --- | --- |
| `f10` | Modular exponentiation: `pow(x, exponent, modulus)` |
| `f11` | Modular multiplication: `(x * multiplier) % modulus` |
| `f12` | Byte reversal: `b[:] = a[::-1]` |

I have no idea why the VM includes `f10`, `f11`, and `f12`, since the flag checker never uses them; maybe bait for LLMs?

### Attack Plan

At this point, we know what the VM instructions do. What we don't know yet is what `prog.bin` does with them.

We could write a small disassembler and read the bytecode. We could also add tracing to the Java interpreter[^tracing].

Or we could write a Binary Ninja architecture plugin!

I went with the last option. This was not necessary, but it was a good excuse to learn how to lift a custom architecture :D

[^tracing]: I ultimately did add some tracing to the Java interpreter.

## Binary Ninja Plugin

Binary Ninja needs three main things from an [architecture plugin](https://api.binary.ninja/binaryninja.architecture-module.html):

- `get_instruction_info`: instruction lengths and control-flow information.
- `get_instruction_text`: the displayed disassembly.
- `get_instruction_low_level_il`: what the instruction actually does, expressed in Low Level IL.

The first two give us a disassembler. The third lets Binary Ninja analyze the program and produce higher-level output[^tutorials].

[^tutorials]: I basically just followed [all](https://binary.ninja/2026/02/20/quark-platform-part-1.html) [three](https://binary.ninja/2026/02/26/quark-platform-part-2.html) [parts](https://binary.ninja/2026/03/04/quark-platform-part-3.html) of the Binary Ninja architecture plugin tutorial.

For this VM, the architecture has four-byte registers and addresses, four-byte instruction alignment, and a maximum instruction length of eight bytes. Most of the lifting is straightforward. For example, the register-register addition becomes:

```python
case PolyOpcode.ADD_REG_REG:
    il.append(il.set_reg(4, r0(), il.add(4, r1_expr(), r2_expr())))
```

The helpers select the destination register and construct expressions for the two source registers. An immediate load becomes a constant assignment:

```python
case PolyOpcode.FETCH_WORD:
    il.append(
        il.set_reg(
            4,
            r0(),
            il.const(4, int.from_bytes(data[4:8], byteorder="little")),
        )
    )
    return 8
```

Returning eight here is important. If we treat the immediate as another instruction, everything after it is decoded at the wrong boundary.

For input, output, and process termination, I used synthetic syscalls. These are only an analysis convention for the plugin; the VM does not issue Linux syscalls with these numbers.

```c
void sys_write(char *buf, int len) __syscall(0);
int sys_read(char *buf, int len) __syscall(1);
void sys_exit(int status) __syscall(2) __noreturn;
```

Unlike Linux syscalls, the VM's I/O instructions don't use fixed argument registers.
Instead, the arguments can be placed in any register, and the instruction selects which register holds which argument.

That's why the lifter puts the arguments into synthetic registers like this:

```python
case PolyOpcode.WRITE:
    il.append(il.set_reg(4, "syscall_num", il.const(4, 0)))
    il.append(il.set_reg(4, syscall_arg0(), r0_expr()))
    il.append(il.set_reg(4, syscall_arg1(), r1_expr()))
    il.append(il.system_call())
case PolyOpcode.READ:
    il.append(il.set_reg(4, "syscall_num", il.const(4, 1)))
    il.append(il.set_reg(4, syscall_arg0(), r0_expr()))
    il.append(il.set_reg(4, syscall_arg1(), r1_expr()))
    il.append(il.system_call())
    il.append(il.set_reg(4, r2(), syscall_return_expr()))
case PolyOpcode.EXIT:
    il.append(il.set_reg(4, "syscall_num", il.const(4, 2)))
    il.append(il.set_reg(4, syscall_arg0(), r0_expr()))
    il.append(il.system_call())
```

Here, `r0_expr()` and `r1_expr()` read the registers selected by the first two operands, not necessarily the VM registers `r0` and `r1`.
For `READ` and `WRITE`, these hold the buffer address and length. The calling convention tells Binja to look in `syscall_num`, `syscall_arg0`, and `syscall_arg1`, with the return value in `syscall_return`.
After a `READ`, the lifter copies that return value -- the number of bytes read -- into the register selected by the third operand.

I was too lazy to lift the translation and transformation instructions, as I also wasn't sure how to best implement them in Binja's IL. Keeping them as `il.unimplemented` is enough to see where they occur.

After loading `prog.bin` at address zero and creating the entry function, we can identify the important parts:

| VM address | Purpose |
| --- | --- |
| `0x000` | Print the prompt and read 32 bytes |
| `0x038` | Start of the four-round transformation loop |
| `0x118` | XOR the input with a round-dependent key |
| `0x174` | XOR each byte into the next byte |
| `0x1d5` | The nine-byte string `epfl>ethz` |
| `0x1de` | The 32-byte input buffer |
| `0x1fe` | The 32-byte target |
| `0x21e` | The 32-byte position permutation |
| `0x23e` | The 256-byte substitution table |

The program first prints `whisper> ` and reads 32 bytes into the input buffer. If it gets fewer than 32 bytes, it takes the failure path.

Then it executes four rounds, with the round number stored in `r7`. With the addresses replaced by names, the loop looks like this:

```python
for round_number in range(4):
    data = xor_key(data, round_number)
    data = data.translate(substitution)
    data = xor_neighbors(data)
    data = scramble(data, permutation)

data = xor_key(data, 4)
```

There is an **extra key XOR after the loop** -- why? I don't know.

The final check adds up the XOR differences between the transformed input and the target:

```python
difference = sum(a ^ b for a, b in zip(data, target))
if difference == 0:
    print("Wukong bows to you.")
else:
    print("No peaches for you.")
```

The byte loads return unsigned values, so each difference is between 0 and 255. With only 32 bytes, the sum cannot overflow. It is zero exactly when all bytes match.

The decompiler output still isn't perfect and has some odd pointer-types and CFG quirks. Also, the lifter is very much overkill for the purpose of understanding this particular program.
A disassembler would likely be more straightforward for understanding this program, as we mainly need to see the sequence of transformations and the key values.
But I still think that -- now that I know how Binja's API works -- I can more easily lift and analyze similar VM-based programs in the future.

### Result
The decompilation is not perfect, but it makes it very clear how the program processes the input and performs the final check.
```c
void main() __noreturn
{
    syscall(sys_write {0}, "whisper> Wukong bows to you.\nNo…", 9);
    
    if (syscall(sys_read {1}, &input, 0x20) == 0x20)
    {
        int32_t i;
        
        for (i = 0; i != 4; i += 1)
        {
            xor_input(i);
            /*   unimplemented  {TRANSLATE} */
            sub_174();
            /*   unimplemented  {SET_INDEX_TO_BYTE_VAL} */
        }
        
        xor_input(i);
        int32_t* i_1 = &input;
        int32_t* r1_3 = &key;
        int32_t r5_1 = 0;
        
        do
        {
            r5_1 += *(uint8_t*)i_1 ^ *(uint8_t*)r1_3;
            i_1 += 1;
            r1_3 += 1;
        } while (i_1 != 0x1fe);
        
        if (!r5_1)
        {
            syscall(sys_write {0}, "Wukong bows to you.\nNo peaches …", 
                0x14);
            syscall(sys_exit {2}, 0);
            /* no return */
        }
    }
    
    syscall(sys_write {0}, "No peaches for you.\nepfl>ethz", 0x14);
    syscall(sys_exit {2}, 1);
    /* no return */
}
```

## Python Reimplementation

Now that we know the program structure, we can get rid of Java, JNI, and the custom VM.

The first transformation, at `0x118`, XORs every input byte with a byte from `epfl>ethz`, plus the current round number:

```python
key = b"epfl>ethz"

def xor_key(data, round_number):
    return bytes(
        value ^ (key[(i + round_number) % len(key)] + round_number)
        for i, value in enumerate(data)
    )
```

The round number does two things: it changes the starting position in the key, and it is added to each key byte. The key pointer wraps after the `z`.

The substitution is just `data.translate(substitution)`, as we already saw in the embedded Python code.

The function at `0x174` is slightly more interesting:

```python
def xor_neighbors(data):
    result = bytearray(data)
    for i in range(len(result) - 1):
        result[i + 1] ^= result[i]
    return bytes(result)
```

Ultimately, this is just a cumulative XOR of the input bytes, where each byte is XORed with all previous bytes.

Finally, the position permutation writes each byte to the position specified by the table:

```python
def scramble(data, permutation):
    result = bytearray(len(data))
    for i, value in enumerate(data):
        result[permutation[i]] = value
    return bytes(result)
```

### Java Tracing

To check the Python reimplementation, I added some very low-tech tracing: `System.out.println`.

Instead of changing the native library, I added Java wrappers around the methods I wanted to inspect. For example, this is a simplified version of the wrapper for `f9`:

```java
static native byte[] f9(byte[] data, int[] table);

static byte[] f9_wrap(byte[] data, int[] table) {
    System.out.println("f9 input: " + Arrays.toString(data));
    System.out.println("f9 table: " + Arrays.toString(table));
    byte[] result = f9(data, table);
    System.out.println("f9 output: " + Arrays.toString(result));
    return result;
}
```

Then we just replace all calls from `polygl0tVM.f9(...)` to `polygl0tVM.f9_wrap(...)`, and do the same for `f8`.
The wrapper prints the arguments, calls the original native method, prints its result, and returns it unchanged.

We cannot rename the native declaration itself as that would break the JNI binding.

Instead of `java -jar chall.jar`, we run the modified class directly with `java polygl0tVM.java` thanks to [JEP 330](https://openjdk.org/jeps/330) 🚀

I then also added some basic tracepoints, by literally hardcoding `System.out.println` statements for specific PCs in the `step`  method xD

The tracing tremendously helped me in understanding how the transformations were applied step by step, and in verifying that the Python reimplementation matched the behavior of the original Java code.

For more complicated Java targets, [Byte Buddy](https://github.com/raphw/byte-buddy) can insert logging into Java method bodies through a Java agent, without having to edit and recompile the decompiled application.
That is useful when there are many methods to trace or the decompiler output doesn't compile cleanly. Here, a couple of wrappers were enough.

### Reversing the Transformations

All of these transformations are reversible.

First, we undo the extra key XOR with round number four. XOR is its own inverse, so we can use the same function.

Next, we undo rounds three, two, one, and zero. Within each round, we also need to reverse the order of the operations:

1. Undo the position permutation.
2. Undo the neighboring-byte XORs.
3. Undo the substitution.
4. Undo the key XOR for that round.

The permutation is easy to get backwards. The forward operation is `output[permutation[i]] = input[i]`, so the inverse is:

```python
data = bytes(data[permutation[i]] for i in range(len(data)))
```

We can use the original permutation table here; we are reading from the positions to which the forward operation wrote.

For the neighboring-byte XORs, we walk **right to left**. Aka, we slap a `reversed` on the range of indices.

```python
data = bytearray(data)
for i in reversed(range(len(data) - 1)):
    data[i + 1] ^= data[i]
```

The substitution table contains every value from 0 to 255 exactly once. We can therefore construct its inverse:

```python
inverse_substitution = bytearray(256)
for original, substituted in enumerate(substitution):
    inverse_substitution[substituted] = original
```

Finally, we apply the same key XOR again.

After undoing the four full rounds, we get:

```text
EPFL{polygl0ts_vm_h4h4_g37_i7??}
```

All-in-all, I have to say that I very much enjoyed playing Lake CTF Quals 2026, even if we didn't qualify. It really brought back the fun of playing CTFs together with my teammates.

### Python Source Code

Here is a cleaned-up version that reads the tables directly from `chall.jar`, rather than copying hundreds of integers into the script like my original solve did^^

{% raw %}
```python
import sys
from zipfile import ZipFile


with ZipFile(sys.argv[1] if len(sys.argv) > 1 else "chall.jar") as jar:
    program = jar.read("prog.bin")

assert len(program) == 0x33e
key = program[0x1d5:0x1de]
target = program[0x1fe:0x21e]
permutation = program[0x21e:0x23e]
substitution = program[0x23e:0x33e]

assert sorted(permutation) == list(range(32))
assert sorted(substitution) == list(range(256))

inverse_substitution = bytearray(256)
for original, substituted in enumerate(substitution):
    inverse_substitution[substituted] = original


def xor_key(data, round_number):
    return bytes(
        value ^ (key[(i + round_number) % len(key)] + round_number)
        for i, value in enumerate(data)
    )


def forward(data):
    for round_number in range(4):
        data = xor_key(data, round_number)
        data = bytearray(data.translate(substitution))

        for i in range(len(data) - 1):
            data[i + 1] ^= data[i]

        scrambled = bytearray(len(data))
        for i, value in enumerate(data):
            scrambled[permutation[i]] = value
        data = bytes(scrambled)

    return xor_key(data, 4)


def solve():
    data = xor_key(target, 4)

    for round_number in reversed(range(4)):
        data = bytearray(data[position] for position in permutation)

        for i in reversed(range(len(data) - 1)):
            data[i + 1] ^= data[i]

        data = data.translate(inverse_substitution)
        data = xor_key(data, round_number)

    return data


flag = solve()
assert len(flag) == 32
assert forward(flag) == target
print(flag.decode("ascii"))
```
{% endraw %}

```shell
$ python3 solve.py chall.jar
EPFL{polygl0ts_vm_h4h4_g37_i7??}
```


```shell
$ printf '%s' 'EPFL{polygl0ts_vm_h4h4_g37_i7??}' | java -jar chall.jar
whisper> Wukong bows to you.
```

In the end, the flag check is four rounds of byte transformations and one final XOR. Writing a Binary Ninja plugin was definitely overkill.

But at least I now know how to write a Binary Ninja plugin :D

## Binary Ninja Plugin Source Code
For reference, here is the source code of the Binary Ninja plugin I wrote:
```python
from pathlib import Path
from typing import List, Optional, Dict, Tuple

from binaryninja.architecture import (
    Architecture,
    InstructionInfo,
    RegisterInfo,
    RegisterName,
)
from binaryninja.lowlevelil import (
    LowLevelILLabel,
    LowLevelILFunction,
)
from binaryninja.function import InstructionTextToken
from binaryninja.enums import (
    BranchType,
    InstructionTextTokenType,
)
from binaryninja import Platform, CallingConvention

from enum import Enum

r0_reg = RegisterName("r0")
r1_reg = RegisterName("r1")
r2_reg = RegisterName("r2")
r3_reg = RegisterName("r3")
r4_reg = RegisterName("r4")
r5_reg = RegisterName("r5")
r6_reg = RegisterName("r6")
r7_reg = RegisterName("r7")

flag_reg = RegisterName("flag")


sp_reg = RegisterName("sp")
pc_reg = RegisterName("pc")

syscall_num_reg = RegisterName("syscall_num")
syscall_return_reg = RegisterName("syscall_return")
syscall_arg0_reg = RegisterName("syscall_arg0")
syscall_arg1_reg = RegisterName("syscall_arg1")


class PolyInstruction:
    def __init__(self, instr: int):
        self.instr = instr

    @property
    def r0(self):
        return (self.instr >> 8) & 0xFF

    @property
    def r1(self):
        return (self.instr >> 16) & 0xFF

    @property
    def r2(self):
        return (self.instr >> 24) & 0xFF

    @property
    def imm21(self):
        return self.r1 | self.r2 << 8

    @property
    def op(self):
        return self.instr & 0xFF


class PolyOpcode(Enum):
    MOV_REG_REG = 0x0
    FETCH_WORD = 0x1
    JMP = 0x2
    JMP_ZERO = 0x3
    JMP_NON_ZERO = 0x4
    CMP_REG0_REG1 = 0x5
    CALL = 0x6
    RET = 0x7
    EXIT = 0x8
    READ = 0x9
    WRITE = 0xA
    ADD_REG_REG = 0xB
    ADD_REG_IMM = 0xC
    SUB_REG_REG = 0xD
    MUL_REG_REG = 0xE
    XOR_REG_REG = 0xF
    ROL_REG_REG = 0x10
    ROR_REG_REG = 0x11
    LOAD_MEM = 0x12
    SET_MEM = 0x13
    SET_INDEX_TO_BYTE_VAL = 0x14
    TRANSLATE = 0x15
    POW = 0x16
    MUL_MOD = 0x17
    REVERSE = 0x18


class POLY(Architecture):
    name = "POLY"
    address_size = 4
    default_int_size = 4
    instr_alignment = 4
    max_instr_length = 8
    regs: Dict[RegisterName, RegisterInfo] = {
        r0_reg: RegisterInfo(r0_reg, 4),
        r1_reg: RegisterInfo(r1_reg, 4),
        r2_reg: RegisterInfo(r2_reg, 4),
        r3_reg: RegisterInfo(r3_reg, 4),
        r4_reg: RegisterInfo(r4_reg, 4),
        r5_reg: RegisterInfo(r5_reg, 4),
        r6_reg: RegisterInfo(r6_reg, 4),
        r7_reg: RegisterInfo(r7_reg, 4),
        flag_reg: RegisterInfo(flag_reg, 4),
        sp_reg: RegisterInfo(sp_reg, 4),
        pc_reg: RegisterInfo(pc_reg, 4),
        syscall_num_reg: RegisterInfo(syscall_num_reg, 4),
        syscall_return_reg: RegisterInfo(syscall_return_reg, 4),
        syscall_arg0_reg: RegisterInfo(syscall_arg0_reg, 4),
        syscall_arg1_reg: RegisterInfo(syscall_arg1_reg, 4),
    }
    stack_pointer = "sp"

    def get_instruction_info(self, data: bytes, addr: int) -> Optional[InstructionInfo]:
        info = PolyInstruction(int.from_bytes(data, "little"))
        result = InstructionInfo()
        result.length = 4
        try:
            op = PolyOpcode(info.op)
        except:
            return None
        match op:
            case PolyOpcode.JMP:
                result.add_branch(BranchType.UnconditionalBranch, info.imm21)
            case PolyOpcode.JMP_ZERO:
                result.add_branch(BranchType.TrueBranch, info.imm21)
                result.add_branch(BranchType.FalseBranch, addr + 4)
            case PolyOpcode.JMP_NON_ZERO:
                result.add_branch(BranchType.TrueBranch, info.imm21)
                result.add_branch(BranchType.FalseBranch, addr + 4)
            case PolyOpcode.CALL:
                result.add_branch(BranchType.CallDestination, info.imm21)
            case (
                PolyOpcode.READ,
                PolyOpcode.WRITE,
                PolyOpcode.EXIT,
            ):
                result.add_branch(BranchType.SystemCall)
            case PolyOpcode.FETCH_WORD:
                result.length = 8
            case PolyOpcode.RET:
                result.add_branch(BranchType.FunctionReturn)
        return result

    def get_instruction_text(
        self, data: bytes, addr: int
    ) -> Optional[Tuple[List["function.InstructionTextToken"], int]]:
        info = PolyInstruction(int.from_bytes(data, "little"))
        try:
            op = PolyOpcode(info.op)
        except:
            return None

        tokens = []
        match op:
            case _:
                tokens.extend(
                    [
                        InstructionTextToken(
                            InstructionTextTokenType.InstructionToken, op.name
                        )
                    ]
                )

        return tokens, 4 if op != PolyOpcode.FETCH_WORD else 8

    def get_instruction_low_level_il(
        self, data: bytes, addr: int, il: LowLevelILFunction
    ) -> Optional[int]:
        def flag():
            return flag_reg

        def flag_expr():
            return il.reg(4, flag_reg)

        def syscall_arg0():
            return syscall_arg0_reg

        def syscall_arg1():
            return syscall_arg1_reg

        def syscall_return_expr():
            return il.reg(4, syscall_return_reg)

        def r0():
            return il.arch.get_reg_name(info.r0)

        def r0_expr():
            return il.reg(4, il.arch.get_reg_name(info.r0))

        def r1_expr():
            return il.reg(4, il.arch.get_reg_name(info.r1))

        def r2():
            return il.arch.get_reg_name(info.r2)

        def r2_expr():
            return il.reg(4, il.arch.get_reg_name(info.r2))

        def imm2_expr():
            return il.const(4, info.r2)

        def imm21_expr():
            return il.const(4, info.imm21)

        info = PolyInstruction(int.from_bytes(data, "little"))

        try:
            op = PolyOpcode(info.op)
        except:
            il.append(il.unimplemented())
            return 4

        match op:
            case PolyOpcode.MOV_REG_REG:
                il.append(il.set_reg(4, r0(), r1_expr()))
            case PolyOpcode.CALL:
                il.append(il.call(imm21_expr()))
            case PolyOpcode.RET:
                il.append(il.ret(il.pop(4)))
            case PolyOpcode.JMP:
                il.append(il.jump(imm21_expr()))
            case PolyOpcode.JMP_ZERO:
                untaken_label = il.get_label_for_address(il.arch, addr + 4)
                taken_label = il.get_label_for_address(il.arch, (info.imm21))
                if taken_label is None:
                    mark_taken = True
                    taken_label = LowLevelILLabel()
                else:
                    mark_taken = False

                il.append(
                    il.if_expr(
                        il.compare_equal(4, flag_expr(), il.const(4, 0)),
                        taken_label,
                        untaken_label,
                    )
                )

                if mark_taken:
                    il.mark_label(taken_label)
                    il.append(il.jump(il.const(4, (info.imm21))))
            case PolyOpcode.JMP_NON_ZERO:
                untaken_label = il.get_label_for_address(il.arch, addr + 4)
                taken_label = il.get_label_for_address(il.arch, (info.imm21))
                if taken_label is None:
                    mark_taken = True
                    taken_label = LowLevelILLabel()
                else:
                    mark_taken = False

                il.append(
                    il.if_expr(
                        il.compare_not_equal(4, flag_expr(), il.const(4, 0)),
                        taken_label,
                        untaken_label,
                    )
                )

                if mark_taken:
                    il.mark_label(taken_label)
                    il.append(il.jump(il.const(4, (info.imm21))))

            case PolyOpcode.FETCH_WORD:
                # il.append(il.set_reg(4, r0(), il.load(4, il.const(4, addr+4))))
                il.append(
                    il.set_reg(
                        4,
                        r0(),
                        il.const(4, int.from_bytes(data[4:8], byteorder="little")),
                    )
                )
                return 8
            case PolyOpcode.ADD_REG_REG:
                il.append(il.set_reg(4, r0(), il.add(4, r1_expr(), r2_expr())))
            case PolyOpcode.ADD_REG_IMM:
                il.append(il.set_reg(4, r0(), il.add(4, r1_expr(), imm2_expr())))
            case PolyOpcode.SUB_REG_REG:
                il.append(il.set_reg(4, r0(), il.sub(4, r1_expr(), r2_expr())))
            case PolyOpcode.MUL_REG_REG:
                il.append(il.set_reg(4, r0(), il.mult(4, r1_expr(), r2_expr())))
            case PolyOpcode.XOR_REG_REG:
                il.append(il.set_reg(4, r0(), il.xor_expr(4, r1_expr(), r2_expr())))
            case PolyOpcode.ROL_REG_REG:
                il.append(il.set_reg(4, r0(), il.rotate_left(4, r1_expr(), r2_expr())))
            case PolyOpcode.ROR_REG_REG:
                il.append(il.set_reg(4, r0(), il.rotate_right(4, r1_expr(), r2_expr())))
            case PolyOpcode.CMP_REG0_REG1:
                il.append(il.set_reg(4, flag(), il.sub(4, r0_expr(), r1_expr())))
            case PolyOpcode.WRITE:
                il.append(il.set_reg(4, "syscall_num", il.const(4, 0)))
                il.append(il.set_reg(4, syscall_arg0(), r0_expr()))
                il.append(il.set_reg(4, syscall_arg1(), r1_expr()))
                il.append(il.system_call())
            case PolyOpcode.READ:
                il.append(il.set_reg(4, "syscall_num", il.const(4, 1)))
                il.append(il.set_reg(4, syscall_arg0(), r0_expr()))
                il.append(il.set_reg(4, syscall_arg1(), r1_expr()))
                il.append(il.system_call())
                il.append(il.set_reg(4, r2(), syscall_return_expr()))
            case PolyOpcode.LOAD_MEM:
                il.append(
                    il.set_reg(1, r0(), il.load(1, il.add(4, r1_expr(), imm2_expr())))
                )
            case PolyOpcode.SET_MEM:
                il.append(il.store(1, il.add(4, r1_expr(), imm2_expr()), r0_expr()))
            case PolyOpcode.EXIT:
                il.append(il.set_reg(4, "syscall_num", il.const(4, 2)))
                il.append(il.set_reg(4, syscall_arg0(), r0_expr()))
                il.append(il.system_call())
            case _:
                il.append(il.unimplemented())
        return 4


class LinuxPolyPlatform(Platform):
    name = "linux-poly"
    type_file_path = str(Path(__file__).parent / "types" / "linux-poly.c")


class PolyCallingConvention(CallingConvention):
    name = "qcall"
    caller_saved_regs = []
    callee_saved_regs = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"]
    int_arg_regs = []
    arg_regs_for_varargs = False


class PolySyscallCallingConvention(CallingConvention):
    name = "qsyscall"
    caller_saved_regs = []  # syscall preserves everything
    callee_saved_regs = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8"]
    int_arg_regs = ["syscall_num", "syscall_arg0", "syscall_arg1"]
    int_return_reg = "syscall_return"
    eligible_for_heuristics = False  # Don't try to guess if a call is syscall


POLY.register()
parch = Architecture["POLY"]

pcc = PolyCallingConvention(parch, "qcall")
parch.register_calling_convention(pcc)
parch.default_calling_convention = pcc


psyscall = PolySyscallCallingConvention(parch, "qsyscall")
parch.register_calling_convention(psyscall)

plinuxplatform = LinuxPolyPlatform(parch)
plinuxplatform.register_calling_convention(pcc)
plinuxplatform.register_calling_convention(psyscall)
plinuxplatform.system_call_convention = psyscall
plinuxplatform.default_calling_convention = pcc
plinuxplatform.register("linux")
```