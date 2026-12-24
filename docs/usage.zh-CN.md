# cutegdb 使用文档

[English](usage.md) · [← README](../README.zh-CN.md)

本文覆盖日常使用：窗口、快捷键、命令栏、脚本，以及反反调试 / 反反虚拟机插件。

## 1. 打开目标

- **File → Open**（或在命令行传入路径）加载并启动程序。执行会停在*系统断点*（加载器的第一条
  指令），与 x64dbg 完全一致。
  **File → Recent Files** 列出最近打开的十个程序，把程序拖放到窗口上也会打开它。
- **File → Attach**（Alt+A）附加到正在运行的进程。
- **File → Connect to remote target** 通过 `gdbserver` 或 QEMU 的 gdb stub 进行远程调试。

在 `cutegdb -style Fusion -- ./prog one "two words"` 中，Qt 接收样式选项，程序收到 `one` 和
`two words` 两个参数。如果程序名以短横线开头，请在前面加上 `--`。cutegdb 按解析后的真实路径
记住参数，符号链接与目标程序共享设置。如果旧配置只记录了链接路径，会先询问是否将旧参数用于
当前目标。**File → Change Command Line** 可修改下次启动时使用的参数（Ctrl+F2 重新启动）。

**Log** 标签页用蓝色显示程序输出，用黑色显示 cutegdb 自身的消息。对于 cutegdb 在本机启动的
程序，按 Alt+L 即可在底部的 **Program input** 输入内容，按 Enter 发送这一行。按 Ctrl+D 或点击
**Send EOF** 会像在终端中一样结束输入。如果 128 KiB 的输入队列已满，输入框会保留当前行，
可等程序读取输入后重试。附加进程和远程目标请使用各自的终端。在日志中按 Ctrl+F 查找文字，
右键菜单可保存或清空日志。

cutegdb 优先使用已安装的 `gdb-multiarch`，否则使用 `gdb`。设置 `CUTEGDB_GDB` 可指定其他
GDB。如果找不到 GDB，cutegdb 会说明如何安装。

关闭 cutegdb 会结束由它启动的程序；附加或远程连接的进程则会被分离并继续运行。与 x64dbg 一样，
**Detach**（Ctrl+Shift+F2）在程序运行时也可以使用。x64dbg 的 Ctrl+Alt+F2、F7 和 F8 在 Linux
上会切换到文本控制台，因此 cutegdb 对这几个键改用 Ctrl+Shift。命令栏中 `attach` 的进程号与 x64dbg 一样按十六进制解析；
十进制进程号请写成 `attach .1234`。

远程连接被拒绝时会立即失败，主机无法访问时 5 秒后失败。如果 GDB 本身意外退出，cutegdb 会
启动一个新的 GDB 并重新加载同一个程序，按 F9 即可运行；之前设置的断点此时不再保留。

在系统断点处按 **F9** 会运行到*入口断点*（程序入口点），随后运行到你设置的断点。

## 2. CPU 视图

默认标签页仿照 x64dbg：反汇编（左上）、寄存器（右上）、信息框与参数面板、内存转储与栈
（底部）。反汇编中绘制跳转箭头，变化的寄存器和标志位会高亮，信息框解释当前所选指令。

与 x64dbg 一样，未加注释的行会在注释列显示操作数指向的内容：字符串（`"x=%d\n"`）、符号
（`hello.counter`）或导入函数（`&libc.puts`）。这些自动注释为棕色，用户注释为黑色。栈和参数
面板也会以同样方式显示字符串。被修补的字节在反汇编和内存转储中显示为红色，加了书签的地址显示为
黄色。拖动表头中列的边缘可调整列宽，cutegdb 会记住这些宽度。在深色桌面上 cutegdb 仍保持浅色。

双击寄存器可修改其值（输入 x64dbg 表达式），双击标志位可将其翻转；右键菜单还可加一、清零、
复制和跟随该值。在栈中双击某个值可修改它。在反汇编中按住 Shift 单击或按 Shift+方向键可选择
多行。在内存转储中，拖动或按住 Shift 单击可正向或反向选择完整数值，文本列可逐字节选择。
按 Ctrl+E 编辑选区，跳转地址会清空原选区。转储的右键菜单 **Display** 可将字节显示为
十六进制的 byte、word、dword、qword，或 float、double。在这些窗格中按 Ctrl+C 复制所选内容，右键
菜单可在反汇编、内存转储或栈中跟随某个值。进程结束时这些窗格会被清空。

程序带有行号信息（用 `-g` 编译）时，**Source** 标签页显示当前所在的源代码行；按 F11 和 F10
按源代码行单步，并停留在该标签页。**Notes** 标签页为每个程序保存自由书写的笔记。

注释、标签、书签、断点和补丁按可执行文件保存在 `~/.local/share/cutegdb/db/`
（`$XDG_DATA_HOME/cutegdb/db/`），文件名取自程序名及其 build id。cutegdb 可读取格式 0 至 3，
下次保存时使用格式 3。如需回退到旧版，请先备份数据库。旧版注释、标签、书签的模块名若曾被截短，
程序会在唯一匹配时迁移，遇到重名或位置冲突会保留原条目并在日志中提示。

重开程序时，断点会在模块加载后恢复并保留启用状态。前端条件将按本次运行的符号和标签地址重新翻译，
原生 GDB 条件保持原样。符号尚未加载或 GDB 拒绝设置时，程序保留原配置并记录原因。
如 GDB 无法捕获动态库加载事件，程序会提示并在下次暂停时重试。

新进程不会自动写入补丁。日志会说明有多少补丁字节待写入。补丁管理器（Ctrl+P）中的 **Reapply**
会先核对一次编辑所改动的全部字节。若有字节不可读，或与原值和补丁值均不匹配，整组会保留待处理。
有重叠的编辑会合并检查，旧版补丁则按同一模块内的相邻字节分组。
如数据库损坏，cutegdb 会尝试将它重命名为 `….json.corrupt-<时间>`，并在日志中标明去向。
由更新版本 cutegdb 写入的文件会原样保留。

## 3. 快捷键

cutegdb 采用 x64dbg 的默认快捷键，最常用的有：

| 按键 | 功能 |
|---|---|
| F9 | 运行 / 继续 |
| Shift+F9 | 运行，并把程序停下时收到的信号交给它（x64dbg：传递异常） |
| Ctrl+Alt+Shift+F9 | 运行，并丢弃该信号（x64dbg：吞掉异常） |
| F7 | 单步步入 |
| F8 | 单步步过（对 `rep` 指令会执行完全部重复） |
| F11 / F10 | 按源代码行步入 / 步过 |
| Ctrl+F9 | 执行到返回 |
| Ctrl+* | 设置新的执行起点：从所选指令继续 |
| F2 | 切换断点 |
| Shift+F2 | 一起编辑断点条件和日志文本，两个字段均通过检查后才会创建新断点 |
| F4 | 运行到所选行 |
| Ctrl+G | 跳转到表达式（输入时显示地址；输入有误时对话框保持打开） |
| G | 所选函数的控制流图 |
| X | 查找对所选地址的引用 |
| Ctrl+B | 查找字节模式（支持 `?` 通配）；搜索较久时按 F12 停止 |
| Space | 在所选指令处汇编（数字为十六进制；在 AArch64 上，`adr`、`adrp`、`ldr` 及跳转的目标即显示的地址，`=` 字面量会被拒绝） |
| ; | 添加注释 |
| : | 添加标签 |
| Ctrl+P | 补丁管理器：每个补丁一行；可还原所选补丁或全部补丁，还原前会确认；可重新写入上次运行的补丁，或导出打过补丁的可执行文件副本 |
| Ctrl+Shift+F7 / Ctrl+Shift+F8 | 跟踪步入 / 步过（x64dbg：Ctrl+Alt+F7 / F8） |
| Ctrl+C | 复制所选内容 |
| Home / End | 内存区域的开头 / 结尾（反汇编与转储） |
| Alt+B / Alt+K / Alt+M | 断点 / 调用栈 / 内存映射 |
| Alt+Q / Alt+N / Alt+L | 源代码 / 笔记 / 日志 |
| Ctrl+F5 | 窗口置顶 |
| F1 | 打开本文档 |

完整列表在 `crates/app/ui/shortcuts.cpp` 中，其中每个按键都有对应功能。当前状态下无法使用的
运行与单步操作会显示为灰色。

共享库中的断点在重新启动后依然保留：库尚未加载时会暂缓，库一加载（在其构造函数运行之前）
就会生效，程序之后用 `dlopen` 打开的库也是如此。设在未映射地址上的断点会被拒绝；如果程序
继续运行时某个断点无法写入，它会以同样方式暂缓，并在日志中说明。一次性断点（`tb`，即 IDA 中的
F3）在命中之前会显示在断点标签页中。在命令栏中对尚未加载的库输入 `break 函数名` 会像 GDB
一样设置一个待定断点。

## 4. 命令栏

底部命令栏接受三类输入；右侧下拉框在 **Default** 与 **Python** 之间切换。

- **x64dbg 命令**，会被翻译为 GDB —— 例如 `bp add`、`bph counter,w,4`、`rax=1234`、
  `g`（继续）、`sti`/`sto`（单步步入/步过）、`ticnd`/`tocnd`（条件跟踪）、`d`（在反汇编中
  转到 cip）、`skip`（跳过当前指令而不执行它）。
  算术命令可作用于寄存器和内存：`inc rax`、`add rax, 10`、`xor [rsp], ff`、`shl rcx, 2`，
  也可写成 `rax+=10`、`rax++`。写错的 x64dbg 命令会说明错在哪里以及用法
  （`bp nosuch` → `"nosuch": unknown identifier`），而不会交给 GDB。
  常用命令：

  | 命令 | 作用 |
  |---|---|
  | `g`、`run` / `pause` / `stop` | 运行 / 中断 / 结束进程 |
  | `sti`、`sto`、`rtr`、`rtu`、`skip` | 步入、步过、执行到返回、执行到用户代码、跳过当前指令 |
  | `bp`、`bc`、`bpe`、`bpd` `地址` | 设置、删除、启用、禁用断点 |
  | `bph 地址[, r\|w\|x[, 大小]]` | 硬件断点或观察点 |
  | `bphe [地址]`、`bphd [地址]` | 启用或禁用该地址的硬件执行断点和观察点，省略地址时作用于全部硬件断点和观察点 |
  | `bpm 地址[, restore][, a\|r\|w\|x]` | 内存断点 |
  | `bpcnd 地址, 条件` / `bplog 地址, "文本"` | 断点的条件 / 日志文本 |
  | `cmt`、`lbl`、`bookmark` `地址[, 文本]` | 注释、标签、书签（`cmtc`、`lblc`、`bookmarkc` 删除它们） |
  | `d 地址` / `dump 地址` | 在反汇编 / 转储中显示该地址 |
  | `asm 地址, "指令"` | 在某地址处汇编 |
  | `find`、`findall`、`findallmem` `起始, 模式` | 搜索字节 |
  | `strref`、`ref 地址` | 字符串引用 / 对某地址的引用 |
  | `ticnd`、`tocnd` `条件[, 次数]` | 步入 / 步过跟踪，直到条件成立 |
  | `attach pid`、`init 路径` | 附加到进程（pid 为十六进制）/ 打开程序 |
  | `rax=1`、`inc rax`、`add rax, 10`、`log "..."` | 修改寄存器和内存，写入日志 |
  | `cls` | 清空日志 |

  数字默认为十六进制，带点号的（`.123`）为十进制，因此 `attach 1234` 附加的是 pid 0x1234（4660）。
- **原始 GDB** —— GDB 能识别的一切都会直接透传（`info registers`、
  `-data-evaluate-expression …` 等）。若某个 x64dbg 命令与 GDB 的缩写同名，则以 x64dbg 的含义为准，
  因此 GDB 的 `delete`、`disable` 和 `return` 必须写全（`d`、`dis` 和 `ret` 不会交给 GDB）。
  `q`、`quit` 和 `exit` 会被拒绝，因为 GDB 会因此退出，使 cutegdb 失去调试器；请直接关闭窗口。
- **Python** —— 将下拉框切到 Python 后，该行会在 GDB 内嵌解释器中执行
  （`print(gdb.selected_frame().pc())`）。

表达式支持寄存器、标志位（`_zf`、`_cf` 等）、符号、标签、`模块.符号`、`模块:$rva`、单独的模块名
（即其基址）、十六进制数字（十进制写作 `.123`）、`[地址]` 及带大小的解引用（`byte:[rsp]`、
`dword:[rax+8]`），以及 x86-64 上的 `fs:[28]`/`gs:[0]`。单独输入的 GDB 命令词（如 `si`、`step`、
`bt`）会作为该命令执行，而不会被当成数值。标签名不能被解读为其他东西：不能是十六进制数（如
`dead`），也不能是寄存器名。标签与符号同名时，以标签为准，命令栏与汇编器都是如此。

`log` 会填好占位符后写入日志，与 x64dbg 相同：`log "rax={rax} count={d:rcx} at {a:rip}"`。
格式有 `x`（十六进制，默认）、`d`（有符号）、`u`（无符号）、`p`（指针）、`s`（该地址处的字符串）、
`a`（地址及其符号）和 `i`（该地址处的指令）；`{{` 与 `}}` 表示字面的花括号。
`bplog 地址, "文本"` 为日志断点使用同样的文本（`i` 除外），再次设置会替换旧文本。

内存断点（`bpm 地址[, restore][, a|r|w|x]`）通过调试寄存器监视该地址处指针大小的值，因为 GDB
没有整页的保护机制。`r` 只监视读取，`a` 监视任意访问，`x` 在执行时暂停。省略 `restore` 或指定为
`0` 时，所有类型（包括 `x`）都在首次命中后删除。指定为 `1` 会保留断点。
`bc`、`bpe`、`bpd` 同样作用于日志断点。

命令栏会记住输入过的内容：**Up**/**Down** 浏览历史（重启后仍保留），补全器会给出历史和命令名。
执行失败的命令会回到命令栏以便修改。每条命令都会以 `>` 回显到日志。

## 5. 脚本

**Script** 标签页运行 x64dbg 风格脚本：每行一条命令，`label:` 定义标签，`cmp` 与 `test` 配合条件跳转、
`call`/`ret`、`pause`、`msg`（写入日志）、`error "文本"`，以及 `erun`/`esto`/`esti`。比较是无符号的，
与 x64dbg 相同，`jg`/`jl` 分别是 `ja`/`jb` 的别名；`ifeq`/`ifneq`/`ifbeq`/`ifaeq` 等 `if…` 写法均可使用。
`var`、`msgyn` 等不支持的语句会在加载脚本时报告。控制键遵循 x64dbg：**Ctrl+O** 打开、**Ctrl+S** 保存、
**Ctrl+L** 加载所编辑文本、**Ctrl+R** 重载、**Ctrl+U** 卸载以便编辑、
**Space** 运行、**Tab** 单步、**Esc** 中止。有未保存的修改时，打开其他脚本、重载或关闭窗口都会
提示保存、放弃或取消。当前执行行会高亮。某一行出错时，状态栏会显示原因，
且该行仍是当前行，按 **Space** 会重试它；对已执行完的脚本再次运行会从头开始。

需要更复杂的自动化时，可在命令栏使用 Python，或使用 GDB 的 `source`。

## 6. 跟踪与图

- **Tracing → Trace into / over**（Ctrl+Shift+F7 / Ctrl+Shift+F8，或 `ticnd`/`tocnd`）会记录
  已执行的指令，直到中断条件成立或达到步数上限。跟踪期间状态栏会显示已执行的步数，按 F12 可停止。
  **Trace** 标签页随后列出每条指令（写法与 CPU 视图相同）及其改变的寄存器，并可按同样格式导出。
- 在反汇编中按 **G** 构建当前函数的 **Graph（图）**：基本块之间以“跳转成立”（绿）、
  “跳转不成立”（红）与“无条件”（蓝）三种边连接。Ctrl+滚轮缩放；双击在反汇编中跟随某个块。

## 7. 反反调试与反反虚拟机插件

### 使用方法

打开 **Plugins** 菜单。对抗功能分为 **Anti-anti-debug**（反反调试）与 **Anti-anti-VM**
（反反虚拟机）两个子菜单，每项均为可勾选项（悬停可见说明；每个子菜单底部有 *Enable all* /
*Disable all*）。你的选择会被保存，并在每次新进程到达入口点或你附加时自动重新应用——所以只需
设置一次即可。若目标当前处于暂停状态，勾选会立即生效；若正在运行，则在下次暂停时生效。

**Plugins → Plugin status…** 显示当前生效的对抗功能，以及各自已经化解了多少次检测。

### 工作原理

每个插件会注入一小段 GDB Python 模块，安装“静默断点”——它们修改被调试程序看到的世界并直接
继续执行，从不向界面报告一次停止，因此不会干扰你自己的断点或单步。活动会写入日志
（`[cutegdb-plugin] …`）：

![Log 标签页：反虚拟机 CPUID 示例在启用 CPUID spoof 后全部报告 clean](images/plugins-log.png)

### 各插件

| 插件 | 化解的检测 | 说明 |
|---|---|---|
| **ptrace guard** | 调试器下 `ptrace(PTRACE_TRACEME/ATTACH)` 返回失败；`PTRACE_PEEKUSER` 读取调试寄存器 | 挂钩 libc 的 `ptrace` 封装 |
| **procfs & environment cloak** | `/proc/*/status` 的 TracerPid、跟踪状态、调试器父进程名；`getenv` 读取 `LD_PRELOAD` 等 | 改写 `read()` 结果 |
| **timing normalizer** | 用于检测单步的 `rdtsc`/`rdtscp` 与 `clock_gettime`/`gettimeofday` 时间差 | **尽力而为**：虚拟化时间，目标不再看到真实时间；别处很大的单步延迟仍会消耗真实墙钟时间 |
| **software-breakpoint cloak** | 通过 `/proc/self/mem` 读取自身代码、查找 `0xCC` 的自校验 | **尽力而为**：在此类读取时恢复原始字节；由直接 CPU 读取构造的校验和无法拦截——那种情况应优先使用硬件断点 |
| **CPUID spoof** | hypervisor 标志位（leaf 1）、hypervisor 厂商 leaf（`0x40000000`）与品牌字符串 | 仅限 x86/x86-64 |
| **VM file & device cloak** | DMI 厂商/产品字符串、`/proc/cpuinfo` 的 hypervisor 标志、虚拟机网卡 MAC OUI，以及虚拟机设备节点（`/dev/vboxguest`、`/dev/vmci` 等） | 让虚拟机文件读起来像裸机，让虚拟机设备看起来不存在 |
| **VM syscall cloak** | `uname`、主机名（例如名为 `kali` 的分析机）与上报的内存大小 | 归一化为一台普通工作站 |

### 局限性

- 挂钩针对的是 libc 封装，因此静态链接、在入口点之前直接发起 `syscall`/`cpuid` 的目标可能
  绕过它们。
- 默认不跟随 fork 子进程，因此从子进程发起的检测不在覆盖范围内。
- 两个尽力而为的插件在菜单中标有 “(best-effort)”，并会在日志中记录未能完全隐藏的部分。

## 8. IDA Pro 同步（ret-sync）

**IDA Pro 同步** 插件让正在运行的 IDA Pro 会话与调试器保持一致。它是一个
[ret-sync](https://github.com/bootleg/ret-sync) *调试器客户端*，因此直接与 **官方 ret-sync
IDA 插件** 通信——IDA 一侧无需安装任何额外东西，本地或远程 IDA 使用同一个 dispatcher。

### 配置步骤

1. 在 IDA 中照常安装 ret-sync，并打开目标的 IDB。启动它（Alt-Shift-S）并启用同步
   （Ctrl-Shift-S），使其 dispatcher 处于监听状态。IDA 通过模块的文件名将调试器匹配到
   对应的 IDB；若 IDB 名称不同，可使用 ret-sync 的 *Overwrite idb name* 或 `.sync` 的
   `[ALIASES]`。
2. 在 cutegdb 中勾选 **Plugins（插件）→ Debugger integration（调试器集成）→ IDA Pro
   sync**。该选择会被保存，并在下次启动时自动启用。连接成功时日志会给出提示；如果 IDA 尚未
   监听，日志只提示一次，cutegdb 会每 2 秒重试一次。
3. 加载并运行目标。一旦暂停，IDA 的光标就会跳到当前指令。

### 同步内容

- **调试器 → IDA** —— 每次暂停（单步、步入/步过、执行到返回、命中断点、跟踪结束……）
  都会把 IDA 光标移动到同一条指令并高亮当前行。由于 cutegdb 每个操作只在最终指令处上报一次
  暂停，IDA 不会在步过或执行到返回的中间步骤间闪烁。在 cutegdb 中设置的断点会在 IDA 中于其
  地址处标记（尽力而为的着色；ret-sync 没有专门的调试器→IDA 断点标记）。
- **IDA → 调试器** —— ret-sync 在 IDA 中的调试快捷键可反向驱动 cutegdb：

  | IDA 快捷键 | 在 cutegdb 中的动作 |
  |---|---|
  | F10 | 步过 |
  | F11 | 步入 |
  | Alt-F5 | 继续 |
  | Ctrl-Alt-F5 | 启动程序（仅当程序未运行时） |
  | F2 / F3 | 在光标处设置断点 / 一次性断点 |
  | Ctrl-F2 / Ctrl-F3 | 在光标处设置硬件断点 / 一次性硬件断点 |

  cutegdb 会像在自己窗口中执行相同操作一样执行这些命令，因此视图会刷新，产生的新位置也会立即
  同步回 IDA。除此之外它不接受来自 IDA 的任何内容：这些命令（`si`、`ni`、`continue`、`run`、
  `b`/`hb`/`tb`/`thb *地址`、`syncoff`）以外的行会被忽略并记入日志，绝不会交给 GDB。
  ret-sync 的 *translate*（Alt-F2）不受支持。

### 重定位与远程 IDA

cutegdb 发送模块的运行时基址与绝对程序计数器；IDA 用自己的镜像基址重定位，因此 ASLR/PIE
与共享库都无需手动计算偏移即可工作。dispatcher 端点默认为 `127.0.0.1:9100`。若 IDA 在另一台
机器上或使用非默认端口，可用以下任一方式指向它：

- 环境变量 `CUTEGDB_RETSYNC` —— 形如 `host` 或 `host:port`，例如
  `CUTEGDB_RETSYNC=192.168.1.20:9100 cargo run`；或
- 一个 `~/.sync` 文件（与 ret-sync 读取的是同一个）：

  ```ini
  [INTERFACE]
  host=192.168.1.20
  port=9100
  ```

该端点在 gdb 启动时读取，因此请在启动 cutegdb 之前设置。当前同步目标与次数可在
**Plugins（插件）→ Plugin status…** 中查看。

> 在 dispatcher 端口上监听的任何程序都会收到每次暂停的模块路径与地址，并且可以单步、继续和
> 设置断点，但无法执行其他 GDB 或 shell 命令。任何本地程序（包括被调试程序本身）都可能抢先于
> IDA 监听 `127.0.0.1:9100`，因此不使用 IDA 时请关闭该插件。

## 9. 示例

[`examples/`](../examples/) 中每种技术对应一个小程序。构建并运行：

```sh
cd examples && make
./build/anti-vm/cpuid            # 在虚拟机上会打印 DETECTED 行
```

随后在 cutegdb 中打开同一个二进制文件，启用对应插件并按 F9——日志会显示这些检测变为
`clean`。完整对照表见 [`examples/README.md`](../examples/README.md)。

## 10. 测试

```sh
cargo test --workspace                       # 单元 + 集成（需要 gdb、gcc）
cargo clippy --workspace --all-targets
cargo fmt --all -- --check
```

需要未安装工具（交叉编译器、`qemu-aarch64`、`gdbserver`）的测试会跳过并打印提示。设置
`CUTEGDB_REQUIRE_TOOLS=1` 时它们会失败；CI 任务（`.github/workflows/ci.yml`）设置了该变量，
并在 Debian testing 上安装了全部工具。

- **无界面冒烟测试**：`QT_QPA_PLATFORM=offscreen cargo run -- --smoke-test out.png <程序>`
  会打开程序、运行到入口断点并对 CPU 标签页截图。
- **实机 GUI 测试**：`scripts/x11-test.sh` 在 X11 显示上驱动一个真实窗口走完整个工作流
  （包括启用一个插件），截图保存在 `target/x11-test/`。它通过 `scripts/xkey.py`（XTEST）
  发送按键，并在屏幕锁定时自动跳过。

反虚拟机集成测试仅在宿主为虚拟机来宾时断言“检测→clean”；在裸机上会跳过并打印提示。

- **截图**：`scripts/screenshots.sh` 会通过在 `anti-vm/cpuid` 示例上启用插件来驱动 cutegdb，
  重新生成本文档中的图片。

### 诊断

- `CUTEGDB_MI_TRACE=目录` 会把收发的每一行 GDB/MI 连同时间戳写入 `目录/mi-<pid>-<n>.log`，
  每个 GDB 会话一个文件。
- `CUTEGDB_UI_LOG=1` 会把日志和界面操作打印到标准输出。
- `CUTEGDB_GDB` 指定要运行的 GDB（见第 1 节）。
- cutegdb 崩溃时，错误信息和回溯会追加到 `~/.local/state/cutegdb/crash.log`
  （`$XDG_STATE_HOME/cutegdb/crash.log`）；报告问题时请附上该文件。
