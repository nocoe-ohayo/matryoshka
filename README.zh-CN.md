# matryoshka

[English](README.md) | 简体中文

就那个套娃。apk 套在 aab 里，aab 套在 xapk 里，dex 在 apk 里，
.so 又在里面，字符串到处都是。打开一层，还有一层。所以叫 matryoshka。

jadx 没问题。但反编译完我还是得 grep exec，然后手工往回走：
谁调用这个，谁调用那个，导出的 activity 到底够不够得着，
intent extra 是真流进去了还是个常量。走路本身就是全部工作。
所以我把走路做成了工具。

```
$ matryoshka app.apk
app.apk
1 dex, 3 classes, 3 methods, 1 entries

[critical] TAINTED command exec: java.lang.Runtime.exec
  entry (lifecycle): com.x.Main.onCreate
    -> com.x.Helper.run
  data from: android.content.Intent.getStringExtra

[high] reachable webview load: android.webkit.WebView.loadUrl
  entry (lifecycle): com.x.Main.onCreate

dangerous calls no entry reaches (1, probably library/dead):
  [critical] java.lang.Runtime.exec in com.x.Dead.never
```

TAINTED 的意思是数据从源头（intent extra、bundle、uri、prefs、
edittext……）真流到了危险调用，寄存器、辅助方法、返回值、字段
都追了。reachable 是入口够得着但数据看着是常量/本地的。
两个列表都是「按这个顺序去读这些方法」，不是证据。

原理，短版：dex 我自己解析（id 表、class_data、code_items，
没 jadx、没 java、零依赖），调用图带虚分发到子类重写，
入口是生命周期方法，manifest 说 exported 的组件优先。
然后污点分析用方法摘要迭代到不动点，
`helper(getStringExtra(...))` 藏不住。

```
pip install matryoshka-re
matryoshka app.apk
matryoshka classes.dex --tainted-only
matryoshka app.apk --json
matryoshka app.apk --mermaid
matryoshka app.apk --fail-on high   # 有污点就 exit 2，给 ci 用
matryoshka app.apk --html report.html   # 单文件，浏览器里筛
```

## 浏览，因为路径看完就想翻

```
matryoshka classes app.apk [pattern]    # 类、父类、是否导出
matryoshka methods app.apk [pattern]
matryoshka strings app.apk https:// --xrefs   # 谁在用这个字符串
matryoshka search app.apk webview       # 类+方法+字符串一起搜
matryoshka class app.apk com.x.Main     # 字段 + 方法
matryoshka show app.apk com.x.Helper.run
matryoshka decompile app.apk com.x.Helper.run
matryoshka decompile app.apk com.x.Helper   # 整个类
matryoshka xrefs app.apk com.x.Helper.run
matryoshka xrefs app.apk string:cmd
```

show 打的是伪代码。字节码换了好读的名字，寄存器、this/p0
标好了，switch 分支解开了，invoke + move-result 合成赋值。
它不是 jadx 输出，第一行就写了。decompile 再往前一步：
基本块，cfg 形状清楚的地方把 if/else、while、switch 还原
回来，常量和单用临时寄存器折进去，new + <init> 合成
new X(args)。形状不清楚就退回 goto + label，不猜，
try-catch 不还原。还是寄存器，还是不是 jadx。
够确认 extra 真流进 exec，然后你再去 jadx 里只打开那一个
方法看可读 java。这些都有 `--json`、`--limit`、`--regex`。

## agent 那部分：skill + mcp

`skills/matryoshka/SKILL.md` 里有个 skill，让你的 agent 知道
流程（先看污点路径、show 持有者、xrefs、把盲点说出声），
而不是把整个 apk 塞进上下文。

```
/plugin marketplace add nocoe-ohayo/matryoshka
```

或者把 `skills/matryoshka/` 拷到你 agent 放 skill 的地方。
claude code、codex、cursor，读 SKILL.md 的都行。

也有 mcp server：

```
matryoshka mcp
claude mcp add matryoshka -- matryoshka mcp
```

```json
{ "mcpServers": { "matryoshka": { "command": "matryoshka", "args": ["mcp"] } } }
```

37 个工具：analyze_apk、tainted_paths、list_classes、
list_methods、search_strings、search、class_info、show_method、
decompile_method、xrefs、target_info、manifest_info、resources、list_native_libs、
analyze_native、native_strings、endpoints、analyze_binary、
analyze_ipa、analyze_pcap、analyze_js、disassemble、lift_native、
analyze_pcap_deep、native_xrefs、unpack_tree、wasm_info、
analyze_asar、analyze_jar、analyze_dotnet、analyze_boot、analyze_sqlite、analyze_go、analyze_pyc、analyze_oci、analyze_signing、diff_targets。解析好的 apk 在调用之间缓存，后续很快。

也吃一目录 dex。多 dex apk 没问题，重复类第一个 dex 赢，跟 ART 一样。

真数字，我机器上：55mb 的 apk，6 个 dex，26.5 万方法，
105 条污点路径，完整跑大概 15 秒（以前 40 秒，profile 完
砍了热循环；前后都是同样的 105 条）。浏览同一个 apk：
打开之后 search/strings/show 都在半秒内。纯 python，就这样。

盲点，输出里明说：反射和 invoke-custom 调用点会计数，
穿过它们的路径看不见。分发到超过 24 个实现（iterator
那种）当未知处理，不猜。native 代码当然不分析。
加固过的 app 会看着很干净，那什么都不说明。

测试：`python3 -m unittest discover -s tests` —— 319 个，
fixture 是 tests/dexbuild.py 逐字节搭的 dex，
仓库里没有来历不明的样本 apk。

## 不只是 apk 了

同一套零依赖解析器的思路，我老需要别的格式：

```
matryoshka info app.aab            # apk/aab/xapk/ipa……这是啥
matryoshka native app.apk          # .so 列表：架构、导出、jni
matryoshka native app.apk --pattern https://   # .so 里的字符串
matryoshka resources app.apk       # resources.arsc 包/类型/条目
matryoshka binary libfoo.so        # ELF。Mach-O 和 PE 按 magic 认
matryoshka binary app.exe
matryoshka ipa app.ipa             # bundle id、mach-o + 代码签名、framework、provisioning
matryoshka pcap capture.pcap       # 深度：流、tcp 重组、tls、h2、dns 隧道分
matryoshka pcap capture.pcap --shallow   # 旧的只计数摘要
matryoshka disasm app.apk --lib libfoo --symbol JNI_OnLoad
matryoshka disasm libfoo.so --count 200        # arm64 + x86-64 解码器，我写的
matryoshka disasm /bin/ls --addr 0x6d30
matryoshka disasm libfoo.so --symbol JNI_OnLoad --count 200 --cfg
matryoshka lift libfoo.so --symbol JNI_OnLoad   # 伪 c，字符串内联，覆盖率计数
matryoshka js bundle.js            # url、endpoint、密钥（打码）、框架
matryoshka funcs libfoo.so         # native 函数：谁调用谁、碰了哪些字符串
matryoshka unpack firmware.bin     # 递归解包 + 嵌入文件雕刻
matryoshka wasm module.wasm        # imports/exports、名字、producers、data 里的 url
matryoshka asar app.asar           # electron：integrity、webPreferences、ipc
matryoshka diff old.apk new.apk    # 两个版本之间变了啥
matryoshka jar app.jar             # jar/war/class：入口、端点、污点到 exec/sql/反序列化
matryoshka dotnet app.exe          # .net：metadata、pinvoke、入口 -> Process.Start/反序列化
matryoshka boot boot.img           # boot/vendor_boot/vbmeta：ramdisk、cmdline、avb footer
matryoshka sqlite app.db           # sqlite：schema、行数、wal 叠加、敏感列
matryoshka go ./app                # go 二进制：pclntab 函数、buildinfo 依赖/设置
matryoshka pyc app.pyc             # python 字节码：code 树、名字、常量（.pyz 也行）
matryoshka oci image.tar           # docker save / oci layout：config、layer、digest 真校验
matryoshka signing app.apk         # 谁签的：v1/v2/v3、证书、指纹
```

aab 也能当正常路径分析的目标（base/dex + module dex），
xapk/apks 会打开看 info/native。dex 035-041 和 compact dex
都认（cdex 会明说，不装）。html 报告能筛/排序/分组，
有复制路径按钮、深浅色、打印 css，还是单文件。

native 反汇编是真的了：arm64 和 x86-64 解码器从零写的，
调用目标带 plt/符号名，未知编码出 .inst/db 不崩。
拿 97.3 万条指令的 .text 跟 llvm-objdump 对过：
未知 0.021%。lift 再往前一步：一个函数的伪 c，算术变
赋值，cfg 形状允许的地方 cmp+分支变 if/while，调用带上
刚写过的参数寄存器，adrp+add 和 lea 折成一个地址。
不是真反编译器，没类型，寄存器还是寄存器，参数个数是
猜的，lift 不了的留在输出里写 asm("...")，上面有覆盖率
计数。/bin/ls 入口 289/300 条 lift 成功。lift 还会自己读
文件里的字符串表（.rodata、__cstring、.rdata、utf16le），
所以 lea 一个格式字符串出来的是字面量：
bindtextdomain("coreutils", "/usr/share/locale")，不是两个
十六进制数。指向长字符串中间的后缀引用和空字符串，靠
回读输出里剩下的确切地址抓，那是个带形状检查的猜测，
一个恰好指向字符串字节的普通整数也会被变成字面量。

mach-o 代码签名也打开了，binary 和 ipa 都有：
LC_CODE_SIGNATURE superblob、code directory（ident、team
id、hash 类型、页大小、code/special slot 数、adhoc 和
runtime 标志）、alternate code directory、entitlements
plist 的真 key/value（get-task-allow 那些，der
entitlements 只识别标注、不解码）、requirements 里的
字符串，还有 cms 签名 blob 在不在。只解析。hash 不重算，
cms 链不验，所以 present 只代表在，不代表可信。

pe 这边同等待遇：.rsrc 树走一遍（每条的
类型/名字/语言/大小，具名资源也算），manifest 抽出来带
requestedExecutionLevel、uiAccess、assembly identity 和
supportedOS，version info 的字符串和固定
file/product 版本，还有证书表（那个目录值是文件偏移，
不是 rva）的条目类型和 authenticode pkcs7 blob 在不在。
只报告不验签，跟 mach-o 一样。图标和对话框只列不解码。

apk 本身也终于被问谁签的了。signing block 夹在 zip 条目和
central directory 中间，没什么指向它，得从尾记录往回走
（zip64 也行）：v2/v3/v3.1 signer、digest 和签名算法、
min/max sdk、stripping-protection 和 proof-of-rotation
属性连 lineage 里的证书一起，其它 block 也不跳过、直接
报名字（source stamp、play frosting、dependency-info、
walle 渠道块连它的 json）。v1 是 META-INF 里那套老 jar
签名：manifest 和 .SF 的头、X-Android-APK-Signed 的声明、
pkcs7 blob 打开拿里面的证书。证书是 x.509 der 手工解析，
subject/issuer、serial、有效期、sha1/sha256 指纹、key
类型大小和曲线，跨 scheme 按指纹去重，v1+v2+v3 同一把
key 就读成一个签名者。改变故事的东西出 findings：没签名、
只有 v1、android debug key、证书过期、sha1 证书哈希、
1024 位 rsa、.SF 声称有 v2 但 block 里没有、v1 和 v2
对谁签的意见不一致。`info` 带简版。只解析，跟 mach-o
和 pe 一样：digest 不重算，能读出来的证书是声称的签名者，
不是验过的。验签是 apksigner verify 的活，这个告诉你
声称的是什么。

`--cfg` 把你要的窗口切成基本块：leader 是分支/调用目标和
分支或 ret 后面紧跟的那条，边标 fallthrough / branch / call，
上面有块/边/最大块计数。call 不结束块，它会返回，
所以块只是多一条 call 边。这是线性扫描的 cfg，不是控制流
恢复：间接分支（br x2、jmp rax、call [rip+...]）没目标，
窗口外的代码是条通向虚无的边，无条件分支后面的死字节
照样成块，跳转表不解。够在打开更重的东西之前先看清
循环在哪、一个函数有多爱分支。mcp 的 disassemble 也吃 cfg=true。

pcap 也深了：流、带重传/缺口记账的 tcp 重组、tls 握手
（sni/alpn/ja3、证书 cn/san/过期）、http/1、带 hpack 解码的
http/2 帧（huffman 包括）、dns 应答和逐域名隧道分、
明文凭据/旧 tls/过期证书/端口扫描的 findings。加密载荷
还是加密的，这当然。js 还是 bundle 分诊，不是反混淆器。

asar 也吃，electron 应用：pickle 头、文件树、package.json
主入口，integrity 哈希真校验，整文件加分块，被改过的
main.js 会报 mismatch 而不是装没事。然后里面的 js 过一遍
electron 清单：webPreferences 字面量（nodeIntegration 开、
contextIsolation 关、sandbox 关、webSecurity 关）、双向 ipc
通道、contextBridge 的 key、变量参数的 shell.openExternal、
永远点头的 certificate-error 处理、remote 模块、html 里的
csp 和 webview 标签、密钥打码。扫之前注释和字符串先遮罩，
注释掉的 nodeIntegration 不算。变量拼出来的值报
non-literal，自己去看。没写的设置不报，默认值在 electron
各版本翻过面，包里也没写它跑在哪个版本上。

diff 是给更新日用的。两个 apk 进去，一份报告出来：新权限、
变导出的组件、deep link 的 host、debuggable/cleartext 标志、
类/方法/字段的增删、字符串里新 url/host/密钥形状的（打码）
拎到前面、zip 条目按 sha256、native 库的导出/导入变化。
方法算两个哈希：精确字节码，和 shape（opcode 序列 + 解析好
的字符串/方法/字段/类型引用，寄存器和字面量不管），所以
只是寄存器洗牌的重编译读出来是 same-shape，不是四万个方法
全变了。入口 -> 危险 api 路径也比：新增、消失、或者昨天
reachable 今天 tainted。删掉+新增且 shape 唯一对得上的方法
列成 possible renames，possible 这个词是重点。`--fail-on-new
high` 在出现新的污点路径时 exit 2，给 ci 用。混淆过的包
什么都改名，那时增删大多是噪声，顶上的相似度数字会明说，
不装。aab 的 manifest 是 protobuf，那边的权限是字符串扫描
出来的，标了 heuristic。

jar 是 apk 的表哥，待遇一样：class 文件自己解析（常量池、
注解、字节码、bootstrap methods），嵌套 jar 打开（spring
boot 的 BOOT-INF/lib、war 的 WEB-INF/lib），manifest 的
main/start class、service provider、maven pom.properties
依赖清单、互相 shadow 的重复 class、module-info，
servlet/spring/jax-rs 端点从注解和 web.xml 读。然后走
那条路：入口（main、servlet、web handler、消息监听、
service 构造器）到危险调用——exec、反序列化、脚本/表达式
求值、jndi、sql、动态类加载、算法是常量时的弱加密——污点
在操作数栈上追，从 http request / args / env / 文件 /
网络，经过 helper、字段、StringBuilder、concat 的
invokedynamic 和 lambda 捕获。new ProcessBuilder(cmd)
.start() 这种形状能跟住，varargs 数组和构造器填好的对象
都带污点。may-analysis，不是证明：反射和非 lambda 的
invokedynamic 是计了数的盲区，数组元素共用一个污点并集，
虚分发只跟包内 override（上限 24），注解路由是按名字
匹配的，代码里注册的路由看不见，jar 签名只报告不验签。
上限 2 万 class / 128mb class 字节，超了就明说截断。
jadx 1.5.1 的 fat jar 有 6.2 万 class，会截断：27 个入口、
122 个可达危险调用、3 个 tainted，约 40 秒。普通 app jar
一两秒。

dotnet 也吃，老有人塞给我 managed 的
.exe：pe cli header 和 ecma-335 metadata 自己解析（45 张表
全算行宽，#strings/#us/#blob 堆，coded index），assembly
身份和引用、类型/方法、pinvoke 导入、custom attribute
（target framework、debuggable、obfuscation、
internals-visible-to）、manifest resource、user string 里
的 url 拎出来、密钥打码。然后走那条路，token 级 il：
call/callvirt/newobj/ldftn 目标解析，入口（entry point，
或者 .cctor/Main，库的话是 public api）到 process.start、
assembly.load、binaryformatter.deserialize、sql、webclient
下载、powershell、virtualalloc 这类危险 pinvoke。reachable，
不是 tainted——这里没有操作数栈模型，不像 jar——反射/calli
计成盲区。strong-name 签名只报告不验。没有 cli header 的
native pe 干净报错，不装。fixture 是 tests/dotnetbuild.py
逐字节搭的 managed pe。

固件也来，至少 android 形状的那部分：boot.img 头
v0-v4（init_boot 就是没 kernel 的 v4）、vendor_boot v3/v4
带 ramdisk table 和 bootconfig trailer、vbmeta 带它的
descriptor（property、hashtree、hash、kernel cmdline、
chain partition）。section 先嗅出真身（arm64 Image、zImage、
gzip/xz/lz4、cpio、dtb），ramdisk cpio 是 gzip/xz/bz2 或
明文就打开——条目、init 和 .rc、prop.default 里的
ro.debuggable/ro.secure——lz4 明说没解，不装空。cmdline
和 bootconfig 里改变安全故事的 flag 出 findings：
selinux=permissive、verifiedbootstate=orange、verity
logging、debuggable、avb verification-disabled、vbmeta
没签名、avb footer 缺失。avb 只报告不验签，输出里也写了。
fixture 在 tests/test_bootimg.py 逐字节搭。

sqlite 也吃，每个 app 都有一个，而且我不想拿 sqlite
本身去开不可信的 db（trigger、view、它的解析器）。所以
文件格式自己读：header、btree 页、带 overflow 重组的
record、page 1 上的 schema、create table 里抠列名、走
table btree 数行、page 类型/freeblock/freelist 记账，
因为删掉的行留下的正是这些。-wal 兄弟文件按最新 frame
叠加，不然 wal 模式的 db 看着是空的，而最新数据恰恰是
你想要的那部分。抽样 cell 文本给出 url host、邮箱计数
和打码的密钥形状值；行内容不 dump，分诊不是外泄。free
page 只计数不雕刻，without-rowid 的行不数，sqlcipher
看着像垃圾就明说。测试用 stdlib sqlite3 造真 db，再只用
我的解析器读回来。

go 也吃，因为老有人塞给我 strip 过的 go 二进制，好像那
有什么用。strip 拿走的是 symtab，运行时打 traceback 要用
的 pclntab 还在，里面每个函数名都在。所以自己解析：
go1.16+ 的 pcHeader、functab、funcnametab，还有带构建机
源码路径的 file table。buildinfo 也读，内联和指针两种
形式：go 版本、module、每个依赖的版本、build settings
（cgo、goos/goarch、vcs 脏没脏、ldflags）。有 section 就
从 elf/pe/mach-o 的 section 找，没有就带校验的 magic
扫描，反正 pe 把表藏在 .text 里。包计数，main.* 列出来，
链了 os/exec 和 plugin 出 finding，module replace 和没
-trimpath 的 home 目录路径也报。拿真 strip 过的 gh 验过：
go1.27.1、42804 个函数、1318 个包、165 个依赖，
main.main 找得到。链了不等于调用了，sum 只报告不验，
garble 混淆的名字还是混淆的，go1.2-1.15 的 pclntab
认出来明说，不半解析。

pyc 也吃。有人塞给你没源码的字节码，或者 zipapp，而
marshal.loads 开不可信字节会造出真 code object，离运行
样本就差一个 exec。所以 marshal 格式手工解析成普通
dict：header（magic 对 python 版本、时间戳还是 hash）、
code object 树（qualname、文件、行号、参数、flags、
字节码大小）、引用的名字里危险的标出来、字符串常量里
的 url host 和密钥形状的打码、长 bytes/base64 常量标成
疑似内嵌 blob。zipapp 也打开，里面每个 .pyc 都解析，
.py 只计数。引用了名字只是提到了，不是证明调用了。
不做字节码反汇编，opcode 编号每个版本都动，错表比没有
更糟。3.8-3.10 和 3.11+ 两种 layout，更老的 magic
认出来拒绝，不误读。测试拿运行中的 python 编译真源码，
把我的树和真 code object 对。

oci 也吃，给镜像 tar 不给 registry 登录的那种。docker
save 格式和 oci layout 都行，反正一路 tar 下去：先看
config（以什么用户跑、env 里密钥形状的值打码、
entrypoint/cmd、端口、labels），build history 里
curl 管道 sh 和 chmod 777 标出来，然后每个 layer 在
内存里列一遍，什么都不解到磁盘：setuid 二进制、
/etc/shadow 和私钥和 .env、whiteout（后面 layer 删了
文件，前面 layer 的 tar 里它还躺着）、tmp 目录里的
可执行文件、设备节点。digest 真校验，oci blob 对它的
sha256 名字，docker layer 对 rootfs diff_id，对不上
就是 finding。layer 里文件内容不读，列表干净不等于
镜像干净，签名也不验。

## 边界

边界，直说：decompile/lift 是结构化伪代码，不是
jadx/ghidra 输出。没变量/类型恢复，try-catch 不还原，
native 参数个数是猜的，cfg 是对你要的窗口算的。
未知编码出 .inst/db，不猜。pcap 深度不是 wireshark：
不解密，tcp 重组是抓到多少算多少的尽力而为，dns 隧道分
是启发式，不是证据。污点路径会过近似，docs/benchmark.md
里有 precision/recall 数字。asar 的 js 扫描是遮罩后的正则，
不是 ast；integrity 对得上只证明头和字节彼此一致，
不证明它们来自厂商。畸形文件应该变成警告或干净的
报错，永远不该是 traceback 或卡死：解码器和 pcap 解析器
拿变异过的真样本 fuzz 过，找到的东西都在 tests 里当回归。

想看它打中东西：examples/vuln-demo 搭一个故意有漏洞的 apk
（导出 activity -> intent extra -> exec、deep link -> webview）
然后拿工具跑它。docs/benchmark.md 里有 80 个标注案例上的
误报数字，precision/recall 和它错在哪，不挑好的说。
也有 github action（action.yml），想在 ci 里用 --fail-on high 就用。
