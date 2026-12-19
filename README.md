# Ylenia CTF ToolsBox v0.2.2

一个**插件配置驱动**的 CTF 杂项 / 隐写 / 文件分析 / 流量取证调度台。
主程序只做四件事：选文件、渲染插件按钮、安全地拉起外部进程、把输出收进统一面板与报告。
分析能力来自 `plugins.json` 与内置 `internal` 操作，新增工具不需要改主程序。

> 65 个内置能力 + 15 个网页工具 + 37 个随包外部工具，共 117 个开箱即用；另外 27 个外部工具可在「导入工具」里补全。
> 通过候选路径自动找到（binwalk / file / xxd / 7z / tshark / Volatility / UPX / StegSolve 等），
> 缺哪个、该放哪，环境自检会直接告诉你。

---

## 1. 快速开始

### 图形界面

双击 **`启动.vbs`**（推荐）：完全无 CMD 窗口，启动失败会弹窗提示，并把完整堆栈写进 `output/launch.log`。

启动时会播放约 0.8 秒的紫色渐变矢量动画（自绘显示器轮廓 + 光晕 + 标题淡入 + 进度条），
点击任意位置可跳过；不想看可在 `plugins.json` 的 `settings.splash` 设为 `false`。
`start.bat` 是同一入口的别名；需要看控制台输出时用 `debug.bat`。
启动器本身也支持命令行参数，例如 `python launcher.pyw --list` 可先检查环境而不打开界面。

或者命令行：

```bat
cd /d D:\CoT
python -m ctfbox
```

### 命令行（脚本化 / 自测）

```bat
python -m ctfbox --list                 # 插件清单与可用状态
python -m ctfbox --check                # 环境自检
python -m ctfbox --run in_filetype --file samples\demo_tail.png
python -m ctfbox --run ext_steghide --file a.jpg --set passwd=123456 --report
python -m ctfbox --run in_base --text "ZmxhZ3tiNjR9"          # 不需要文件
python -m ctfbox --run in_xorsingle --text "0x242e2325"        # 支持 hex/转义
python -m ctfbox --triage samples\demo_pseudo.zip --preset zip
```

### 自检

```bat
python tests\selftest.py      # 内置操作 + 插件配置 + 外部工具调度
python tests\ui_smoke.py      # 窗口构建 + 多面板 + 并发 + 内联文本 + 拖放（无界面）
```

---

## 2. 界面怎么用

- 顶部选择/粘贴文件路径，或直接把文件拖进窗口任意位置。
- GUI 工具（StegSolve、TweakPNG、010、ARCHPR、RX-SSTV 等）会显示成「↗ 独立窗口程序」面板：
  说明用途、启动命令和注意事项，点「启动工具」才打开工具自己的窗口；控制台工具的输出仍留在面板里。
- 左侧是插件库：
  - `◆` 内置能力，永远可用（绿色）
  - `▶` 外部工具已找到（蓝色）
  - `↗` 独立窗口 GUI 工具（紫色）
  - `○` 未安装（灰色），面板里会显示查找结果，仍可强行执行
- **Ctrl+K** 打开快速查找：输入工具名/功能/别名（如 `lsb`、`qr`、`zip`、`rsa`、`pcap`），↑/↓ 选择，Enter 打开。
- 侧栏顶部有类型筛选条：`全部 / 压缩包 / 图片隐写 / 流量 / 二进制 / 逆向 / 密码 / 基础`，
  点一下只显示该类工具并跳到列表顶部。
- **三列布局**：左列是工具列表，右侧工作区再分成两列：左列是工具面板/参数，右列是结果输出；中间的分割线可以左右拖动。
- 界面采用圆角按钮、柔和边框和更宽松的行距，输入框/下拉框/滚动条也做了统一风格。
- 顶部「收起侧栏」可把左侧工具区藏起来；面板头部的「收起配置」只收起工具参数列，让结果输出占满右侧。
- 输出区支持自动换行、复制 Flag；参数区支持「恢复默认」。
- 左侧工具**单击只选中**（下方说明卡显示用途、状态和程序路径，↑/↓ 可切换），
  **双击或按 Enter 才在右侧打开面板**；可勾选「隐藏缺失」只看已安装工具。
- 打开的面板里是：目标文件、直接输入文本、参数、命令预览；点「执行」才真正运行。
- 点面板里的「执行」才开始运行；执行时配置自动收起，输出占满面板。
- 每个插件一个面板：可以同时开多个、同时运行，输出互不覆盖。
- 「↺ 最近使用」会记住最近打开的工具（最多 8 个，重启后保留）。
- 关闭面板：面板右上角 `✕`、`Ctrl+W`、鼠标中键点标签、右键标签菜单（可关闭其他/全部）。
- 选择文件后左侧顶部自动出现「★ 推荐」，按文件类型给出最可能用到的工具。
- 输出区可暂停「自动滚动」，面板内可「复制命令」直接粘到终端。
- 输入来源三种：文件、文本、二者皆可；XOR / Base / 凯撒 / 哈希可直接粘贴文本，不必选文件。
- 文本支持 `0x…`、`hex:…`、`\x41` 写法。
- `一键筛查`（F5）= 打开预设面板，列出步骤与可用性；点执行后按顺序跑，自动跳过未安装项。
- 选中图片文件时，工作区顶部会直接显示缩略图（最大 460×280），单击可打开原图。
- 图片类工具先在工作区预览结果，点「保存」/「全部保存」才写到**输入文件同级目录**。
- 非图片工具产物默认写到输入文件同级目录；无输入文件或目录不可写时回退 `output/`。
- 每个面板可单独复制 / 导出，执行记录仍追加到 `output/report.txt`。

快捷键：`Ctrl+O` 选择文件、`Ctrl+W` 关闭面板、`Ctrl+L` 清空输出、`Ctrl+S` 导出、
`Ctrl+Enter` 执行当前面板、`Ctrl+F` 搜索插件、`Ctrl+Tab` 切换面板、`↑/↓` 选择插件、
`Ctrl+R` 重载插件、`F5` 筛查、`Esc` 取消当前面板。

---

### 网页工具箱（独立按钮）

顶部「网页工具」按钮打开独立窗口，单击卡片用默认浏览器打开，不占用本地进程，也不混在左侧工具列表里：

| 站点 | 用途 |
| --- | --- |
| HiEncode | 中文编码/解码/加密合集 |
| CMD5 / Somd5 / CrackStation | 哈希反查 |
| Aperisolve | 上传图片自动跑 zsteg/steghide/binwalk 等 |
| Quipqiup | 单表替换/凯撒自动破解 |
| dCode | 古典密码/编码大全 |
| CyberChef 在线版 | 编码/解码/取证配方 |
| FotoForensics / 29a | ELA 图片取证 |
| Metadata2Go | 在线元数据 |
| VirusTotal | 样本在线分析 |
| Bugku CTF 工具 / tool.lu | 中文在线工具合集 |
| Base64 Decode | 在线 Base64 |

链接在 `plugins.json` 里，`type: "web"` + `url` 即可增删；不需要联网配置。

## 分发版（免 Python）

已经可以打成一个便携 ZIP，目标机器不需要装 Python：

```powershell
powershell -ExecutionPolicy Bypass -File build_portable.ps1
```

输出：

```text
dist/YleniaCTFBox-<version>-win64.zip   （完整包约 375 MB，解压后约 500 MB）
```

版本号取自 `ctfbox/__init__.py`；同名 zip 已存在时脚本会拒绝覆盖。
**日常修改不打包**，只有明确说“出个新包”时才提升版本号并构建；
旧版本 zip 和对应的 `SHA256-<version>.txt` 保留，不互相覆盖。

- 双击 `YleniaCTFBox.exe` 启动，带图标和版本信息
- 内置 64 个工具、15 个网页工具、全部插件配置
- 缺失的外部工具保持灰色，接口还在：
  - 「文件 → 工具路径配置」指定 exe
  - 或把程序放到 `tools/` 下，程序会自动递归查找
  - 详细提示会显示在工具说明卡里
- `plugins.json` 在 exe 旁边，可直接编辑
- 分发包内置 `--dist-check` 自检（插件加载 / PIL / NumPy / QR 解码）

构建脚本会清掉本机绝对路径（`D:/Software`、`C:/Users` 等），
所以别人拿到后不会看到你的私有路径。

## 3. 内置能力（无需安装任何东西）

| 插件 | 作用 |
| --- | --- |
| 文件识别与指纹 | 类型/尺寸/MD5/SHA/熵/ZIP 与 PNG 容器概览，替代 `file` |
| 可打印字符串 | ASCII + UTF-16 字符串提取，替代 `strings` |
| 特征扫描 | binwalk-lite：扫描内嵌文件头；检查 PNG/JPEG/ZIP/PDF 结束标记后的附加数据 |
| Flag / 线索扫描 | 扫描 `flag{...}`、关键字赋值、Base64、长十六进制 |
| 熵值分布 | 逐块熵，定位压缩/加密/拼接区间 |
| 十六进制预览 | 头/尾/指定偏移 |
| 哈希摘要 | MD5 / SHA1 / SHA256 / SHA512 / CRC32 |
| PNG 结构审计 | 数据块、CRC、tEXt/zTXt/iTXt、未知块、IEND 后数据 |
| 图片格式转换 | PNG/JPEG/BMP/GIF/TIFF/WebP/ICO 互转，自动识别内嵌 PNG，JPEG 透明背景铺白 |
| 位平面（全部 8 层） | 一次生成 bit0-bit7，工作区预览，点击保存到输入目录 |
| 位流搜索 | 通道组合 × bit0-7 × 行/列 × MSB/LSB，搜 flag/PNG/ZIP/IHDR |
| PNG CRC / 宽高修复 | 重算坏 CRC；按 CRC+IDAT 长度反推被改坏的宽高；embedded=1 可修复前缀中的内嵌 PNG |
| PNG LSB 提取 | 0-7 位平面 × RGB(A) 自动扫描，输出文本与比特流 |
| ZIP 结构与伪加密检测 | 区分正常 / 伪加密 / 真加密 / AES，检查标志位不一致 |
| ZIP 伪加密修复 | 生成可解压副本并验证 CRC |
| 单字节 XOR 爆破 | 256 个密钥按可读性排序 |
| 重复密钥 XOR | 已知密钥直接解码；未知时汉明距离推断密钥长度 |
| Base / 编码转换 | base64/32/16/85、url、rot13，支持自动链式解码 |
| 凯撒 / ROT13 / Atbash | 26 个移位全部评分 |
| 文本变换 | 字符/行/词倒序、大小写互换、去空白、排序、去重 |
| ROT47 | ASCII 33-126 循环移位 |
| 摩尔斯电码 | 编码/解码，支持 ·− 写法 |
| A1Z26 | 1-26 与 A-Z 互换 |
| 培根密码 | A/B 五位一组（经典 24 字母） |
| 栅栏密码 | 按栏数编码/解码 |
| 维吉尼亚密码 | 需要字母密钥，保留非字母字符 |
| 转义解码 | \uXXXX、\xNN、HTML 实体、%XX |
| 哈希类型识别 | 按长度/前缀猜 MD5/SHA/NTLM/bcrypt |
| 图片镜像 / 翻转 / 反色 | 二维码倒置、镜像、旋转、反色，输出到 output |
| 图片通道 / 位平面 | 导出 R/G/B/A 或某个 bit plane 为灰度图 |
| 按偏移雕刻文件 | 从指定偏移截取并保存，提取内嵌文件 |
| 图片拼图（自动拼接） | gaps 风格：按 3x3/4x4/auto 自动还原打乱的方形拼图 |
| RSA 工具 | 解析 n/e/c/p/q/d，小因子、Fermat、小指数开方并解密 |
| 仿射密码 | a,b 编解码与全参数爆破 |
| checksec | ELF/PE 的 PIE/NX/Canary/RELRO/ASLR/DEP/CFG |
| PE 结构信息 | 节表、熵、导入表、加壳提示 |
| JWT 解码 / 校验 | 解码 header/payload，显示时间字段，校验 HS256/384/512 |
| 哈希短爆破 | 常见口令 + 0~99999 数字，支持 MD5/SHA1/SHA256/SHA512 |
| Playfair 密码 | 5x5 方阵双字母替换，自动补 X |
| 列置换密码 | 按字母密钥列置换 |
| 音频频谱图 | PCM WAV 转 PNG，音频隐写看字母/波形 |
| 文件头补全 / 移除 | 补 magic 或去掉开头干扰字节 |
| 时间戳转换 | Unix 秒/毫秒、Windows FILETIME、日期字符串 |
| 维吉尼亚变种 | Autokey、Beaufort、Variant Beaufort、Porta |
| Polybius 方格 | 5x5 坐标编码/解码 |
| Bifid 密码 | 方格坐标分行/列重排 |
| Hill 希尔密码 | 2x2 / 3x3 矩阵模逆 |
| RC4 | 流密码加解密 |
| Base58 / 62 / 94 | 非标准 Base 编码 |
| 零宽字符隐写 | \u200b/\u200c 编码与提取 |
| Brainfuck / Ook | 轻量解释器 |
| 冷门编码 | Quoted-Printable、Base64URL、UTF-7、Punycode、EBCDIC |
| JPEG 结构审计 | 标记链、Exif/COM、EOI 后附加数据 |
| JPEG 高度检测/修复 | 解析熵数据 MCU 行数，生成候选高度图，预览后保存 |
| GIF 帧提取 | 拆帧导出 PNG、延时、注释 |
| BMP 信息 | 位深、调色板、像素偏移、尾部数据 |
| TIFF 标签 | 遍历 IFD 标签 |
| 空白字符隐写 | 行尾空格/Tab 编码与提取 |
| 自动雕刻内嵌文件 | 按文件头批量导出内嵌文件 |
| PNG 文本 / IDAT | 导出文本块与解压后的 IDAT |
| 二维码 / 条码解码 | zxing-cpp + pyzbar，自动镜像/翻转/旋转/反色 |
| 二维码生成 | 文本生成 QR PNG |
| 音频摩尔斯解码 | WAV 键控音转摩尔斯/文本 |
| SSTV 模式识别 | 读 VIS 头识别 Martin/Scottie/Robot/PD |

内置能力只依赖标准库；PNG LSB 额外需要 Pillow（numpy 可选，用于加速）。

---

## 4. 外部工具插件

配置里已收录 86 个外部插件（隐写、二进制、压缩包、逆向、内存磁盘、流量、爆破），
本机当前可直接使用的有 77 个；另有 15 个网页工具（不占本地依赖）。其中从 `D:\Software` 与 `D:\CTF\tools` 里找到的包括：
7-Zip、binwalk、hashcat、john / zip2john、file、xxd、unzip、pdftotext、
Volatility 3、qemu-img、UPX、ffprobe、sqlite3、StegSolve（jar）、
tshark / capinfos / dumpcap、strings / readelf / objdump / gdb、TweakPNG、010 Editor、QR Research、bkcrack、Ghidra、IDA、x64dbg/x32dbg、
OpenSSL、ffmpeg、GPG。
两个目录只做了只读扫描，没有修改其中任何文件。

另外还接入了本机常用 GUI：TweakPNG（x64）、ARCHPR 压缩包密码恢复、
RX-SSTV 音频解码、010 Editor、QR Research。它们都做成「无需输入文件」的启动器，
点执行后打开程序，再在工具内部选择文件或音频。

另外从天狐渗透工具箱（`D:\CTF\天狐渗透工具箱-社区版V3.0\tools`）里挑了几个对杂项/逆向有用的 GUI 工具：
**BerylEnigma**（编解码/RSA/古典密码）、**DecryptTools**（常见 Web 加密）、
**BlueTeamTools**（编码/JWT/反序列化）、**JD-GUI**（jar/class 反编译）。
天狐里数量最多的是 Web 渗透/漏洞利用/WebShell 管理类工具（Cobalt Strike、Behinder、mimikatz 等），
与杂项/隐写定位不符，也有明显攻击性，因此**没有接入**。

### 可选外部工具怎么装

程序会自动在 `PATH` 和 `D:\CoT\tools` 下查找这些工具；装好就变成绿色可用，不用改配置。

**ExifTool**（元数据，最常用）
```bat
winget install --id OliverBetz.ExifTool -e --source winget
```
如果 winget 网络/证书报错，手动下载 `exiftool-*_64.zip`（exiftool.org），解压到
`D:\CoT\tools\exiftool`，把 `exiftool(-k).exe` 改名成 `exiftool.exe`。

**steghide**（JPEG/BMP/WAV 隐写）
下载 Windows 版 zip 解压到 `D:\CoT\tools\steghide\steghide.exe`；
或者用 Kali/WSL：`apt install steghide`。

**zsteg**（PNG/BMP LSB）
需要 Ruby：`gem install zsteg`，把 `zsteg.bat` 放到 `D:\CoT\tools\zsteg\`；Kali 自带。

**pngcheck / foremost**
优先用 Kali/WSL 安装；Windows 版放到 `D:\CoT\tools\pngcheck\`、`D:\CoT\tools\foremost\`。

> 二维码解码、二维码生成、音频摩尔斯、SSTV 识别已经内置，依赖放在 `vendor/`，不需要 pip。

### CyberChef（应用窗口）

CyberChef 现在是内置操作，不再走 `cmd /c start`：

- 自动查找 `D:\Software\CyberChef\CyberChef_v11.5.0.html`
- 或 `tools/CyberChef.html`
- 默认用 Edge 的 `--app` 模式打开：无地址栏、无标签栏，看起来像一个独立应用窗口
- 参数 `mode` 可改为 `browser`，用默认浏览器打开
- 找不到本地文件时自动打开在线版

Tkinter 本身不能渲染 HTML/JS，所以这不是“嵌进 Tk 面板”，而是**无地址栏的 Edge 应用窗口**。
真要嵌进面板需要 WebView2/pywebview/CEF，会增加依赖和打包复杂度；当前方案先保证能用、看起来整。

### 输出位置

图片类工具的结果先在**工作区预览**，不直接落盘；点击「保存」或「全部保存」后，默认写到输入文件同级目录。

非图片工具仍然直接写到输入文件同级目录。

- 文件 → 勾选/取消「输出到输入文件同级目录」
- 没有输入文件（纯文本工具）→ `output/`
- 输入目录只读 → 自动回退 `output/`
- 报告仍然在 `output/report.txt`
- 每个面板的「打开输出文件夹」打开当前输入目录

## 两种工具导入

### A. 工具箱已有，但本机没装

适用于左侧已有条目、但显示「缺失」的工具。

1. 打开：**文件 → 导入工具… → 补全已有但缺失的工具…**
2. 也可以点开缺失工具面板里的 **导入程序…**
3. 在对应行点 **选择程序…**，选中 exe / bat / cmd
4. 点 **保存并重载**
5. 该工具的全部子命令会一起变为可用

说明：

- 一次指定的是 `provider`，例如 tshark 的 3 个子命令只填一次路径
- 也可以把程序放进项目 `tools/` 目录，程序会递归查找；点「打开 tools 目录」可直达
- 如果是缺少 `.jar` 这类附带文件，列表会单独显示「选择并导入…」，选中后自动复制到项目 `tools/` 的约定位置

### B. 工具箱没有，要新增

1. 打开：**文件 → 导入工具… → 添加工具箱没有的新工具…**
2. 填名称、类型、分类
3. **程序文件**：点「选择…」选中 exe / bat / cmd
4. **参数**：填参数模板，例如 `"{file}" -o "{outdir}"`
5. 复杂命令（WSL、脚本、已有完整命令）可以不选程序文件，直接填 **高级：完整命令模板**
6. 保存后自动写入：
   - `providers`：登记程序文件路径
   - `plugins`：登记工具条目
7. 保存后立即重载并选中新工具

占位符：`{file}`、`{outdir}`、`{stem}`、`{wslfile}`、`{wsloutdir}`。

### 用户安装后的缺失清单

公开包为 144 个插件（65 内置 + 15 网页 + 64 外部），其中 37 个外部工具随包，共 117 个开箱即用；其余 27 个外部工具需要用户导入或系统已有。构建方式见 [docs/GitHub发布规划.md](docs/GitHub发布规划.md)，完整清单见 [docs/安装后工具状态.md](docs/安装后工具状态.md)，剩余工具的安装来源见 [docs/剩余外部工具导入指南.md](docs/剩余外部工具导入指南.md)。

### 统一工具接入（Provider）

外部工具不再每条插件重复写 `exe` 和 `candidates`，而是先在顶层 `providers` 定义一次：

```json
"providers": {
  "7z": {
    "label": "7-Zip",
    "exe": "7z",
    "candidates": ["{project}/tools/7-Zip/7z.exe"]
  }
}
```

每个工具插件只引用 provider：

```json
{
  "id": "ext_7zlist",
  "name": "7-Zip 列表（-slt）",
  "type": "cmd",
  "provider": "7z",
  "command": "7z l -slt \"{file}\"",
  "needs_file": true
}
```

好处：

- 一个可执行文件只维护一份路径和候选位置
- `tool_paths` 按 provider 保存：指定一次，所有子命令同时生效
- 加载时自动把 provider 的 `exe` / `candidates` / `requires` 合并进插件
- 旧的写法仍然兼容；内置工具继续走 `OPS` 统一框架
- 公开包中 64 个外部工具归并为 45 个 provider
- 分发时 `tools/prepare_dist.py` 会同步清理 provider 里的本机路径

当前内置工具、外部命令、GUI、网页分别由 `op`、`provider`、`url` 驱动，统一走同一套解析、状态、参数、执行和结果框架。

### 快速查找

工具多的时候不用翻侧栏：

- 顶部「快速查找 Ctrl+K」
- 搜索框支持别名：`lsb` → 位平面/隐写，`qr` → 二维码，`zip` → 压缩包/伪加密，`rsa`、`pcap`、`exif`、`morse`、`sstv` 等同理
- 输入后侧栏直接变成**按匹配度排序的平铺结果**，不再按分类折叠

### 添加自己的工具（用户自对接）

「文件 → 导入工具… → 添加工具箱没有的新工具…」可填写程序文件和参数；保存后写入 `providers` + `plugins.json` 并立即出现。

命令模板支持 `{file}`、`{outdir}`、`{wslfile}`、`{wsloutdir}` 等占位符，例如：

```text
wsl -e exiftool -a -u -g1 "{wslfile}"
wsl -e steghide extract -sf "{wslfile}" -p "{passwd}" -xf "{wsloutdir}/out.bin" -f
"D:/Tools/foo.exe" "{file}" -o "{outdir}"
```

这条通道不绑定 WSL，也不绑定固定工具；任何本机命令、WSL 命令、绝对路径程序都能接。

### WSL 里的工具怎么接

如果 Windows 侧没装，但 WSL 里有，可以直接用 **WSL · 工具名** 这组插件，程序会自动把
`D:\x\y` 转成 `/mnt/d/x/y`（占位符 `{wslfile}`、`{wsldir}`、`{wsloutdir}`）。

当前已接：`exiftool`、`steghide`、`zsteg`、`pngcheck`、`foremost`、`binwalk`、`tesseract`。
用法和 Windows 版完全一样，只是命令走 `wsl -e ...`；产物默认落在输入文件同级目录，无输入文件时落 `output/`。

工具定位顺序（`ctfbox/resolve.py`）：

1. `plugins.json` → `tool_paths` 中按插件 id 或程序名显式指定；
2. 插件自己的 `candidates` 列表（支持 `*` / `**` 通配，可写多个安装位置）；
3. 系统 `PATH`（含 `settings.extra_paths`）。

所以分享配置给朋友时，把 `candidates` 里本机专属的 `D:/Software/...` 删掉或改成对方的路径即可，
其余逻辑不用动。

`cmd_input` 插件（如 steghide）的密码只在运行时填入，不进命令行历史、不写进报告的命令行部分。

---

## 5. plugins.json 结构

```json
{
  "settings": {
    "output_dir": "output",
    "report_file": "report.txt",
    "default_cwd": "output",
    "timeout": 0,
    "extra_paths": []
  },
  "tool_paths": { "exiftool": "D:/Tools/exiftool/exiftool.exe" },
  "plugins": [
    {
      "id": "ext_exiftool",
      "name": "ExifTool 元数据",
      "type": "cmd",
      "category": "隐写与图片",
      "command": "exiftool -a -u -g1 \"{file}\"",
      "exe": "exiftool",
      "candidates": ["D:/Software/exiftool/exiftool.exe"],
      "desc": "读取全部元数据",
      "save_report": true
    }
  ],
  "presets": [
    { "id": "triage", "name": "杂项快速筛查", "steps": ["in_filetype", "in_magic", "in_pngcheck"] }
  ]
}
```

字段：

| 字段 | 说明 |
| --- | --- |
| `id` | 唯一标识，预设、`tool_paths`、CLI `--run` 都用它 |
| `name` | 界面显示名 |
| `type` | `cmd` / `cmd_input` / `gui` / `internal` |
| `category` | 左侧分组，首次出现顺序即分组顺序 |
| `command` | 参数模板；`gui` 也用它启动 |
| `exe` | 程序名或路径，用于解析与替换 argv[0] |
| `candidates` | 候选绝对路径/通配符，按顺序尝试 |
| `inputs` | 运行时输入项：`key/label/default/secret/hint` |
| `params` | `internal` 的默认参数（可被 inputs 覆盖） |
| `op` | `internal` 对应的内置函数名 |
| `cwd` | `output` / `project` / 绝对路径；默认 `output` |
| `timeout` | 秒，0 = 不限制 |
| `max_parallel`（settings） | 同时运行的面板上限，默认 4 |
| `shell` | 默认 false。需要 shell 特性才打开（有注入风险） |
| `needs_file` | 是否需要目标文件，默认 true；GUI 启动器可设为 false 表示无需输入 |
| `source` | 输入来源：`file` / `text` / `either`，默认 `file`；纯文本仅内置操作支持 |
| `requires` | 可选，必须存在的附带文件（支持 `{project}` / 通配符）；缺失时插件显示未安装 |
| `save_report` | 是否写入 report.txt |

占位符：`{file}` `{filename}` `{stem}` `{ext}` `{filedir}` `{outdir}` `{project}`
（WSL 插件另用 `{wslfile}` `{wsldir}` `{wsloutdir}`），
以及 `inputs` 中定义的任意 key（如 `{passwd}`、`{key}`、`{mode}`）。

命令模板按 shell 风格切分成 argv 后**整参数替换**，不经过 shell，所以中文/空格路径安全；
模板里含空格的参数请用双引号包起来，例如 `-o"{outdir}/my dir"`。

`type` 行为：

- `cmd`：捕获 stdout+stderr，实时显示，结束写报告；
- `cmd_input`：运行前弹窗收集 `inputs`，再按 `cmd` 执行；
- `gui`：直接启动程序（DETACHED），不阻塞界面、不捕获输出；
- `internal`：调用内置函数，不创建进程。

---

## 6. 目录结构

```text
D:\CoT\
├─ 启动.vbs                  无 CMD 窗口启动（推荐）
├─ launcher.pyw              启动器：环境检查 / 错误弹窗 / 日志
├─ start.bat / debug.bat     别名 / 控制台调试
├─ plugins.json              唯一需要维护的配置
├─ ctfbox\
│  ├─ __main__.py            CLI 入口（--list/--check/--run/--triage）
│  ├─ ui.py                  Tkinter 界面：多面板 / 并发 / 拖放
│  ├─ dnd.py                 Windows 拖放支持（ctypes）
│  ├─ splash.py              启动动画（Pillow 逐帧绘制）
│  ├─ model.py               plugins.json 解析与校验
│  ├─ resolve.py             工具定位
│  ├─ runner.py              命令模板、子进程、输出解码、取消
│  ├─ builtins.py            15 个内置分析操作
│  └─ report.py              输出目录与报告
├─ tests\                    selftest.py / ui_smoke.py
├─ tools\make_samples.py     重新生成演示样本
├─ samples\                  演示用隐写/伪加密样本
├─ vendor\                   可选依赖：pyzbar / qrcode / zxing-cpp
└─ output\                   所有产物与 report.txt
```

---

## 7. 相对原描述的调整（以及为什么）

1. **增加"可用性探测"与状态标记**：原方案假设工具都在 PATH；实际机器上 exiftool/binwalk 等常常没有。
   现在插件照常列出，但会标明未安装、给出已查找的候选路径，并允许强行尝试。
2. **增加 `candidates` / `tool_paths`**：Windows 上工具经常不在 PATH（本机 7-Zip、Wireshark 就是），
   逐个配置绝对路径太啰嗦，用候选列表 + 通配符更实用。
3. **补齐"零依赖"内置能力**：除原列的 zip 伪加密、XOR、Base、凯撒外，增加文件指纹、特征扫描、
   PNG 结构审计、LSB、熵值分布、Flag 扫描。这样工具没装齐也能完成大部分杂项初筛。
4. **命令模板改为 argv 列表执行**（默认不经过 shell）：避免空格/中文路径被拆开，也避免命令注入；
   代价是管道、重定向需要显式开 `shell: true`。
5. **增加 CLI 与自动化测试**：GUI 不方便回归，`--run` / `--triage` 同时是脚本接口和测试入口。
6. **预设会跳过未安装工具**，不会因为一个工具缺失导致整条链停在报错。
7. **GUI 工具不再阻塞**：`gui` 类型直接拉起后返回；命令行工具才等待并捕获输出。
8. **图片工具先预览，点击保存到输入文件同级目录**；非图片工具直接写输入目录，报告仍统一在 `output/report.txt`；
   面板里的「打开输出文件夹」会打开当前输入文件所在目录。
9. **点击不再直接执行**：单击选中、双击打开右侧独立面板（来源、参数、命令预览 + 执行按钮），
   多个面板可并发运行；支持从资源管理器拖入文件、批量文件、收藏、最近使用、会话恢复。
10. **浏览器式标签栏**：每个标签自带 ✕，支持中键/右键关闭与溢出滚动；
    输出面板支持查找、自动滚动开关、复制命令。
11. **工具路径配置页**：在文件菜单里为每个外部工具指定 exe，留空则自动查找；
    保存后写回 plugins.json 并重载。

尚未做（原描述的后续迭代）：插件管理图形界面、单工具路径配置页、批量文件、拖拽、流量对象可视化、LSB 图片预览窗。

---

## 8. 已知限制

- 只处理单文件；不解析复杂 Pwn / 密码学协议。
- 外部工具参数模板按 Windows 习惯写；Kali 上部分命令可直接用，但 `binwalk -Me`、`jadx` 等
  仍建议按平台各维护一份 `plugins.json`。
- `cmd_input` 只支持文本输入，不支持工具内部的交互式问答（例如 hashcat 的运行时菜单）。
- 输出解码按 UTF-8 优先、GBK 回退；极端混合编码仍可能出现个别乱码。
- 报告默认截断单次输出到 256 KiB，可在 `settings.max_report_bytes` 调整。

---

## 9. 免责声明

仅用于学习、CTF 竞赛与自有文件分析。请勿用于未经授权的取证、攻击或他人数据。
