# Ylenia CTF ToolsBox

Ylenia CTF ToolsBox 是面向 CTF 竞赛、安全分析与电子数据取证场景的 Windows 桌面工具箱。程序采用插件配置驱动架构，将内置分析功能、外部命令行工具和网页工具集中在统一界面中，支持多标签、文件拖拽、结果预览和报告导出。

当前版本：**v0.3.0**

- 仓库：<https://github.com/Zaccaria-Y/Ylenia-CTF-ToolsBox>
- 发布页：<https://github.com/Zaccaria-Y/Ylenia-CTF-ToolsBox/releases>

## 功能概览

- 图片与隐写：PNG/JPEG 结构分析、位平面、LSB 提取、二维码、EXIF、图片格式转换
- LSB 结果识别：提取到图片载荷时自动预览，支持位序与更多通道组合
- 文件分析：文件类型识别、字符串提取、熵分析、字节预览、数据库与 Office 文档提取
- 压缩包：ZIP 结构检查、伪加密修复、7-Zip 列表与解压、bkcrack 已知明文攻击
- 图像修复：PNG CRC 修复、JPEG 高度检测与修复
- 取证工具：Volatility 3、qemu-img、binwalk、FFmpeg/FFprobe、pdftotext
- 安全工具：John the Ripper、hashcat、OpenSSL、GPG；SNOW 空白字符隐写
- 外部工具：通过 provider 统一管理路径，支持批量配置与导入
- 工作流：多标签、标签拖动排序、并发执行、取消任务、结果预览、日志导出、配置导入导出

## 下载与运行

从 [Releases](https://github.com/Zaccaria-Y/Ylenia-CTF-ToolsBox/releases/latest) 下载：

> 运行发布版请从 Releases 下载压缩包。源码目录中的启动脚本用于开发环境，需要 Python，不属于发布包内容。

~~~text
YleniaCTFBox-0.3.0-win64.zip
~~~

解压后运行：

~~~text
YleniaCTFBox.exe
~~~

运行环境：

- Windows 10/11 x64
- 发布包已包含 Python 运行时，无需单独安装 Python
- 部分工具使用系统 WebView2、WSL 或显卡驱动，相关功能会按环境显示可用状态

## 当前工具配置

当前发布配置共 150 个插件：

| 类型 | 数量 |
|---|---:|
| 内置工具 | 67 |
| 网页工具 | 15 |
| 随包外部工具 | 41 |
| 可直接使用 | 123 |
| 可导入外部工具 | 27 |

随包工具包括：

- 7-Zip、UPX、bkcrack、binwalk、Volatility 3、qemu-img、SQLite 3
- FFmpeg、FFprobe、ExifTool、GNU strings/readelf/objdump、pdftotext
- TweakPNG、QR Research、StegSolve、BerylEnigma、JD-GUI、DecryptTools、BlueTeamTools、RX-SSTV、ZipCenOp
- SNOW 空白字符隐写
- John the Ripper、zip2john、hashcat、OpenSSL、GPG、file、unzip、xxd
- Java Runtime 21

其他工具可通过界面导入。工具定位依次采用：工具路径覆盖、providers 配置、候选路径、tools/ 递归查找、系统 PATH。

## 使用方式

### 图形界面

1. 选择文件，或将文件拖入窗口。
2. 在左侧选择工具。工具列表包含说明；单击选中，双击或按 Enter 打开工具面板。
3. 在面板中确认参数并执行。
4. 在右侧查看输出日志、图片预览或生成结果；预览区与日志区可拖动调整。

界面主要操作：

- 快速查找：Ctrl+K
- 选择文件：Ctrl+O
- 执行当前面板：Ctrl+Enter
- 导出当前日志：Ctrl+S
- 关闭当前面板：Ctrl+W
- 环境自检：帮助菜单
- 检查更新：帮助菜单

### 命令行

~~~powershell
python -m ctfbox
python -m ctfbox --list
python -m ctfbox --check
python -m ctfbox --run in_filetype --file samples\demo_tail.png
python -m ctfbox --run ext_steghide --file image.jpg --set passwd=password --report
python -m ctfbox --triage samples\demo_pseudo.zip --preset zip
python -m ctfbox --open in_imgconvert
~~~

## 工具导入

### 已有工具补全

适用于配置中已有条目、但本机缺少程序的情况：

~~~text
文件 → 导入工具… → 补全已有但缺失的工具…
~~~

选择对应程序后保存，相关 provider 下的全部子命令会同时生效。缺少附带文件的工具可通过同一入口导入，文件会复制到项目约定目录。

### 新增工具

~~~text
文件 → 导入工具… → 添加工具箱没有的新工具…
~~~

填写名称、类型、分类、程序文件和参数后保存。程序文件会自动登记为 provider；也可以直接填写完整命令模板。

常用占位符：

~~~text
{file}  {filename}  {stem}  {ext}  {filedir}
{outdir}  {project}  {wslfile}  {wsldir}  {wsloutdir}
~~~

## 配置管理

插件配置位于 plugins.json，包含：

- plugins：工具条目
- providers：外部程序定义
- tool_paths：程序路径覆盖
- presets：预设执行流程
- settings：输出模式、并行数、超时和报告设置

文件菜单提供：

~~~text
导出配置…
导入配置…
重新加载插件
~~~

导入配置前会校验插件结构，并自动备份当前配置。添加自定义工具、修改工具路径时也会生成备份文件。

## 从源码构建

~~~powershell
python -m pip install pyinstaller pillow numpy tkinterdnd2
powershell -ExecutionPolicy Bypass -File build_portable.ps1
~~~

构建脚本会：

1. 使用 PyInstaller 生成 Windows 便携程序
2. 生成公开版插件配置
3. 打包应用资源与工具目录
4. 生成发布压缩包和 SHA256 校验文件

运行测试：

~~~powershell
python tests\selftest.py
python tests\ui_smoke.py
~~~

## 目录结构

~~~text
ctfbox/           核心源码
assets/           图标与版本信息
docs/             使用与发布文档
tests/            自测与界面冒烟测试
tools/            工具脚本与随包工具
vendor/           内置 Python 依赖
plugins.json      插件与 provider 配置
build_portable.ps1 发布构建脚本
~~~

## 许可

项目代码采用 MIT License。随包第三方程序保留各自许可证，详见 THIRD_PARTY.txt、tools/ 目录内许可证文件及发布说明。
