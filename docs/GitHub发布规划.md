# 一键发布包规划

## 目标

公开发布只给用户一个下载文件，下载后直接能用：

~~~text
YleniaCTFBox-Setup-v0.2.0.exe
~~~

或者先做无安装器的单文件绿色包：

~~~text
YleniaCTFBox-v0.2.0-win64.zip
~~~

不再拆成 core / gui / java / lovely 多个包，也不在公开包里放 Lovely。

## 公开包内容

公开构建会自动移除 Lovely 全家桶（22 个插件和 tools/lovely）：

- 内置工具：65
- 网页工具：15
- 随包外部工具：26
- 公开包插件：144
- 下载即用：106
- 仍需用户导入：38

已随包的 26 个外部插件包括 7-Zip、binwalk、Volatility、FFmpeg、ExifTool、binutils、pdftotext、sqlite3、TweakPNG、QR Research、StegSolve、BerylEnigma、JD-GUI、DecryptTools、BlueTeamTools、RX-SSTV 等。

公开包不包含 LovelyLauncher、LovelyHawk、LovelyPic、Lovelymem 等。

## 发布资产

GitHub Release 只需要两个资产：

| 资产 | 说明 |
|---|---|
| YleniaCTFBox-Setup-v0.2.0.exe | 单文件安装包，包含基础程序和随包工具；推荐的一键方式 |
| SHA256SUMS.txt | 校验值 |

如果暂时不做安装器，则只发：

| 资产 | 说明 |
|---|---|
| YleniaCTFBox-v0.2.0-win64.zip | 完整绿色包，解压后运行 YleniaCTFBox.exe |
| SHA256SUMS.txt | 校验值 |

源码 zip 由 GitHub 自动生成，不需要额外上传。

## 一键安装器方案

安装器内部放：

~~~text
YleniaCTFBox/
  YleniaCTFBox.exe
  _internal/
  tools/
  plugins.json
  START-HERE.txt
~~~

建议用 Inno Setup 做 Setup.exe：

- 安装到 %LOCALAPPDATA%\Programs\YleniaCTFBox 或让用户选择目录
- 创建开始菜单和桌面快捷方式
- 创建卸载项
- 安装完成后可选立即启动
- 保留 tools/ 和 plugins.json
- 写入版本号

如果暂时不引入 Inno Setup，可以先用 7z self-extracting exe 做过渡，但体验不如真正的安装器。

## 公开包里的许可边界

一键包不等于“所有工具都能随便分发”，发到 GitHub 前至少处理：

- 不要放 Lovely 套件
- 不要放 IDA、010 Editor、ARCHPR 等商业工具
- JRE：公开版建议换成 Eclipse Temurin 并保留许可；或让用户自行安装 Java
- FFmpeg、UPX、qemu、Volatility 等 GPL/LGPL 工具：保留 LICENSE 和源码链接/提供义务
- DecryptTools、BlueTeamTools：来源和许可不明确时，公开版应移除或单独提供
- 每个随包目录保留原 LICENSE；根目录放 THIRD_PARTY_NOTICES.md

## 仓库结构

~~~text
YleniaCTFBox/
├─ ctfbox/
├─ assets/
├─ tests/
├─ tools/                 # 仓库只放脚本和说明，不放 exe
├─ packaging/
│  ├─ build_portable.ps1
│  ├─ build_installer.ps1
│  └─ installer.iss
├─ docs/
├─ plugins.json
├─ README.md
├─ CHANGELOG.md
├─ LICENSE
└─ THIRD_PARTY_NOTICES.md
~~~

.gitignore：

~~~gitignore
tools/*
!tools/*.md
!tools/*.txt
!tools/*.py
build/
dist/
*.zip
*.exe
plugins.local.json
.ctfbox_state.json
~~~

## GitHub Actions

~~~text
tag v* ->
  run tests ->
  build YleniaCTFBox ->
  copy tools (排除 lovely) ->
  build Setup.exe ->
  generate SHA256SUMS ->
  create GitHub Release ->
  upload Setup.exe + SHA256SUMS.txt
~~~

## 安装后的状态

- 公开包不含 Lovely，所以不会有 Lovely 缺失项
- 仍然缺失 38 个外部工具（Wireshark、hashcat、John、IDA、Ghidra、x64dbg、010 Editor、ARCHPR、jadx、apktool 等）
- 这些工具在左侧显示“缺失”，通过「文件 → 导入工具…」补全
- 没有安装器的绿色包，用户解压后双击 YleniaCTFBox.exe 即可
