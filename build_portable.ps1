$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
Set-Location $root
$dist = Join-Path $root 'dist'
$work = Join-Path $root 'build_pyi'
$app = Join-Path $dist 'YleniaCTFBox'
$version = (python -c "import ctfbox; print(ctfbox.__version__)").Trim()
$zip = Join-Path $dist "YleniaCTFBox-$version-win64.zip"
if (Test-Path $zip) {
    throw "分发包已存在，不覆盖：$zip。请先提升 ctfbox/__init__.py 的版本号。"
}
Remove-Item -Recurse -Force $app, $work -ErrorAction SilentlyContinue

python -m PyInstaller --noconfirm --clean --windowed --onedir --name YleniaCTFBox --distpath $dist --workpath $work --specpath $work --add-data "$root\vendor;vendor" --add-data "$root\assets;assets" --icon "$root\assets\ylenia.ico" --version-file "$root\assets\version_info.txt" --hidden-import tkinterdnd2 --collect-data tkinterdnd2 --hidden-import PIL._tkinter_finder --hidden-import ctypes.util --hidden-import ctypes.wintypes "$root\run_ctfbox.py"
if ($LASTEXITCODE -ne 0) { throw "PyInstaller 失败" }

python tools\prepare_dist.py $app
Copy-Item -Path README.md, THIRD_PARTY.txt -Destination $app -Force
Copy-Item -Recurse -Force docs (Join-Path $app 'docs')
New-Item -ItemType Directory -Force -Path (Join-Path $app 'tools') | Out-Null
Copy-Item -Path (Join-Path $root 'tools\*') -Destination (Join-Path $app 'tools') -Recurse -Force
Remove-Item -Recurse -Force (Join-Path $app 'tools\lovely') -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force (Join-Path $app 'tools\lovelyspark') -ErrorAction SilentlyContinue
Remove-Item -Force (Join-Path $app 'tools\sync_lovely_launcher.py') -ErrorAction SilentlyContinue
Copy-Item tools\DIST_README.txt (Join-Path $app 'tools\README.txt') -Force
Copy-Item -Recurse -Force samples (Join-Path $app 'samples')

$guide = @'
Ylenia CTF ToolsBox · 使用说明
=====================

1. 解压到一个可写目录（不要放 Program Files）。
2. 双击 YleniaCTFBox.exe 启动；首次启动约 1 秒。
3. 左侧缺失的工具是灰色的，不影响内置功能。
   要启用外部工具：
   - 文件 -> 工具路径配置，指定 exe；或
   - 把程序放到 tools/ 下，程序会自动递归查找。
4. 图片工具执行后先在工作区预览；点「保存」/「全部保存」写到输入文件同级目录。
   非图片工具默认也写输入文件同级目录。
5. 网页工具在顶部独立按钮打开；自定义工具在文件菜单添加。

输出目录：output/
报告：output/report.txt
启动日志：output/launch.log
'@
$guide | Set-Content -Path (Join-Path $app 'START-HERE.txt') -Encoding UTF8

$seven = Join-Path $root 'tools\7-Zip\7z.exe'
if (Test-Path -LiteralPath $seven) {
    Push-Location $dist
    & $seven a -tzip -mx=5 -y $zip (Split-Path $app -Leaf)
    $packCode = $LASTEXITCODE
    Pop-Location
    if ($packCode -ne 0) { throw "7z 压缩失败" }
} else {
    Compress-Archive -Path $app -DestinationPath $zip -CompressionLevel Optimal
}
$hash = (Get-FileHash $zip -Algorithm SHA256).Hash
$hashFile = Join-Path $dist "SHA256-$version.txt"
Set-Content -Path $hashFile -Value ("$hash  YleniaCTFBox-$version-win64.zip") -Encoding ASCII
Write-Output ("ZIP: " + $zip)
Write-Output ("SHA256: " + $hash)
Write-Output ("SIZE MB: " + [math]::Round((Get-Item $zip).Length / 1MB, 2))
