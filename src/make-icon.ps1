# Draws the shield icon (AntiHVNC.ico) used by the exe. Only needed if you want to change the icon.
Add-Type -AssemblyName System.Drawing
$out = Join-Path $PSScriptRoot 'AntiHVNC\AntiHVNC.ico'
$sizes = 256, 64, 48, 32, 16
$pngs = foreach ($s in $sizes) {
    $bmp = New-Object System.Drawing.Bitmap $s, $s
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $g.Clear([System.Drawing.Color]::Transparent)
    $k = $s / 256.0
    $pts = @(
        (New-Object System.Drawing.PointF (128 * $k), (14 * $k)),
        (New-Object System.Drawing.PointF (230 * $k), (52 * $k)),
        (New-Object System.Drawing.PointF (222 * $k), (150 * $k)),
        (New-Object System.Drawing.PointF (128 * $k), (244 * $k)),
        (New-Object System.Drawing.PointF (34 * $k), (150 * $k)),
        (New-Object System.Drawing.PointF (26 * $k), (52 * $k)))
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $path.AddPolygon([System.Drawing.PointF[]]$pts)
    $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush (New-Object System.Drawing.RectangleF 0, 0, $s, $s),
        ([System.Drawing.Color]::FromArgb(255, 22, 163, 74)), ([System.Drawing.Color]::FromArgb(255, 20, 83, 45)), 90.0
    $g.FillPath($brush, $path)
    $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(255, 13, 17, 23)), ([Math]::Max(1, 8 * $k))
    $g.DrawPath($pen, $path)
    # eye with a slash: "hidden desktop watcher"
    $w = [System.Drawing.Color]::White
    $ep = New-Object System.Drawing.Pen $w, ([Math]::Max(1.2, 14 * $k))
    $g.DrawEllipse($ep, (70 * $k), (98 * $k), (116 * $k), (64 * $k))
    $g.FillEllipse((New-Object System.Drawing.SolidBrush $w), (110 * $k), (112 * $k), (36 * $k), (36 * $k))
    $g.Dispose()
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    , $ms.ToArray()
}
$fs = [System.IO.File]::Create($out)
$bw = New-Object System.IO.BinaryWriter $fs
$bw.Write([uint16]0); $bw.Write([uint16]1); $bw.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $s = $sizes[$i]; $d = $pngs[$i]
    $bw.Write([byte]($(if ($s -ge 256) { 0 } else { $s }))); $bw.Write([byte]($(if ($s -ge 256) { 0 } else { $s })))
    $bw.Write([byte]0); $bw.Write([byte]0); $bw.Write([uint16]1); $bw.Write([uint16]32)
    $bw.Write([uint32]$d.Length); $bw.Write([uint32]$offset)
    $offset += $d.Length
}
foreach ($d in $pngs) { $bw.Write($d) }
$bw.Close()
"Wrote $out"
