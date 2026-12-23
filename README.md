# Storage Lens

Open StorageLens.exe on 64-bit Windows. The app opens the most recent C drive snapshot if available. Click **Scan now** to replace it. Click D to open its snapshot or start a first scan. Browse or paste a folder path and press Enter to scan only that folder. Nothing runs in the background after closing.

Choose **Dark** or **Light** in the toolbar. Storage Lens remembers the choice and uses your Windows app theme before you choose one. Scan progress and storage bars follow your Windows animation preference.

## Find large items

Double-click folders in Browse. Largest files and Folders rank items across the scan. Folder sizes include descendants, so avoid adding nested rows together. Double-click a file type for a list of matching files. Double-click a file to select it in Explorer. Search matches names across the scanned tree. Browse lists all immediate children. Other rankings and searches show up to 5,000 results. Click a size column to sort. Select a row for exact byte counts.

**Allocated** uses the allocation Windows reports in directory records. Each NTFS file ID gets charged once in a scan, to the first path encountered. Other hard links show zero allocated bytes. **Logical** counts file lengths at every path. Neither value predicts exactly how much a deletion would free. Other links can retain the data. Small resident files, compressed files, alternate streams, filesystem metadata, permission restrictions and changes during scanning can all affect comparisons with drive usage. Drive used/free values are read when opening results. Skipped lists links, placeholders and errors, including access denied (5). A folder with skipped descendants has partial totals.

## Recycle

Select a personal item and choose Recycle. Review the live path, count and size. The default answer is No. Protected locations and folders with skipped entries are blocked. Windows handles the move. Cancel if Windows offers permanent deletion. Restore mistakes through the Recycle Bin. Items there still take space until removed. Use Windows settings for old installations and system cleanup.

## PowerShell and AI use

Run from the folder containing lens.exe. The CLI emits UTF-8 JSON for scans, plans and recycling. Errors go to stderr with exit code 1. An assistant with local shell access can invoke the same commands. No API keys, network service or bundled AI model.

~~~powershell
.\lens.exe cached C:\ files 30
.\lens.exe scan "$HOME\Downloads" children 50
.\lens.exe scan C:\ folders 20
.\lens.exe snapshot D:\ types 25
.\lens.exe cached C:\ files 50 ".iso"
.\lens.exe cached C:\ skipped 100
~~~

Use scan for live data, snapshot to scan and save a drive root, cached to read a previous drive snapshot. Arguments after path are mode, limit (1 to 50000), optional name substring. A filtered children query searches recursively. Type rows use the extension as their path label.

For one explicitly chosen item, review a plan before recycling.

~~~powershell
$p = .\lens.exe plan "$HOME\Downloads\example.zip" | ConvertFrom-Json
$p
# Only after reviewing the result
.\lens.exe recycle $p.path $p.token
~~~

Recycling checks metadata against the plan and requires an interactive Yes in Windows. A token is a metadata check, not a content hash or a permission grant. Avoid changing files during the operation. CLI recycling invalidates that drive's snapshot. Refresh any open windows manually.

Drive snapshots store names, sizes, identifiers and timestamps locally in %LOCALAPPDATA%\StorageLens. No file contents are indexed. Close the app and remove the corresponding .bin there to discard a snapshot. Folder scans are memory-only.

Run source\build.cmd to rebuild both executables with the Windows .NET Framework 4.x compiler. Close Storage Lens before rebuilding.
