# install.ps1 -- register the DSS ONE print processor and use it on printers.
# Run elevated on the endpoint. Usage:
#   .\install.ps1 -Dll .\dssone_printstamp.dll            # every local printer
#   .\install.ps1 -Dll .\dssone_printstamp.dll -Printer "HP LaserJet"
#   .\install.ps1 -Uninstall                               # back to winprint
param(
    [string]$Dll = ".\dssone_printstamp.dll",
    [string]$Printer = "",
    [switch]$Uninstall
)
$ErrorActionPreference = "Stop"
$Name = "DSSOnePrintStamp"

Add-Type -Namespace DssOne -Name Spool -MemberDefinition @'
[DllImport("winspool.drv", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern bool AddPrintProcessor(string pName, string pEnvironment, string pPathName, string pPrintProcessorName);
[DllImport("winspool.drv", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern bool DeletePrintProcessor(string pName, string pEnvironment, string pPrintProcessorName);
[DllImport("winspool.drv", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern bool GetPrintProcessorDirectory(string pName, string pEnvironment, uint Level, System.Text.StringBuilder pDir, uint cbBuf, out uint pcbNeeded);
'@

$envName = if ([Environment]::Is64BitOperatingSystem) { "Windows x64" } else { "Windows NT x86" }
$printers = if ($Printer) { Get-CimInstance Win32_Printer -Filter "Name='$($Printer.Replace("'", "''"))'" } else { Get-CimInstance Win32_Printer -Filter "Local=TRUE" }

if ($Uninstall) {
    foreach ($p in $printers) {
        if ($p.PrintProcessor -eq $Name) { Set-CimInstance -InputObject $p -Property @{ PrintProcessor = "winprint" } }
    }
    [void][DssOne.Spool]::DeletePrintProcessor($null, $envName, $Name)
    Write-Output "DSS ONE print processor removed; printers use winprint."
    return
}

$sb = New-Object System.Text.StringBuilder 520
$need = 0
if (-not [DssOne.Spool]::GetPrintProcessorDirectory($null, $envName, 1, $sb, 1040, [ref]$need)) {
    throw "GetPrintProcessorDirectory failed: $([ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error()).Message)"
}
$dest = Join-Path $sb.ToString() "dssone_printstamp.dll"
Copy-Item -Force $Dll $dest
if (-not [DssOne.Spool]::AddPrintProcessor($null, $envName, "dssone_printstamp.dll", $Name)) {
    $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
    if ($err -ne 183) { throw "AddPrintProcessor failed: $([ComponentModel.Win32Exception]::new($err).Message)" } # 183: already registered
}
foreach ($p in $printers) {
    Set-CimInstance -InputObject $p -Property @{ PrintProcessor = $Name }
    Write-Output "Stamping on: $($p.Name)"
}
