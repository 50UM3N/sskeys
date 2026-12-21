# Build both setup programs beside the native Windows release binaries.
# Use -Compiler for an existing ISCC.exe or -FetchCompiler for a portable CI copy.
[CmdletBinding(DefaultParameterSetName = 'Local')]
param(
    [Parameter(Mandatory)] [string] $Tag,
    [Parameter(Mandatory)] [string] $Directory,
    [Parameter(ParameterSetName = 'Local', Mandatory)] [string] $Compiler,
    [Parameter(ParameterSetName = 'Fetch', Mandatory)] [switch] $FetchCompiler
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Get-PortableCompiler {
    $url = 'https://github.com/jrsoftware/issrc/releases/download/is-7_1_1/innosetup-7.1.1-x64.exe'
    $sha256 = '8a5a6711c3766a6e5fb74f280ba0e3551e719ce94538d901fdbd1f8f9920b3f0'
    $temp = Join-Path ([IO.Path]::GetTempPath()) "sskeys-inno-$([Guid]::NewGuid())"
    New-Item -ItemType Directory -Path $temp | Out-Null
    $package = Join-Path $temp 'innosetup.exe'
    $tools = Join-Path $temp 'compiler'
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $package -TimeoutSec 180
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $package).Hash -ne $sha256) {
        throw 'The Inno Setup download failed SHA-256 verification.'
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $package
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notlike 'CN=Pyrsys B.V.,*') {
        throw 'The Inno Setup publisher could not be verified.'
    }

    # Portable mode does not register Inno Setup or add shortcuts.
    $options = '/PORTABLE=1', '/CURRENTUSER', '/VERYSILENT', '/SUPPRESSMSGBOXES',
        '/SP-', '/NOICONS', '/NORESTART', ('/DIR="' + $tools + '"')
    $setup = Start-Process -FilePath $package -ArgumentList $options -WindowStyle Hidden -PassThru -Wait
    if ($setup.ExitCode -ne 0) { throw "Compiler extraction failed with exit code $($setup.ExitCode)." }
    return Join-Path $tools 'ISCC.exe'
}

function Assert-WindowsBinary([string] $Path, [int] $Machine) {
    $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($Path))
    try {
        $reader.BaseStream.Position = 0x3c
        $reader.BaseStream.Position = $reader.ReadUInt32()
        if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne $Machine) {
            throw "Unexpected Windows executable format or architecture for $Path."
        }
    } finally {
        $reader.Dispose()
    }
}

if ($Tag -cnotmatch '\Av(0|[1-9][0-9]{0,4})(\.(0|[1-9][0-9]{0,4})){2}\z') {
    throw 'Expected a stable release tag such as v2.4.0.'
}
$version = $Tag.Substring(1)
foreach ($part in $version.Split('.')) {
    if ([int] $part -gt 65535) { throw 'Windows version components must fit in 16 bits.' }
}
$directoryPath = (Get-Item -LiteralPath $Directory).FullName
Assert-WindowsBinary (Join-Path $directoryPath 'sskeys-windows-amd64.exe') 0x8664
Assert-WindowsBinary (Join-Path $directoryPath 'sskeys-windows-arm64.exe') 0xaa64

if ($FetchCompiler) { $Compiler = Get-PortableCompiler }
$iscc = (Get-Item -LiteralPath $Compiler).FullName
foreach ($arch in 'amd64', 'arm64') {
    $options = '--no-ide-signtools', "--define=Arch=$arch", "--define=ReleaseVersion=$version",
        "--define=BinaryDir=$directoryPath", "--output-dir=$directoryPath"
    & $iscc @options (Join-Path $PSScriptRoot 'setup.iss')
    if ($LASTEXITCODE -ne 0) { throw "Failed to build the $arch installer." }
}
