// The Windows sandbox: the server runs in an AppContainer, Windows' own sandbox for apps, which needs no
// administrator. A container can open only what grants access to it by its own SID: the folders of the policy,
// which Vantgate grants to it, and the system's programs. It has no network unless the policy says so, and never
// reaches programs on this computer (localhost) or named pipes of other programs.
// shortcut: Windows lets every container read most of the user's registry (HKEY_CURRENT_USER), environment
// variables saved there by setx included; a less privileged container would not, but Node does not start in one
// without the capability that opens it again. A warning names saved variables that look like secrets.
// A small PowerShell script does the Windows calls, because Node cannot start a process in a container.
// shortcut: PowerShell compiles that script's C# part at every start (about one second); cache it if that matters.
// shortcut: Node inside a container cannot start a program and read its output: libuv's pipe names are refused
// there and it keeps trying other names, so such a call never returns. Programs with inherited or ignored
// output start normally.

import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, statSync, writeFileSync } from 'node:fs';
import { delimiter, dirname, extname, join, win32 } from 'node:path';

const inside = (p: string, dir: string) => {
  const [a, b] = [win32.resolve(p).toLowerCase(), win32.resolve(dir).toLowerCase()];
  return a === b || a.startsWith(b.endsWith('\\') ? b : b + '\\');
};

/** Finds a program the way Node does on Windows: as given, else with .com or .exe, in the current folder and then PATH. */
export function whichWindows(command: string, path: string, cwd: string): string | undefined {
  const names = extname(command) ? [command] : [`${command}.com`, `${command}.exe`];
  const dirs = /[\\/]/.test(command) ? [cwd] : [cwd, ...path.split(delimiter).filter(Boolean)];
  for (const d of dirs) for (const n of names) if (existsSync(win32.resolve(d, n)) && statSync(win32.resolve(d, n)).isFile()) return win32.resolve(d, n);
  return undefined;
}

/** One argument on a Windows command line, quoted the way Node (libuv) quotes it. */
export function quoteArg(a: string): string {
  if (a === '') return '""';
  if (!/[ \t"]/.test(a)) return a;
  let out = '"';
  let slashes = 0;
  for (const ch of a) {
    if (ch === '\\') {
      slashes++;
      continue;
    }
    out += '\\'.repeat(ch === '"' ? slashes * 2 + 1 : slashes) + ch;
    slashes = 0;
  }
  return out + '\\'.repeat(slashes * 2) + '"';
}

export interface WindowsBox {
  /** Container name, one for each server. */
  name: string;
  line: string;
  cwd: string;
  env: Record<string, string>;
  network: boolean;
  /** Folders and files the container gets, and how: RX to read, M to change. */
  grant: { path: string; rights: 'RX' | 'M' }[];
  /** Vantgate's own files that lie in a granted folder: cut off from the grant there. A rule that denies access
   * would not do, because Windows does not apply such rules to a container. */
  shut: string[];
  /** Folders of the programs it runs: readable by containers already, or granted, else the start fails. */
  programs: string[];
  /** Vantgate's process: when it ends, the server ends. */
  parent: number;
  /** Where the grants of the last start are kept, so the ones the policy no longer names are taken back. */
  record: string;
}

// Node's own realpath looks at every folder above a file, the drive root too, which a container cannot read.
// shortcut: where the system's realpath is refused too (seen on Windows Server), the path is only made absolute,
// without following links; it must exist.
const REALPATH = `const fs = require('fs'), path = require('path');
const own = fs.realpathSync;
const plain = (p) => (fs.statSync(p), path.resolve(String(p)));
fs.realpathSync = Object.assign((p, o) => { try { return own(p, o); } catch { try { return own.native(p, typeof o === 'string' || (o && o.encoding) ? o : undefined); } catch { return plain(p); } } }, { native: own.native });
const cb = fs.realpath;
fs.realpath = Object.assign((p, o, f) => cb.native(p, typeof o === 'function' ? undefined : o, typeof o === 'function' ? o : f), { native: cb.native });
`;

interface Plan {
  read: string[];
  write: string[];
  network: boolean;
  command: string;
  args: string[];
  env: Record<string, string>;
  cwd: string;
  privateHome: string;
  /** Vantgate's own folder and files. */
  own: string[];
  /** Program folders in the user's home (nvm, Volta), from sandbox.ts. */
  programs: string[];
}

export function planWindows(p: Plan): WindowsBox {
  const found = whichWindows(p.command, p.env.PATH ?? '', p.cwd);
  if (!found) throw new Error(`server.sandbox: ${p.command} was not found`);
  // `cmd /c npx ...`: npx lives next to node, whose folder the container must read as well.
  const runs = /^cmd(\.exe)?$/i.test(win32.basename(found)) && /^\/c$/i.test(p.args[0] ?? '') && p.args[1] ? [p.args[1], 'node'] : [];
  const system = p.env.SystemRoot || 'C:\\Windows';
  const programs = [...new Set([found, ...runs.flatMap((r) => whichWindows(r, p.env.PATH ?? '', p.cwd) ?? findBatch(r, p.env.PATH ?? ''))].map((f) => dirname(f)))].filter((d) => !inside(d, system));
  const home = p.privateHome;
  const dirs = { APPDATA: join(home, 'AppData', 'Roaming'), LOCALAPPDATA: join(home, 'AppData', 'Local'), TEMP: join(home, 'tmp') };
  const name = `vantgate.${createHash('sha256').update(home.toLowerCase()).digest('hex').slice(0, 20)}`;
  // Windows sets TEMP to this folder in a container, whatever the environment says.
  for (const d of [...Object.values(dirs), join(dirs.LOCALAPPDATA, 'Packages', name, 'AC', 'Temp')]) mkdirSync(d, { recursive: true });
  const shim = join(home, '.vantgate-realpath.cjs');
  writeFileSync(shim, REALPATH);
  const { HOMEDRIVE: _d, HOMEPATH: _p, ...rest } = p.env;
  const env = {
    ...rest,
    ...dirs,
    USERPROFILE: home,
    TMP: dirs.TEMP,
    // In NODE_OPTIONS a backslash escapes the next character.
    NODE_OPTIONS: [p.env.NODE_OPTIONS, '--preserve-symlinks', '--preserve-symlinks-main', `--require "${shim.replace(/\\/g, '/')}"`].filter(Boolean).join(' '),
  };
  const granted = [...p.read, ...p.write];
  for (const r of p.read) for (const w of p.write) if (inside(r, w) && r.length > w.length) throw new Error(`server.sandbox: on Windows a folder that may only be read (${r}) cannot lie inside one that may be changed (${w})`);
  const shut = p.own.filter((o) => existsSync(o) && [...granted, ...p.programs].some((g) => inside(o, g)));
  return {
    name,
    line: [found, ...p.args].map(quoteArg).join(' '),
    cwd: [...p.write, ...p.read].some((d) => inside(p.cwd, d)) ? p.cwd : home,
    env,
    network: p.network,
    grant: [...[...p.programs, ...p.read].map((path) => ({ path, rights: 'RX' as const })), ...[...p.write, home].map((path) => ({ path, rights: 'M' as const }))],
    shut,
    programs,
    record: join(home, '.vantgate-grants.json'),
    parent: process.pid,
  };
}

const findBatch = (name: string, path: string) => {
  if (extname(name)) return [];
  const hit = path.split(delimiter).filter(Boolean).flatMap((d) => ['.cmd', '.bat'].map((e) => join(d, name + e))).find((f) => existsSync(f));
  return hit ? [hit] : [];
};

export const powershell = (env: Record<string, string>) => join(env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');

/** Runs in Windows PowerShell 5.1, which every Windows 10 and 11 has. Reads the box from VANTGATE_BOX. */
export const SCRIPT = String.raw`
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
try {
$box = $env:VANTGATE_BOX | ConvertFrom-Json
Remove-Item Env:VANTGATE_BOX
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices; using System.ComponentModel; using System.Text;
public static class VantgateBox {
 [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct SI { public int cb; public string r, d, t; public int x, y, xs, ys, xc, yc, fa, fl; public short sw, r2; public IntPtr r3, i, o, e; }
 [StructLayout(LayoutKind.Sequential)] struct SIX { public SI si; public IntPtr list; }
 [StructLayout(LayoutKind.Sequential)] struct PI { public IntPtr p, t; public int pid, tid; }
 [StructLayout(LayoutKind.Sequential)] struct SA { public IntPtr sid; public int attr; }
 [StructLayout(LayoutKind.Sequential)] struct SC { public IntPtr sid, caps; public int n, r; }
 [StructLayout(LayoutKind.Sequential)] struct BL { public long a, b; public int flags; public UIntPtr c, d; public int e; public UIntPtr f; public int g, h; }
 [StructLayout(LayoutKind.Sequential)] struct XL { public BL basic; public ulong i1, i2, i3, i4, i5, i6; public UIntPtr m1, m2, m3, m4; }
 [DllImport("userenv.dll", CharSet=CharSet.Unicode)] static extern int CreateAppContainerProfile(string n, string d, string e, IntPtr c, int k, out IntPtr sid);
 [DllImport("userenv.dll", CharSet=CharSet.Unicode)] static extern int DeriveAppContainerSidFromAppContainerName(string n, out IntPtr sid);
 [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool ConvertStringSidToSid(string s, out IntPtr sid);
 [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool ConvertSidToStringSid(IntPtr s, out string t);
 [DllImport("kernel32.dll", SetLastError=true)] static extern bool InitializeProcThreadAttributeList(IntPtr l, int n, int f, ref IntPtr size);
 [DllImport("kernel32.dll", SetLastError=true)] static extern bool UpdateProcThreadAttribute(IntPtr l, int f, IntPtr a, IntPtr v, IntPtr size, IntPtr p, IntPtr r);
 [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool CreateProcessW(string a, StringBuilder c, IntPtr p, IntPtr t, bool inh, int f, IntPtr env, string cwd, ref SIX si, out PI pi);
 [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr CreateJobObject(IntPtr a, string n);
 [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetInformationJobObject(IntPtr j, int c, ref XL i, int n);
 [DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int n);
 [DllImport("kernel32.dll")] static extern bool SetHandleInformation(IntPtr h, int m, int f);
 [DllImport("kernel32.dll")] static extern int WaitForMultipleObjects(int n, IntPtr[] h, bool all, int ms);
 [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(int a, bool i, int pid);
 [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr h, out int c);
 static void Ok(bool b) { if (!b) throw new Win32Exception(); }
 static IntPtr sid;
 public static string Sid(string name) {
  int h = CreateAppContainerProfile(name, name, "A Vantgate sandbox", IntPtr.Zero, 0, out sid);
  if (h != 0) { h = DeriveAppContainerSidFromAppContainerName(name, out sid); if (h != 0) Marshal.ThrowExceptionForHR(h); }
  string s; Ok(ConvertSidToStringSid(sid, out s)); return s;
 }
 static IntPtr Attr(IntPtr l, int a, IntPtr v, int size) { Ok(UpdateProcThreadAttribute(l, 0, new IntPtr(a), v, new IntPtr(size), IntPtr.Zero, IntPtr.Zero)); return v; }
 public static int Run(string line, string cwd, string env, bool net, int parent) {
  // internetClient and privateNetworkClientServer; without them there is no network at all.
  string[] caps = net ? new[] { "S-1-15-3-1", "S-1-15-3-3" } : new string[0];
  int z = Marshal.SizeOf(typeof(SA));
  IntPtr capList = Marshal.AllocHGlobal(z * caps.Length + 1);
  for (int k = 0; k < caps.Length; k++) { SA a = new SA(); Ok(ConvertStringSidToSid(caps[k], out a.sid)); a.attr = 4; Marshal.StructureToPtr(a, new IntPtr(capList.ToInt64() + k * z), false); }
  SC sc = new SC(); sc.sid = sid; sc.caps = caps.Length > 0 ? capList : IntPtr.Zero; sc.n = caps.Length;
  IntPtr psc = Marshal.AllocHGlobal(Marshal.SizeOf(sc)); Marshal.StructureToPtr(sc, psc, false);
  // The job ends the server and whatever it started when this script ends, however it ends.
  IntPtr job = CreateJobObject(IntPtr.Zero, null); if (job == IntPtr.Zero) throw new Win32Exception();
  XL xl = new XL(); xl.basic.flags = 0x2000; Ok(SetInformationJobObject(job, 9, ref xl, Marshal.SizeOf(xl)));
  IntPtr pjob = Marshal.AllocHGlobal(IntPtr.Size); Marshal.WriteIntPtr(pjob, job);
  SIX s = new SIX(); s.si.cb = Marshal.SizeOf(s); s.si.fl = 0x100; s.si.i = GetStdHandle(-10); s.si.o = GetStdHandle(-11); s.si.e = GetStdHandle(-12);
  System.Collections.Generic.List<IntPtr> pass = new System.Collections.Generic.List<IntPtr>();
  foreach (IntPtr h in new[] { s.si.i, s.si.o, s.si.e }) if (h != IntPtr.Zero && h != new IntPtr(-1) && !pass.Contains(h)) { SetHandleInformation(h, 1, 1); pass.Add(h); }
  IntPtr handles = Marshal.AllocHGlobal(IntPtr.Size * pass.Count + 1);
  for (int k = 0; k < pass.Count; k++) Marshal.WriteIntPtr(handles, k * IntPtr.Size, pass[k]);
  IntPtr size = IntPtr.Zero; InitializeProcThreadAttributeList(IntPtr.Zero, 3, 0, ref size);
  IntPtr list = Marshal.AllocHGlobal(size); Ok(InitializeProcThreadAttributeList(list, 3, 0, ref size));
  Attr(list, 0x20009, psc, Marshal.SizeOf(sc));
  if (pass.Count > 0) Attr(list, 0x20002, handles, IntPtr.Size * pass.Count);
  Attr(list, 0x2000D, pjob, IntPtr.Size);
  s.list = list;
  IntPtr block = Marshal.StringToHGlobalUni(env);
  PI pi;
  Ok(CreateProcessW(null, new StringBuilder(line), IntPtr.Zero, IntPtr.Zero, pass.Count > 0, 0x80000 | 0x400 | 0x08000000, block, cwd, ref s, out pi));
  // Also when Vantgate itself is ended from outside, which gives it no chance to stop the server.
  IntPtr up = OpenProcess(0x100000, false, parent);
  if (up != IntPtr.Zero && WaitForMultipleObjects(2, new[] { pi.p, up }, false, -1) == 1) return 1;
  if (up == IntPtr.Zero) WaitForMultipleObjects(1, new[] { pi.p }, false, -1);
  int code; GetExitCodeProcess(pi.p, out code); return code;
 }
}
'@
$sid = [VantgateBox]::Sid($box.name)
# ALL APPLICATION PACKAGES: what Windows opens to every container.
$ALL = 'S-1-15-2-1'
function Rules($path) { (Get-Acl -LiteralPath $path).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) }
function Explicit($path, $type) { @(Rules $path | Where-Object { -not $_.IsInherited -and $_.IdentityReference.Value -eq $sid -and "$($_.AccessControlType)" -eq $type }).Count -gt 0 }
# icacls writes errors to stderr, which would stop the script here.
function Invoke-Icacls { $ErrorActionPreference = 'Continue'; $out = & icacls.exe @args /Q 2>&1; if ($LASTEXITCODE -ne 0) { "$out" } }
function Set-Access($path, $how, $rights) {
  $inherit = if (Test-Path -LiteralPath $path -PathType Container) { '(OI)(CI)' } else { '' }
  $failed = Invoke-Icacls $path $how "*$($sid):$inherit$rights"
  if ($failed) { throw "cannot change the access rules of $($path): $failed" }
}
$was = @()
if (Test-Path -LiteralPath $box.record) { $was = @(Get-Content -LiteralPath $box.record -Raw | ConvertFrom-Json) }
$now = @($box.grant | ForEach-Object { $_.path })
# A folder the policy no longer names is taken back.
foreach ($p in $was) { if ($now -notcontains $p -and (Test-Path -LiteralPath $p)) { $null = Invoke-Icacls $p /remove:g "*$sid" /remove:d "*$sid" } }
foreach ($g in $box.grant) { if (-not (Explicit $g.path 'Allow')) { Set-Access $g.path '/grant' $g.rights } }
foreach ($p in $box.shut) {
  if (@(Rules $p | Where-Object { $_.IdentityReference.Value -eq $sid }).Count) {
    $failed = Invoke-Icacls $p /inheritance:d
    if (-not $failed) { $failed = Invoke-Icacls $p /remove:g "*$sid" /remove:d "*$sid" }
    if ($failed -or @(Rules $p | Where-Object { $_.IdentityReference.Value -eq $sid }).Count) { throw "cannot keep the server away from $($p): $failed" }
  }
}
ConvertTo-Json -InputObject @($now) | Set-Content -LiteralPath $box.record -Encoding UTF8
foreach ($dir in $box.programs) {
  $ok = @(Rules $dir | Where-Object { "$($_.AccessControlType)" -eq 'Allow' -and @($ALL, $sid) -contains $_.IdentityReference.Value -and ($_.FileSystemRights -band 1) }).Count -gt 0
  # Without it the server itself starts, but not programs it starts from there (node for npx).
  if (-not $ok -and (Invoke-Icacls $dir /grant "*$($sid):(OI)(CI)RX")) { [Console]::Error.WriteLine("vantgate: the sandbox cannot read $dir, so programs from there cannot be started inside it. To allow it, run once in a terminal opened as administrator: icacls ""$dir"" /grant ""*$($ALL):(OI)(CI)RX""") }
}
# Windows lets every container read the user's registry, environment variables saved there included.
$risky = @((Get-Item -LiteralPath 'HKCU:\Environment').Property | Where-Object { $_ -match '(?i)(key|token|secret|passw|pat)$|^(gh|aws|openai|anthropic)_' })
if ($risky.Count) { [Console]::Error.WriteLine("vantgate: the sandbox does not hide user environment variables saved in the registry, such as " + ($risky -join ', ') + '; keep secrets in the policy''s server.secrets instead') }
$envText = (($box.env.PSObject.Properties | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join [char]0) + [char]0 + [char]0
exit [VantgateBox]::Run($box.line, $box.cwd, $envText, [bool]$box.network, [int]$box.parent)
} catch {
  [Console]::Error.WriteLine("vantgate: the sandbox could not start the server: $($_.Exception.Message)")
  exit 125
}
`;

/** The command that runs the planned box: PowerShell with the script, which gets the plan by its environment. */
export function windowsLaunch(box: WindowsBox, outerEnv: Record<string, string>) {
  return {
    command: powershell(outerEnv),
    args: ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', Buffer.from(SCRIPT, 'utf16le').toString('base64')],
    // PowerShell itself runs outside the box and needs a temp folder for its compiler.
    env: { ...Object.fromEntries(['SystemRoot', 'TEMP', 'TMP', 'USERPROFILE', 'LOCALAPPDATA', 'APPDATA', 'PSModulePath', 'PATHEXT', 'ComSpec'].flatMap((k) => (outerEnv[k] === undefined ? [] : [[k, outerEnv[k]!]]))), PATH: join(outerEnv.SystemRoot || 'C:\\Windows', 'System32'), VANTGATE_BOX: JSON.stringify(box) },
  };
}
