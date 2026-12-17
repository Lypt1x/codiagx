# codiagx

small console that watches Codex inject into Roblox and prints the real `LoadLibraryW` result + `GetLastError` from inside the process

no debugger is attached (Hyperion notices), and nothing about the stock Codex loader is modified.

## how it works

- `trace_codex.exe` spots `RobloxPlayerBeta.exe` and the hash-named loader under `%LOCALAPPDATA%\Codex\app\bin`.
- injects `monitor_hook.dll` into Roblox, which hooks the kernel32 `LoadLibraryW` thunk and appends temp/Emu calls to `%LOCALAPPDATA%\Codex\app\bin\log.txt`.
- tracer tails that file, plus loader exit, injected module and `%TEMP%\Emu*.tmp` events. 
- output goes to the console and `trace\codex-trace-*.log`.

## run

Run `trace_codex.exe` as admin (Codex runs elevated, so the Roblox process does too), then start Roblox through Codex and inject

## build

```
cargo build --release
```

`trace_codex.exe` and `monitor_hook.dll` both land in `target\release`; keep them together
