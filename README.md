# Defender Watch

**See what Windows Defender is doing: which files it checks, which program causes it, how long it takes and what it found or blocked.**

[Deutsche Anleitung](LIESMICH.md) · [Build from source](#build-from-source) · [Privacy](#privacy) · Sister apps: [Net Watch](https://github.com/MirkoHuth/Net-Watch), [File Watch](https://github.com/MirkoHuth/File-Watch), [Process Watch](https://github.com/MirkoHuth/Process-Watch), [LAN Watch](https://github.com/MirkoHuth/LAN-Watch)

![Live view: programs that cause checks on the left, checked folders on the right](docs/screenshots/live.png)

*All screenshots show the built-in demo mode with made-up data.*

Defender Watch is an independent project and is not affiliated with or endorsed by Microsoft.

## Features

- **Live view:** which programs cause checks and in which folders, with Defender's processor load, reading and memory
- **Protection:** the state of all protection features, age of the definitions, last scans and exclusions with a note on their risk
- **Timeline:** Defender's log of the last 30 days in plain language
- **Checked files:** every recently checked file with its cause and duration
- **Slowdowns:** programs, folders and file types sorted by checking time, plus a precise measurement with Microsoft's own tool
- **Alerts with explanations:** what happened, what it may mean and which action fits
- **History:** processor time and checks by hour or day, with CSV export
- **One file:** a single EXE, no installation, light and dark theme

Defender Watch **only shows** what Defender does. You change settings in Windows Security, which opens with one click.

## Screenshots

| Protection | Timeline |
|---|---|
| ![State of all protection features](docs/screenshots/protect.png) | ![Defender's log as a timeline and list](docs/screenshots/events.png) |
| **Checked files** | **Slowdowns** |
| ![Recently checked files with their cause](docs/screenshots/files.png) | ![Programs, folders and file types by checking time](docs/screenshots/slow.png) |
| **Alerts** | **History** |
| ![Alerts with explanation and actions](docs/screenshots/alerts.png) | ![Processor time over time](docs/screenshots/usage.png) |

<details>
<summary>Dark theme</summary>

![Live view in the dark theme](docs/screenshots/live-dark.png)

</details>

## Getting started

You need 64-bit Windows 10 or 11 with the Microsoft Edge WebView2 runtime, which Windows 11 already includes.

1. Get `DefenderWatch.exe` from the [Releases page](https://github.com/MirkoHuth/Defender-Watch/releases), or [build it yourself](#build-from-source).
2. Start it and confirm the administrator prompt. Without these rights, the checked files, the exclusions and the precise measurement are missing.

The EXE is not signed, so Windows SmartScreen may warn on first start.

To look around without reading anything from your PC, start the demo:

```
DefenderWatch.exe --demo
```

Closing the window keeps Defender Watch running in the notification area. To quit, right-click its icon.

## What it warns about

- Threats found, and cleanups that failed
- New exclusions
- Protection that is switched off, and outdated definitions
- Blocked attacks
- Constant high load without a scan
- Programs posing as Defender

It also reports what happened while it was closed, as far as the Windows log shows it. On the very first start, older entries appear only in the timeline.

## Limits

- The Defender engine itself reports real-time checks, including program and duration. Microsoft uses this source for its own measuring tool but does not document it, so **a Defender update can change it**.
- For files that Defender opens in other ways (scans, maintenance), the cause is only an estimate and marked "estimated".
- Checks run at the same time. Their total duration can be longer than the time that passed.
- If another antivirus program is active, Defender has little to do and the app stays almost empty.
- Under very heavy load Windows can drop events. Defender Watch tells you when that happens.
- Microsoft does not document every log entry. For unknown ones the app shows the original Windows text ("Show routine").

## Privacy

Defender Watch sends nothing over the network. Everything it records stays in `%LOCALAPPDATA%\DefenderWatch`: settings, alerts, totals per program and folder, and the last measurement. The recording made for a measurement is deleted after the analysis.

## Troubleshooting

This checks all interfaces and writes a report without file names. It takes about a minute and briefly creates files with random data in the Temp folder. The folder for the report must exist:

```
DefenderWatch.exe --selbsttest=C:\Temp\report.txt
```

The report is in German and can list programs running on your PC, so read it before you share it.

## Build from source

You need [Go](https://go.dev/dl/) 1.26 or later. No C compiler is required, and all libraries are included.

```
cd quellcode
build.bat
```

This runs the tests and writes `DefenderWatch.exe` to the main folder.

On Linux or macOS, `go run .` in `quellcode` serves the interface with demo data at `http://127.0.0.1:8079`.

| Path | Contents |
|---|---|
| `quellcode/ui/` | Interface (HTML, CSS, JavaScript) |
| `quellcode/engine.go` | Core |
| `quellcode/engineev.go` | Checks reported by the Defender engine |
| `quellcode/events.go` | Defender's log in plain language |
| `quellcode/detect.go` | Alerts |
| `quellcode/trace.go` | File access |
| `quellcode/win_*.go` | Windows integration |
| `quellcode/third_party/` | Included libraries |

Code comments are in German.

## License

[MIT](LICENSE). The libraries in `quellcode/third_party/` keep their own licenses: go-webview2 (MIT), go-ole (MIT), go-winloader (ISC), golang.org/x/sys (BSD) and the Microsoft WebView2 loader (BSD style).
