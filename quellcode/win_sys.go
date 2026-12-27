//go:build windows

package main

import (
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	errNeedAdmin   = fmt.Errorf("Defender Watch needs administrator rights for this. Right-click it and choose Run as administrator")
	createNoWindow = uint32(0x08000000)
	ntdll          = windows.NewLazySystemDLL("ntdll.dll")
	pQuerySystem   = ntdll.NewProc("NtQuerySystemInformation")
	wevtapi        = windows.NewLazySystemDLL("wevtapi.dll")
	pEvtSubscribe  = wevtapi.NewProc("EvtSubscribe")
	pEvtNext       = wevtapi.NewProc("EvtNext")
	pEvtRender     = wevtapi.NewProc("EvtRender")
	pEvtClose      = wevtapi.NewProc("EvtClose")
	pEvtMeta       = wevtapi.NewProc("EvtOpenPublisherMetadata")
	pEvtFormat     = wevtapi.NewProc("EvtFormatMessage")
)

type liveProc struct {
	path string
	end  time.Time
}

type winPlatform struct {
	admin bool
	etw   *etwSession
	tr    *tracker
	scans scanTracker
	quit  chan struct{}

	mu     sync.Mutex
	svcs   map[uint32][]string
	svcAt  time.Time
	drives map[string]string // \Device\HarddiskVolume3 → C:
	procs  map[uint32]liveProc
	paths  map[string]string // Kernel-Pfad → Anzeige
}

func newWinPlatform() *winPlatform {
	return &winPlatform{admin: windows.GetCurrentProcessToken().IsElevated(), tr: newTracker(), quit: make(chan struct{}), procs: map[uint32]liveProc{}, paths: map[string]string{}}
}

func (w *winPlatform) Info() map[string]any {
	host, _ := windows.ComputerName()
	home, _ := os.UserHomeDir()
	return map[string]any{"admin": w.admin, "trace": w.etw != nil, "demo": false, "host": host, "home": home, "cpus": runtime.NumCPU()}
}

func (w *winPlatform) Start(events func([]RawEvent)) []string {
	var warn []string
	w.mapDrives()
	if !w.admin {
		return append(warn, "Without administrator rights, Windows does not show which files Defender checks, and hides exclusions. Close Defender Watch, right-click it and choose Run as administrator.")
	}
	enablePrivilege("SeDebugPrivilege")
	s, err := startETW(w)
	if err != nil {
		warn = append(warn, "Checked files cannot be recorded: "+err.Error())
	} else {
		w.etw = s
		go w.resolver()
	}
	go w.readEvents(events)
	go func() {
		for {
			select {
			case <-w.quit:
				return
			case <-time.After(20 * time.Second):
				w.mapDrives()
			}
		}
	}()
	return warn
}

func (w *winPlatform) Stop() {
	close(w.quit)
	if w.etw != nil {
		w.etw.stop()
	}
}

func (w *winPlatform) Stats() (uint64, uint64) {
	w.tr.mu.Lock()
	n := w.tr.events
	w.tr.mu.Unlock()
	if w.etw == nil {
		return n, 0
	}
	return n, w.etw.lost()
}

// ---- Laufwerke ----

func (w *winPlatform) mapDrives() {
	m := map[string]string{}
	for c := 'A'; c <= 'Z'; c++ {
		d, _ := windows.UTF16PtrFromString(string(c) + ":")
		var b [512]uint16
		if n, _ := windows.QueryDosDevice(d, &b[0], 512); n > 0 {
			if dev := windows.UTF16ToString(b[:]); strings.HasPrefix(dev, `\Device\HarddiskVolume`) || strings.HasPrefix(dev, `\Device\CdRom`) {
				m[dev] = string(c) + ":"
			}
		}
	}
	w.mu.Lock()
	if fmt.Sprint(m) != fmt.Sprint(w.drives) {
		w.drives, w.paths = m, map[string]string{}
	}
	w.mu.Unlock()
}

func (w *winPlatform) dos(p string) string {
	if p == "" {
		return ""
	}
	if r, ok := w.paths[p]; ok {
		return r
	}
	r := dosPath(p, w.drives)
	if len(w.paths) > 50000 {
		w.paths = map[string]string{}
	}
	w.paths[p] = r
	return r
}

func (w *winPlatform) Drives() []Drive {
	var out []Drive
	mask, _ := windows.GetLogicalDrives()
	for i := 0; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		n := string(rune('A'+i)) + ":"
		root, _ := windows.UTF16PtrFromString(n + `\`)
		d := Drive{Name: n}
		switch windows.GetDriveType(root) {
		case windows.DRIVE_REMOVABLE:
			d.Kind = "removable"
		case windows.DRIVE_REMOTE:
			d.Kind = "network"
			out = append(out, d) // keine Abfrage: getrennte Netzlaufwerke würden hängen
			continue
		case windows.DRIVE_CDROM:
			d.Kind = "cd"
			out = append(out, d)
			continue
		case windows.DRIVE_FIXED, windows.DRIVE_RAMDISK:
			d.Kind = "fixed"
		default:
			continue
		}
		var name [261]uint16
		if windows.GetVolumeInformation(root, &name[0], 261, nil, nil, nil, nil, 0) != nil {
			if d.Kind == "removable" {
				continue // leerer Kartenleser
			}
		}
		d.Label = windows.UTF16ToString(name[:])
		_ = windows.GetDiskFreeSpaceEx(root, nil, &d.Total, &d.Free)
		out = append(out, d)
	}
	return out
}

// ---- Zugriffe ----

func (w *winPlatform) procStart(pid uint32, img string) {
	w.mu.Lock()
	w.procs[pid] = liveProc{path: dosPath(img, w.drives)}
	w.mu.Unlock()
}

func (w *winPlatform) procStop(pid uint32) {
	w.mu.Lock()
	if p, ok := w.procs[pid]; ok {
		p.end = time.Now()
		w.procs[pid] = p
	}
	w.mu.Unlock()
}

func (w *winPlatform) Drain() []Access {
	m := w.tr.drain()
	out := make([]Access, 0, len(m))
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, a := range m {
		x := *a
		if x.Path = w.dos(x.Path); x.Path == "" {
			continue
		}
		x.From = w.dos(x.From)
		x.Proc = w.procs[x.PID].path
		out = append(out, x)
	}
	for pid, p := range w.procs {
		if !p.end.IsZero() && time.Since(p.end) > 20*time.Second {
			delete(w.procs, pid)
		}
	}
	return out
}

func (w *winPlatform) Checks() []Check {
	l := w.scans.drain()
	w.mu.Lock()
	defer w.mu.Unlock()
	for i := range l {
		c := &l[i]
		if strings.HasPrefix(c.Path, `\`) {
			in := "" // Teil eines Archivs hinter „->“ nicht mit übersetzen
			if a, b, ok := strings.Cut(c.Path, "->"); ok {
				c.Path, in = a, "->"+b
			}
			c.Path = w.dos(strings.TrimPrefix(c.Path, `\\?\`)) + in
		}
		if strings.HasPrefix(c.Proc, `\`) {
			c.Proc = w.dos(c.Proc)
		}
	}
	return l
}

// resolver benennt Dateien, die schon vor dem Start offen waren. Windows
// meldet für sie nur eine Kernel-Adresse, die Handle-Liste kennt den Rest.
func (w *winPlatform) resolver() {
	for n := 0; ; n++ {
		wait := 3 * time.Second
		if n > 20 {
			wait = time.Minute
		}
		select {
		case <-w.quit:
			return
		case <-time.After(wait):
		}
		w.tr.mu.Lock()
		want := w.tr.unknown
		w.tr.unknown = map[uint64]uint32{}
		w.tr.mu.Unlock()
		if len(want) == 0 {
			continue
		}
		hs, err := fileHandles(want)
		if err != nil {
			log.Println("Open files cannot be listed:", err)
			return
		}
		got := 0
		for obj, h := range hs {
			res := make(chan string, 1)
			go func() { res <- handlePath(h.pid, h.handle) }()
			select {
			case p := <-res:
				if p != "" {
					got++
				}
				w.tr.named(obj, p)
			case <-time.After(1500 * time.Millisecond):
				// Manche Pipes antworten nie. Dann lieber ganz aufhören.
				log.Println("Naming of open files stopped after a handle did not respond")
				return
			}
		}
		if n < 3 {
			log.Printf("Files that were already open: %d asked, %d found, %d named", len(want), len(hs), got)
		}
	}
}

type handleRef struct{ pid, handle uintptr }

func fileHandles(want map[uint64]uint32) (map[uint64]handleRef, error) {
	size := uint32(16 << 20)
	var buf []byte
	for {
		buf = make([]byte, size)
		var need uint32
		r, _, _ := pQuerySystem.Call(64, uintptr(unsafe.Pointer(&buf[0])), uintptr(size), uintptr(unsafe.Pointer(&need)))
		if r == 0 {
			break
		}
		if uint32(r) != 0xC0000004 || size > 512<<20 {
			return nil, fmt.Errorf("status 0x%x", uint32(r))
		}
		size = max(size*2, need+1<<20)
	}
	n := int(binary.LittleEndian.Uint64(buf))
	out := map[uint64]handleRef{}
	for i := 0; i < n && 16+(i+1)*40 <= len(buf); i++ {
		e := buf[16+i*40:]
		obj := binary.LittleEndian.Uint64(e)
		if _, ok := want[obj]; ok && obj != 0 {
			out[obj] = handleRef{uintptr(binary.LittleEndian.Uint64(e[8:])), uintptr(binary.LittleEndian.Uint64(e[16:]))}
		}
	}
	return out, nil
}

func handlePath(pid, handle uintptr) string {
	p, err := windows.OpenProcess(windows.PROCESS_DUP_HANDLE, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(p)
	var h windows.Handle
	if windows.DuplicateHandle(p, windows.Handle(handle), windows.CurrentProcess(), &h, 0, false, windows.DUPLICATE_SAME_ACCESS) != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	if t, _ := windows.GetFileType(h); t != windows.FILE_TYPE_DISK {
		return ""
	}
	b := make([]uint16, 4096)
	n, err := windows.GetFinalPathNameByHandle(h, &b[0], uint32(len(b)), 2 /* VOLUME_NAME_NT */)
	if err != nil || n == 0 || int(n) >= len(b) {
		return ""
	}
	return windows.UTF16ToString(b[:n])
}

// ---- Defender: Last, Status, Protokoll, Messung ----

func (w *winPlatform) CPUs() int { return runtime.NumCPU() }

var defenderExe = map[string]bool{"msmpeng.exe": true, "mpdefendercoreservice.exe": true, "nissrv.exe": true, "mpcmdrun.exe": true}

// Load liest die Zähler aller Defender-Prozesse aus der Prozessliste. Das geht
// auch für geschützte Prozesse und ohne Administratorrechte.
func (w *winPlatform) Load() []DefProc {
	size := uint32(1 << 20)
	var buf []byte
	for try := 0; ; try++ {
		buf = make([]byte, size)
		var need uint32
		err := windows.NtQuerySystemInformation(windows.SystemProcessInformation, unsafe.Pointer(&buf[0]), size, &need)
		if err == nil {
			break
		}
		if try > 5 {
			return nil
		}
		size = max(size*2, need+1<<16)
	}
	var out []DefProc
	for off := uint32(0); ; {
		p := (*windows.SYSTEM_PROCESS_INFORMATION)(unsafe.Pointer(&buf[off]))
		if p.ImageName.Buffer != nil {
			n := windows.UTF16ToString(unsafe.Slice(p.ImageName.Buffer, p.ImageName.Length/2))
			if defenderExe[strings.ToLower(n)] {
				out = append(out, DefProc{PID: uint32(p.UniqueProcessID), Name: n, CPU: uint64(p.UserTime + p.KernelTime), Read: uint64(p.ReadTransferCount), Mem: uint64(p.WorkingSetSize)})
			}
		}
		if p.NextEntryOffset == 0 {
			break
		}
		off += p.NextEntryOffset
	}
	runtime.KeepAlive(buf)
	return out
}

// powershell führt einen festen Befehl aus. Eingaben gehen nur über eine
// Umgebungsvariable hinein und werden nie Teil des Befehls. RemoteSigned gilt
// nur für diesen Aufruf: Das Messmodul von Microsoft ist ein signiertes Skript,
// das Windows in der Grundeinstellung sonst nicht lädt.
func powershell(cmd, arg string, limit time.Duration) (string, error) {
	c := hidden(`WindowsPowerShell\v1.0\powershell.exe`, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned", "-Command",
		"$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; try { "+cmd+" } catch { Write-Output ('ERR:'+$_.Exception.Message); exit 1 }")
	c.Env = append(os.Environ(), "DEFENDERWATCH_ARG="+arg)
	t := time.AfterFunc(limit, func() {
		if c.Process != nil {
			_ = c.Process.Kill()
		}
	})
	b, err := c.Output()
	if !t.Stop() {
		return "", fmt.Errorf("no answer within %v", limit)
	}
	s := strings.TrimSpace(strings.TrimPrefix(string(b), "\ufeff"))
	if i := strings.Index(s, "ERR:"); i >= 0 {
		return "", fmt.Errorf("%s", strings.TrimSpace(s[i+4:]))
	}
	return s, err
}

const statusCmd = `$s=Get-MpComputerStatus; $p=Get-MpPreference;
function T($x){ if($x){ ([DateTimeOffset]$x).ToUnixTimeSeconds() } else { 0 } }
function L($x){ @($x | Where-Object { $_ } | ForEach-Object { [string]$_ }) -join [char]10 }
function N($x){ if($null -eq $x){ 0 } else { [int]$x } }
ConvertTo-Json -Compress -Depth 4 @{ mode=[string]$s.AMRunningMode; service=[bool]$s.AMServiceEnabled; av=[bool]$s.AntivirusEnabled; rtp=[bool]$s.RealTimeProtectionEnabled; behavior=[bool]$s.BehaviorMonitorEnabled; ioav=[bool]$s.IoavProtectionEnabled; nis=[bool]$s.NISEnabled; tamper=[bool]$s.IsTamperProtected;
engine=[string]$s.AMEngineVersion; platform=[string]$s.AMProductVersion; sig=[string]$s.AntivirusSignatureVersion; sigTime=(T $s.AntivirusSignatureLastUpdated); quick=(T $s.QuickScanEndTime); full=(T $s.FullScanEndTime);
maps=(N $p.MAPSReporting); pua=(N $p.PUAProtection); cfa=(N $p.EnableControlledFolderAccess); netprot=(N $p.EnableNetworkProtection); cpuLimit=(N $p.ScanAvgCPULoadFactor);
asrIds=(L $p.AttackSurfaceReductionRules_Ids); asrModes=(L ($p.AttackSurfaceReductionRules_Actions | ForEach-Object { 'm' + [int]$_ }));
exPath=(L $p.ExclusionPath); exProc=(L $p.ExclusionProcess); exExt=(L $p.ExclusionExtension); exIp=(L $p.ExclusionIpAddress) }`

func (w *winPlatform) Status() Status {
	s, err := powershell(statusCmd, "", 90*time.Second)
	var st Status
	if err == nil {
		st, err = parseStatus([]byte(s))
	}
	if err != nil {
		return Status{Why: "Defender does not answer: " + err.Error()}
	}
	return st
}

// Measure nutzt das Messwerkzeug, das Microsoft mit Defender ausliefert.
func (w *winPlatform) Measure(secs int, dir string) (Report, error) {
	if !w.admin {
		return Report{}, errNeedAdmin
	}
	f, err := os.CreateTemp(dir, "measurement-*.etl")
	if err != nil {
		return Report{}, err
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name) // das Werkzeug legt die Datei selbst an
	defer os.Remove(name)
	cmd := fmt.Sprintf(`if(-not (Get-Command New-MpPerformanceRecording -ErrorAction SilentlyContinue)){ throw 'This Defender version has no measuring tool yet. Install pending Windows updates.' }
$e=$null; New-MpPerformanceRecording -RecordTo $env:DEFENDERWATCH_ARG -Seconds %d -ErrorAction Continue -ErrorVariable e *> $null;
if(-not (Test-Path -LiteralPath $env:DEFENDERWATCH_ARG)){ throw ('Windows did not create a recording. ' + [string]($e | Select-Object -First 1)) }
$r=Get-MpPerformanceReport -Path $env:DEFENDERWATCH_ARG -TopFiles 40 -TopExtensions 25 -TopProcesses 25 -Raw 3>$null 6>$null; 'JSON:' + (ConvertTo-Json -Compress -Depth 4 $r)`, secs)
	s, err := powershell(cmd, name, time.Duration(secs)*time.Second+10*time.Minute)
	if err != nil {
		return Report{}, fmt.Errorf("The measurement failed: %v", err)
	}
	r, err := parseReport(s)
	if err != nil {
		return r, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, l := range [][]MeasRow{r.Files, r.Procs} {
		for i := range l {
			if strings.HasPrefix(l[i].Name, `\Device\`) || strings.HasPrefix(l[i].Name, `\\?\`) {
				l[i].Name = dosPath(strings.TrimPrefix(l[i].Name, `\\?\`), w.drives)
			}
		}
	}
	return r, nil
}

func (w *winPlatform) OpenSecurity() error {
	verb, _ := windows.UTF16PtrFromString("open")
	u, _ := windows.UTF16PtrFromString("windowsdefender://threat/")
	return windows.ShellExecute(0, verb, u, nil, nil, 1)
}

// readEvents liest das Defender-Protokoll der letzten 30 Tage und danach
// laufend neue Einträge.
func (w *winPlatform) readEvents(events func([]RawEvent)) {
	sig, err := windows.CreateEvent(nil, 1, 1, nil)
	if err != nil {
		return
	}
	defer windows.CloseHandle(sig)
	ch, _ := windows.UTF16PtrFromString("Microsoft-Windows-Windows Defender/Operational")
	q, _ := windows.UTF16PtrFromString("*[System[EventID!=1150 and EventID!=1151 and TimeCreated[timediff(@SystemTime) <= 2592000000]]]")
	sub, _, e := pEvtSubscribe.Call(0, uintptr(sig), uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(q)), 0, 0, 0, 2)
	if sub == 0 {
		log.Println("The Defender log cannot be read:", e)
		return
	}
	defer pEvtClose.Call(sub)
	pub, _ := windows.UTF16PtrFromString("Microsoft-Windows-Windows Defender")
	meta, _, _ := pEvtMeta.Call(0, uintptr(unsafe.Pointer(pub)), 0, 0, 0)
	if meta != 0 {
		defer pEvtClose.Call(meta)
	}
	buf := make([]uint16, 1<<15)
	for {
		select {
		case <-w.quit:
			return
		default:
		}
		_, _ = windows.WaitForSingleObject(sig, 1000)
		_ = windows.ResetEvent(sig) // vor dem Lesen, damit nichts dazwischen verloren geht
		var batch []RawEvent
		for {
			var hs [32]uintptr
			var n uint32
			if r, _, _ := pEvtNext.Call(sub, 32, uintptr(unsafe.Pointer(&hs[0])), 0, 0, uintptr(unsafe.Pointer(&n))); r == 0 || n == 0 {
				break
			}
			for _, h := range hs[:n] {
				for try := 0; try < 2; try++ {
					var used, props uint32
					r, _, _ := pEvtRender.Call(0, h, 1, uintptr(len(buf)*2), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
					if r != 0 {
						if ev, ok := parseEvent(windows.UTF16ToString(buf[:used/2])); ok {
							if _, known := explain(ev); !known && meta != 0 {
								ev.Msg = eventText(meta, h)
							}
							batch = append(batch, ev)
						}
						break
					}
					if int(used/2) <= len(buf) {
						break
					}
					buf = make([]uint16, used/2+1024)
				}
				pEvtClose.Call(h)
			}
		}
		if len(batch) > 0 {
			events(batch)
		}
	}
}

// eventText holt den Text, den auch die Ereignisanzeige zeigt.
func eventText(meta, h uintptr) string {
	b := make([]uint16, 4096)
	var used uint32
	if r, _, _ := pEvtFormat.Call(meta, h, 0, 0, 0, 1 /* EvtFormatMessageEvent */, uintptr(len(b)), uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&used))); r == 0 {
		return ""
	}
	return windows.UTF16ToString(b)
}
