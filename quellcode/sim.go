package main

import (
	"fmt"
	"math"
	"math/rand"
	"strings"
	"sync"
	"time"
)

// Sim erzeugt erfundene Daten für den Demo-Modus und die Entwicklung.
type Sim struct {
	mu     sync.Mutex
	n      int
	cpu    uint64
	read   uint64
	events func([]RawEvent)
	rec    int64
	auto   bool
	st     Status
	seq    int
	load   float64
	chk    []Check
}

const (
	simEngine = `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.7-0\MsMpEng.exe`
	simHome   = `C:\Users\Alex`
)

type simProg struct {
	pid        uint32
	path, desc string
	company    string
	dirs       []string
	exts       []string
	p          float64 // Wahrscheinlichkeit je Sekunde
	n          int
	size       int
	signed     int
}

var simProgs = []simProg{
	{100, `C:\Program Files\Google\Chrome\Application\chrome.exe`, "Google Chrome", "Google LLC", []string{simHome + `\AppData\Local\Google\Chrome\User Data\Default\Cache`, simHome + `\Downloads`}, []string{".tmp", ".js", ".zip", ".pdf"}, .6, 5, 900, 1},
	{101, `C:\Program Files\Go\bin\go.exe`, "go.exe", "", []string{simHome + `\AppData\Local\go-build\4f`, `D:\DEV\Net_Watch\quellcode`, `D:\DEV\File_Watch\quellcode`}, []string{".o", ".exe", ".go", ".a"}, .45, 26, 2600, 2},
	{102, `C:\Program Files\Microsoft VS Code\Code.exe`, "Visual Studio Code", "Microsoft Corporation", []string{`D:\DEV\Net_Watch\quellcode`, simHome + `\.vscode\extensions`}, []string{".js", ".json", ".go"}, .4, 6, 160, 1},
	{103, `C:\Program Files (x86)\Steam\steam.exe`, "Steam", "Valve Corp.", []string{`D:\SteamLibrary\steamapps\common\Hexfall`}, []string{".dll", ".pak", ".bin"}, .2, 4, 9000, 1},
	{104, `C:\Windows\explorer.exe`, "Windows Explorer", "Microsoft Corporation", []string{simHome + `\Downloads`, simHome + `\Pictures\Alps`, simHome + `\Documents`}, []string{".exe", ".jpg", ".lnk", ".docx"}, .35, 3, 1200, 1},
	{105, `C:\Program Files\Microsoft OneDrive\OneDrive.exe`, "Microsoft OneDrive", "Microsoft Corporation", []string{simHome + `\OneDrive\Projects`}, []string{".xlsx", ".docx", ".pdf"}, .25, 3, 700, 1},
	{106, `C:\Windows\System32\svchost.exe`, "Host Process for Windows Services", "Microsoft Corporation", []string{`C:\Windows\System32`, `C:\Windows\SoftwareDistribution\Download`}, []string{".dll", ".cab"}, .3, 3, 500, 1},
}

func NewSim() *Sim {
	now := time.Now().Unix()
	s := &Sim{rec: 5000}
	s.st = Status{OK: true, Mode: "Normal", Service: true, AV: true, RTP: true, Behavior: true, IOAV: true, NIS: true, Tamper: true, Engine: "1.1.26110.2", Platform: "4.18.26110.7", Sig: "1.451.318.0",
		SigTime: now - 5*3600, Quick: now - 26*3600, Full: 0, Maps: 2, Pua: 1, Cfa: 0, NetProt: 0, CpuLimit: 50,
		ASR:  []AsrRule{{"56a863a9-875e-4185-98a7-b882c64b5ce5", 1, ""}, {"be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", 2, ""}},
		Excl: []Excl{newExcl("path", `D:\SteamLibrary`), newExcl("process", `C:\Program Files\Go\bin\go.exe`), newExcl("path", simHome+`\AppData\Local\Temp`)}}
	for i := range s.st.ASR {
		s.st.ASR[i].Name = asrName(s.st.ASR[i].ID)
	}
	return s
}

func (s *Sim) Info() map[string]any {
	return map[string]any{"admin": true, "trace": true, "demo": true, "host": "DEMO-PC", "home": simHome, "cpus": 16}
}

func (s *Sim) ev(t int64, code int, kv ...string) RawEvent {
	s.rec++
	r := RawEvent{Rec: s.rec, Code: code, Time: t}
	for i := 0; i+1 < len(kv); i += 2 {
		r.Data = append(r.Data, KV{kv[i], kv[i+1]})
	}
	return r
}

func (s *Sim) Start(events func([]RawEvent)) []string {
	s.events = events
	now := time.Now().Unix()
	const day = 86400
	var l []RawEvent
	key := `HKLM\SOFTWARE\Microsoft\Windows Defender\`
	for d := int64(28); d >= 0; d-- {
		t := now - d*day - 6*3600
		id := fmt.Sprintf("{SCAN-%d}", d)
		l = append(l, s.ev(t-3*3600, 2000, "Current security intelligence Version", fmt.Sprintf("1.451.%d.0", 318-d*9), "Previous security intelligence Version", fmt.Sprintf("1.451.%d.0", 309-d*9)))
		if d%2 == 0 {
			l = append(l, s.ev(t+4*3600, 2000, "Current security intelligence Version", fmt.Sprintf("1.451.%d.0", 322-d*9), "Previous security intelligence Version", fmt.Sprintf("1.451.%d.0", 318-d*9)))
		}
		if d%3 != 1 {
			l = append(l, s.ev(t, 1000, "Scan ID", id, "Scan Parameters Index", "1"))
			if d == 12 {
				l = append(l, s.ev(t+420, 1002, "Scan ID", id, "Scan Parameters Index", "1", "Scan Time Minutes", "7"))
			} else {
				l = append(l, s.ev(t+200+d*11, 1001, "Scan ID", id, "Scan Parameters Index", "1", "Scan Time Hours", "0", "Scan Time Minutes", fmt.Sprint((200+d*11)/60), "Scan Time Seconds", fmt.Sprint((200+d*11)%60)))
			}
		}
		if d%4 == 0 {
			l = append(l, s.ev(t+1800, 5007, "Old Value", key+`Signature Updates\EngineVersion = 0x1`, "New Value", key+`Signature Updates\EngineVersion = 0x2`), s.ev(t+3600, 2010))
		}
	}
	l = append(l,
		s.ev(now-19*day, 1000, "Scan ID", "{FULL}", "Scan Parameters Index", "2"),
		s.ev(now-19*day+7980, 1001, "Scan ID", "{FULL}", "Scan Parameters Index", "2", "Scan Time Hours", "2", "Scan Time Minutes", "13"),
		s.ev(now-16*day, 5007, "New Value", key+`Exclusions\Paths\D:\SteamLibrary = 0x0`),
		s.ev(now-9*day, 1116, "Threat Name", "PUA:Win32/DemoBundler", "Severity ID", "2", "Category Name", "Potentially Unwanted Software", "Path", `file:_`+simHome+`\Downloads\free-converter-setup.exe`, "Process Name", `C:\Program Files\Google\Chrome\Application\chrome.exe`),
		s.ev(now-9*day+40, 1117, "Threat Name", "PUA:Win32/DemoBundler", "Severity ID", "2", "Action ID", "2", "Path", `file:_`+simHome+`\Downloads\free-converter-setup.exe`, "Process Name", "Unknown"),
		s.ev(now-6*day, 1121, "ID", "56A863A9-875E-4185-98A7-B882C64B5CE5", "Path", simHome+`\AppData\Local\Temp\fanctl.sys`, "Process Name", `C:\Tools\FanControl\fancontrol.exe`),
		s.ev(now-4*day, 2001, "Error Code", "0x80072ee2", "Error Description", "The operation timed out"),
		s.ev(now-2*day-900, 5001), s.ev(now-2*day-300, 5000),
		s.ev(now-day-2000, 1116, "Threat Name", "Trojan:Win32/DemoStealer.A", "Severity ID", "5", "Category Name", "Trojan", "Path", `containerfile:_`+simHome+`\Downloads\invoice_1187.zip; file:_`+simHome+`\Downloads\invoice_1187.zip->invoice.pdf.exe`, "Process Name", `C:\Windows\explorer.exe`),
		s.ev(now-day-1985, 1117, "Threat Name", "Trojan:Win32/DemoStealer.A", "Severity ID", "5", "Action ID", "2", "Path", `file:_`+simHome+`\Downloads\invoice_1187.zip->invoice.pdf.exe`, "Process Name", `C:\Windows\explorer.exe`))
	events(l)
	return nil
}

func (s *Sim) Stop() {}
func (s *Sim) Stats() (uint64, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return uint64(s.n) * 700, 0
}

func (s *Sim) Drain() []Access {
	s.mu.Lock()
	s.n++
	n := s.n
	var out []Access
	def := func(p string, kb int) {
		out = append(out, Access{PID: 90, Path: p, Opens: 1, Reads: 2, RB: uint64(kb) * 1000})
	}
	files := 0
	for i := range simProgs {
		g := &simProgs[i]
		if rand.Float64() > g.p {
			continue
		}
		for k := rand.Intn(g.n) + 1; k > 0; k-- {
			s.seq++
			d := g.dirs[rand.Intn(len(g.dirs))]
			p := fmt.Sprintf(`%s\%s%d%s`, d, []string{"data_", "module", "f_00", "part-", "item"}[s.seq%5], rand.Intn(160), g.exts[rand.Intn(len(g.exts))])
			out = append(out, Access{PID: g.pid, Path: p, Opens: 1, Reads: 1, RB: 4096})
			s.chk = append(s.chk, Check{PID: g.pid, Proc: g.path, Path: p, Reason: 5, Dur: uint64(300 + rand.Intn(g.size*12)), Timed: true})
			files++
		}
	}
	if rand.Float64() < .5 {
		def(fmt.Sprintf(`C:\Windows\System32\drivers\drv%d.sys`, rand.Intn(40)), 90)
	}
	s.load = s.load*.8 + .2*(0.4+float64(files)*.55+2.5*math.Max(0, math.Sin(float64(n)/47)))
	s.cpu += uint64(s.load / 100 * 16 * 1e7)
	s.read += uint64(files)*900_000 + uint64(rand.Intn(200_000))
	fire := s.events
	s.mu.Unlock()
	now := time.Now().Unix()
	switch n {
	case 25:
		s.mu.Lock()
		s.st.Excl = append(s.st.Excl, newExcl("path", simHome+`\Downloads`))
		s.mu.Unlock()
		fire([]RawEvent{s.ev(now, 5007, "Old Value", "", "New Value", `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\`+simHome+`\Downloads = 0x0`)})
	case 60:
		fire([]RawEvent{s.ev(now, 1123, "Path", simHome+`\Documents\notes.docx`, "Process Name", `C:\Tools\OldEditor\oldedit.exe`)})
	case 90:
		fire([]RawEvent{s.ev(now, 1000, "Scan ID", "{LIVE}", "Scan Parameters Index", "1")})
	case 150:
		fire([]RawEvent{s.ev(now, 1001, "Scan ID", "{LIVE}", "Scan Parameters Index", "1", "Scan Time Minutes", "1")})
	}
	return out
}

func (s *Sim) Checks() []Check {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.chk
	s.chk = nil
	return l
}

func (s *Sim) Load() []DefProc {
	s.mu.Lock()
	defer s.mu.Unlock()
	return []DefProc{{90, "MsMpEng.exe", s.cpu, s.read, 248_000_000}, {91, "NisSrv.exe", 100, 100, 9_000_000}}
}
func (s *Sim) CPUs() int { return 16 }

func (s *Sim) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	st.Excl = append([]Excl{}, s.st.Excl...)
	return st
}

func (s *Sim) Measure(secs int, dir string) (Report, error) {
	time.Sleep(time.Duration(min(secs, 8)) * time.Second)
	r := Report{}
	for i, x := range []struct {
		n string
		c int64
	}{{simProgs[1].path, 1840}, {simProgs[0].path, 612}, {simProgs[2].path, 288}, {simProgs[4].path, 41}, {simProgs[5].path, 37}, {simProgs[6].path, 95}} {
		r.Procs = append(r.Procs, MeasRow{x.n, x.c, 8_400_000 / int64(i*i+1), 640_000 / int64(i+1)})
	}
	for i, x := range []string{simHome + `\AppData\Local\go-build\4f\link.exe`, simHome + `\Downloads\setup.exe`, `D:\DEV\Net_Watch\NetWatch.exe`, simHome + `\AppData\Local\go-build\9a\main.a`, simHome + `\.vscode\extensions\go\out\main.js`, `D:\DEV\Net_Watch\quellcode\geo.bin.gz`} {
		r.Files = append(r.Files, MeasRow{x, int64(30 / (i + 1)), 2_900_000 / int64(i*2+1), 610_000 / int64(i+1)})
	}
	for i, x := range []string{".exe", ".a", ".js", ".dll", ".go", ".zip"} {
		r.Exts = append(r.Exts, MeasRow{x, int64(700 / (i + 1)), 5_800_000 / int64(i*2+1), 610_000 / int64(i+1)})
	}
	return r, nil
}

func (s *Sim) Proc(pid uint32) ProcInfo {
	if pid == 90 || pid == 91 {
		return ProcInfo{Path: simEngine, Name: "MsMpEng.exe"}
	}
	for _, g := range simProgs {
		if g.pid == pid {
			return ProcInfo{Path: g.path, Name: baseName(g.path)}
		}
	}
	return ProcInfo{}
}

func (s *Sim) File(path string) FileInfo {
	for _, g := range simProgs {
		if strings.EqualFold(g.path, path) {
			return FileInfo{Desc: g.desc, Company: g.company, Signed: g.signed}
		}
	}
	return FileInfo{}
}

func (s *Sim) Drives() []Drive {
	return []Drive{{Name: "C:", Kind: "fixed"}, {Name: "D:", Kind: "fixed"}}
}
func (s *Sim) OpenPath(string) error      { return nil }
func (s *Sim) OpenSecurity() error        { return nil }
func (s *Sim) Autostart() bool            { return s.auto }
func (s *Sim) SetAutostart(on bool) error { s.auto = on; return nil }
