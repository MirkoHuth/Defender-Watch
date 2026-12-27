package main

import (
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func ev(parts ...any) []byte {
	var b []byte
	for _, p := range parts {
		switch x := p.(type) {
		case uint64:
			b = binary.LittleEndian.AppendUint64(b, x)
		case int:
			b = binary.LittleEndian.AppendUint32(b, uint32(x))
		case uint32:
			b = binary.LittleEndian.AppendUint32(b, x)
		case string:
			for _, c := range utf16.Encode([]rune(x)) {
				b = binary.LittleEndian.AppendUint16(b, c)
			}
			b = append(b, 0, 0)
		}
	}
	return b
}

func TestTrace(t *testing.T) {
	const vol = `\Device\HarddiskVolume3`
	u := func(n int) uint64 { return uint64(n) }
	for _, ver := range []uint8{0, 1} {
		tr := newTracker()
		create := func(irp, obj int, opts uint32, name string) {
			if ver == 0 {
				tr.Event(evCreate, 0, 77, ev(u(irp), u(9), u(obj), opts, 0, 0, name))
			} else {
				tr.Event(evCreate, 1, 77, ev(u(irp), u(obj), 9, opts, 0, 0, name))
			}
		}
		io := func(id uint16, irp, obj, size, flags int) {
			if ver == 0 {
				tr.Event(id, 0, 77, ev(u(0), u(irp), u(9), u(obj), u(1000+obj), size, flags))
			} else {
				tr.Event(id, 1, 77, ev(u(0), u(irp), u(obj), u(1000+obj), 9, size, flags, 0))
			}
		}
		end := func(irp, info int, st uint32) { tr.Event(evOpEnd, 0, 77, ev(u(irp), u(info), st)) }
		path := func(id uint16, obj int, name string) {
			if ver == 0 {
				tr.Event(id, 0, 77, ev(u(5), u(9), u(obj), u(1), u(1), 13, name))
			} else {
				tr.Event(id, 1, 77, ev(u(5), u(obj), u(1), u(1), 9, 13, name))
			}
		}
		create(1, 10, 3<<24, vol+`\Users\Ä\a.txt`) // neu angelegt
		end(1, 2, 0)
		io(evWrite, 2, 10, 500, 0)
		end(2, 500, 0)
		io(evWrite, 3, 10, 4096, 0x43) // Dateicache, zählt nicht doppelt
		end(3, 4096, 0)
		create(4, 11, 1<<24, vol+`\b.bin`)
		end(4, 1, 0)
		io(evRead, 5, 11, 65536, 0)
		end(5, 100, 0) // nur 100 Byte geliefert
		create(6, 12, 1<<24, vol+`\fehlt.txt`)
		end(6, 0, 0xC0000034)
		create(7, 13, 1<<24, vol+`\geheim.txt`)
		end(7, 0, stDenied)
		create(8, 14, 1<<24|1, vol+`\Ordner`)
		end(8, 1, 0)
		create(9, 15, 1<<24, `\Device\NamedPipe\x`)
		end(9, 1, 0)
		io(evRead, 20, 15, 10, 0)
		create(21, 16, 1<<24, vol+`\alt.docx`)
		end(21, 1, 0)
		path(evRenamePath, 16, vol+`\neu.docx`)
		path(evDeletePath, 11, vol+`\b.bin`)
		create(22, 17, 5<<24, vol+`\ersetzt.txt`)
		end(22, 3, 0)
		create(23, 18, 1<<24, vol+`\map.dll`)
		end(23, 1, 0)
		io(evRead, 24, 18, 4096, 0x43)
		io(evRead, 25, 99, 4096, 0) // schon vor dem Start offen
		tr.Event(evNameCreate, 0, 0, ev(u(1000+98), vol+`\perkey.txt`))
		io(evRead, 26, 98, 10, 0)
		end(26, 10, 0)
		if tr.unknown[99] != 77 {
			t.Error("unbekannte Datei nicht vorgemerkt")
		}
		tr.named(99, vol+`\spaet.db`)
		io(evRead, 27, 99, 10, 0)
		end(27, 10, 0)

		m := tr.drain()
		get := func(p string) *Access { return m[accKey{77, vol + p}] }
		if a := get(`\Users\Ä\a.txt`); a == nil || a.WB != 500 || a.Writes != 1 || a.Flags != fCreate {
			t.Errorf("v%d anlegen: %+v", ver, a)
		}
		if a := get(`\b.bin`); a == nil || a.RB != 100 || a.Flags != fDelete {
			t.Errorf("v%d lesen/löschen: %+v", ver, a)
		}
		if a := get(`\geheim.txt`); a == nil || a.Flags != fDenied || a.Opens != 0 {
			t.Errorf("v%d verweigert: %+v", ver, a)
		}
		if a := get(`\neu.docx`); a == nil || a.Flags != fRename || a.From != vol+`\alt.docx` {
			t.Errorf("v%d umbenennen: %+v", ver, a)
		}
		if a := get(`\ersetzt.txt`); a == nil || a.Flags != fReplace {
			t.Errorf("v%d ersetzen: %+v", ver, a)
		}
		if a := get(`\map.dll`); a == nil || a.Flags != fMapped || a.RB != 0 {
			t.Errorf("v%d Speicherabbild: %+v", ver, a)
		}
		for _, p := range []string{`\perkey.txt`, `\spaet.db`} {
			if a := get(p); a == nil || a.RB != 10 {
				t.Errorf("v%d %s: %+v", ver, p, a)
			}
		}
		if get(`\fehlt.txt`) != nil || get(`\Ordner`) != nil || len(m) != 9 {
			t.Errorf("v%d: %d Einträge", ver, len(m))
		}
		// Zugriff ohne Endmeldung geht nicht verloren
		io(evRead, 40, 10, 77, 0)
		n := uint64(0)
		for i := 0; i < 8; i++ {
			for _, a := range tr.drain() {
				n += a.RB
			}
		}
		if n != 77 {
			t.Errorf("ohne Ende: %d", n)
		}
		for i := range 60 { // abgeschnittene Daten dürfen nichts auslösen
			for _, id := range []uint16{10, 11, 12, 15, 16, 24, 26, 27} {
				tr.Event(id, ver, 1, make([]byte, i))
			}
		}
	}
}

const evXML = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Windows Defender'/><EventID>1116</EventID><TimeCreated SystemTime='2026-12-20T10:11:12.1234567Z'/><EventRecordID>77</EventRecordID></System><EventData><Data Name='Product Name'>Microsoft Defender Antivirus</Data><Data Name='Unused'></Data><Data Name='Threat Name'>Virus:DOS/EICAR_Test_File</Data><Data Name='Severity ID'>5</Data><Data Name='Origin Name'>%%845</Data><Data Name='Path'>containerfile:_C:\a &amp; b\x.zip; file:_C:\a &amp; b\x.zip-&gt;e.com; webfile:_C:\a|https://x</Data><Data Name='Process Name'>C:\Windows\explorer.exe</Data></EventData></Event>`

func TestEvent(t *testing.T) {
	r, ok := parseEvent(evXML)
	if !ok || r.Code != 1116 || r.Rec != 77 || r.Time != 1797761472 {
		t.Fatalf("%v %+v", ok, r)
	}
	e, _ := explain(r)
	if e.Cat != "threat" || e.Sev != 3 || e.File != `C:\a & b\x.zip` || e.Threat != "Virus:DOS/EICAR_Test_File" || !strings.Contains(e.Text, `x.zip->e.com`) {
		t.Fatalf("%+v", e)
	}
	if r.get("Origin Name") != "" {
		t.Error("Platzhalter nicht übersprungen")
	}
}

func set(o, n string) Ev {
	k := `HKLM\SOFTWARE\Microsoft\Windows Defender\`
	r := RawEvent{Code: 5007}
	if o != "" {
		r.Data = append(r.Data, KV{"Old Value", k + o})
	}
	if n != "" {
		r.Data = append(r.Data, KV{"New Value", k + n})
	}
	e, _ := explain(r)
	return e
}

func TestSettings(t *testing.T) {
	for _, c := range []struct {
		o, n, title string
		sev         int
		minor       bool
	}{
		{"", `Exclusions\Paths\C:\ = 0x0`, `Exclusion added: C:\`, 3, false},
		{"", `Exclusions\Paths\D:\Games\A = B = 0x0`, `Exclusion added: D:\Games\A = B`, 2, false},
		{"", `Exclusions\Processes\powershell.exe = 0x0`, `Exclusion added: powershell.exe`, 3, false},
		{"", `Exclusions\Extensions\.gguf = 0x0`, `Exclusion added: .gguf`, 2, false},
		{`Exclusions\Paths\D:\Games = 0x0`, "", `Exclusion removed: D:\Games`, 0, false},
		{`Real-Time Protection\DisableRealtimeMonitoring = 0x0`, `Real-Time Protection\DisableRealtimeMonitoring = 0x1`, "Real-time protection turned off", 2, false},
		{`Real-Time Protection\DisableRealtimeMonitoring = 0x1`, "", "Real-time protection turned on", 0, false},
		{`Windows Defender Exploit Guard\Network Protection\EnableNetworkProtection = 0x1`, `Windows Defender Exploit Guard\Network Protection\EnableNetworkProtection = 0x2`, "Network protection only reports", 0, false},
		{`Windows Defender Exploit Guard\Network Protection\EnableNetworkProtection = 0x1`, `Windows Defender Exploit Guard\Network Protection\EnableNetworkProtection = 0x0`, "Network protection turned off", 1, false},
		{`SpyNet\SpyNetReporting = 0x0`, `SpyNet\SpyNetReporting = 0x2`, "Cloud protection turned on", 0, false},
		{`Features\X = 0x0`, `Features\X = 0x1`, "Internal setting changed", 0, true},
	} {
		if e := set(c.o, c.n); e.Title != c.title || e.Sev != c.sev || e.Minor != c.minor {
			t.Errorf("%q → %q: %+v", c.o, c.n, e)
		}
	}
}

func TestStatusAndReport(t *testing.T) {
	s, err := parseStatus([]byte(`{"mode":"Normal","rtp":true,"tamper":true,"sigTime":5,"asrIds":"56a863a9-875e-4185-98a7-b882c64b5ce5","asrModes":"m1","exPath":"C:\\Users\\x\\Downloads\nD:\\Games","exProc":"","exExt":"exe","exIp":""}`))
	if err != nil || !s.OK || len(s.Excl) != 3 || s.Excl[0].Risk == "" || s.Excl[1].Risk != "" || s.Excl[2].Risk == "" || s.ASR[0].Mode != 1 || s.ASR[0].Name != "Vulnerable signed drivers" {
		t.Fatalf("%v %+v", err, s)
	}
	h, _ := parseStatus([]byte(`{"exPath":"N/A: Must be an administrator to view exclusions"}`))
	if !h.ExclHidden || len(h.Excl) != 0 {
		t.Errorf("%+v", h)
	}
	r, err := parseReport(`noise JSON:{"TopFiles":[{"Path":"C:\\a.exe","Count":3,"TotalDuration":25000000,"MaxDuration":10000000}],"TopProcesses":{"ProcessPath":"C:\\p.exe","Count":1,"TotalDuration":10},"TopExtensions":{"value":[{"Extension":".exe","Count":2,"TotalDuration":20}],"Count":1}}`)
	if err != nil || len(r.Files) != 1 || r.Files[0].Total != 2500000 || len(r.Procs) != 1 || r.Procs[0].Name != `C:\p.exe` || len(r.Exts) != 1 || r.Exts[0].Name != ".exe" {
		t.Fatalf("%v %+v", err, r)
	}
}

// fake liefert genau die Zugriffe, die ein Test vorgibt.
type fake struct {
	*Sim
	acc []Access
	chk []Check
	cpu uint64
}

func (f *fake) Drain() []Access { a := f.acc; f.acc = nil; return a }
func (f *fake) Checks() []Check { c := f.chk; f.chk = nil; return c }
func (f *fake) Load() []DefProc { return []DefProc{{90, "MsMpEng.exe", f.cpu, 0, 1}} }

func newFake(t *testing.T) (*Engine, *fake) {
	f := &fake{Sim: NewSim()}
	return NewEngine(f, t.TempDir()), f
}

func TestTrigger(t *testing.T) {
	e, f := newFake(t)
	now := time.Now()
	e.Tick(now)
	f.cpu = 8e7 // 8 s Rechenzeit in einer Sekunde auf 16 Kernen = 50 %
	f.acc = []Access{
		{PID: 90, Path: `C:\Users\Alex\Downloads\A.exe`, Opens: 1, RB: 500, Reads: 1}, // steht vor dem Auslöser im Puffer
		{PID: 104, Path: `C:\Users\Alex\Downloads\a.exe`, Opens: 1},
		{PID: 4, Path: `C:\Users\Alex\Downloads\a.exe`, Writes: 1},
		{PID: 90, Path: `C:\lonely.dat`, Opens: 1},
		{PID: 90, Path: `C:\ProgramData\Microsoft\Windows Defender\Scans\mpcache.bin`, Reads: 1, RB: 9},
	}
	e.Tick(now.Add(time.Second))
	if len(e.rows) != 2 {
		t.Fatalf("%d Dateien", len(e.rows))
	}
	if by := e.rows[`c:\users\alex\downloads\a.exe`].By; by != `c:\windows\explorer.exe` {
		t.Errorf("Auslöser %q", by)
	}
	if by := e.rows[`c:\lonely.dat`].By; by != ownKey {
		t.Errorf("Auslöser %q", by)
	}
	if e.cpu < 49.9 || e.cpu > 50.1 {
		t.Errorf("CPU %v", e.cpu)
	}
	// dieselbe Prüfung über mehrere Takte zählt einmal, eine spätere erneut
	for _, d := range []int{2, 3, 20} {
		f.acc = []Access{{PID: 90, Path: `C:\lonely.dat`, Reads: 1, RB: 10}}
		e.Tick(now.Add(time.Duration(d) * time.Second))
	}
	if c := e.rows[`c:\lonely.dat`].Checks; c != 2 {
		t.Errorf("Prüfungen %d", c)
	}
}

func TestAlerts(t *testing.T) {
	e, f := newFake(t)
	now := time.Now().Unix()
	x := `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Users\a\Downloads = 0x0`
	e.onEvents([]RawEvent{f.ev(now-9999, 5007, "New Value", x), f.ev(now-9999, 5001)})
	if len(e.st.Alerts) != 0 {
		t.Fatal("alte Einträge dürfen beim ersten Start nicht melden")
	}
	n := f.ev(now+1, 5007, "New Value", x)
	e.onEvents([]RawEvent{n, n, f.ev(now+1, 5007, "New Value", strings.Replace(x, `Exclusions\Paths\C:\Users\a\Downloads`, `Features\Y`, 1))})
	if len(e.st.Alerts) != 1 || e.st.Alerts[0].Sev != 3 || e.st.Alerts[0].Count != 1 {
		t.Fatalf("%+v", e.st.Alerts)
	}
	old := f.Status()
	cur := f.Status()
	cur.RTP, cur.Tamper, cur.SigTime = false, false, now-8*86400
	cur.Excl = append(cur.Excl, newExcl("path", `C:\Users\a\Downloads`), newExcl("extension", "exe"))
	e.checkStatus(old, cur)
	if len(e.st.Alerts) != 5 { // Echtzeitschutz, Manipulationsschutz, Definitionen, .exe; Downloads war schon gemeldet
		b, _ := json.MarshalIndent(e.st.Alerts, "", " ")
		t.Fatalf("%d: %s", len(e.st.Alerts), b)
	}
	e.RefreshStatus()
	e.RefreshStatus()
	if len(e.st.Alerts) != 5 {
		t.Error("unveränderter Status darf nichts melden")
	}
}

func TestScanAndLoad(t *testing.T) {
	e, f := newFake(t)
	now := time.Now().Unix()
	e.onEvents([]RawEvent{f.ev(now-60, 1000, "Scan ID", "{A}", "Scan Parameters", "%%807", "Scan Parameters Index", "2")})
	if s := e.scanning(time.Now()); s == nil || s.Kind != "Full scan" {
		t.Fatalf("%+v", s)
	}
	e.onEvents([]RawEvent{f.ev(now, 1001, "Scan ID", "{A}", "Scan Parameters Index", "2")})
	if e.scanning(time.Now()) != nil || !e.evs[0].Minor || e.evs[1].Dur != 60 {
		t.Fatalf("%+v %+v", e.evs[0], e.evs[1])
	}
	for i := 0; i < 320; i++ {
		f.cpu += 6e7
		e.Tick(time.Now().Add(time.Duration(i) * time.Second))
	}
	if len(e.st.Alerts) != 1 || e.st.Alerts[0].Kind != "load" {
		t.Errorf("%+v", e.st.Alerts)
	}
}

func TestDemo(t *testing.T) {
	e := NewEngine(NewSim(), t.TempDir())
	e.seenEv -= 5
	e.OnTick = func(b []byte) {
		if !json.Valid(b) {
			t.Fatal("kein JSON")
		}
	}
	e.warnings = e.plat.Start(e.onEvents)
	e.RefreshStatus()
	for i := 0; i < 160; i++ {
		e.Tick(time.Now().Add(time.Duration(i) * time.Second))
	}
	for _, m := range []string{"init", "alerts", "status", "events", "files", "groups", "report", "usage", "about", "export"} {
		if _, err := e.Call(m, json.RawMessage(`{"days":30,"group":"place","kind":"events"}`)); err != nil {
			t.Errorf("%s: %v", m, err)
		}
	}
	e.Save()
	if st := e.store.Load(); len(st.Alerts) == 0 || len(st.Hours) == 0 {
		t.Error("Zustand nicht gespeichert")
	}
}

func TestUnknown(t *testing.T) {
	e, ok := explain(RawEvent{Code: 9999, Msg: "\r\n  Etwas ist passiert. \r\n Mehr"})
	if ok || e.Title != "Etwas ist passiert." || !e.Minor {
		t.Errorf("%+v", e)
	}
	if e, ok := explain(RawEvent{Code: 2014}); !ok || e.Cat != "update" {
		t.Errorf("%+v", e)
	}
}

func TestEngineChecks(t *testing.T) {
	var s scanTracker
	const vol = `\Device\HarddiskVolume3`
	d := func(id int, p string) []byte { return ev(uint32(id), p, vol+`\p\go.exe`, 5, uint64(1), uint32(101)) }
	s.Event(5, 1000, d(1, vol+`\ü.js`))
	s.Event(5, 2000, d(2, vol+`\b.js`))
	s.Event(6, 251000, d(1, vol+`\ü.js`))
	s.Event(6, 9, d(7, vol+`\c.js`)) // Beginn verpasst
	s.Event(6, 9, []byte{1, 2})
	s.Event(7, 9, d(1, vol))
	l := s.drain()
	if len(l) != 2 || s.bad != 1 || len(s.open) != 1 || l[0].Dur != 25000 || !l[0].Timed || l[0].PID != 101 || l[0].Reason != 5 || l[0].Path != vol+`\ü.js` || l[0].Proc != vol+`\p\go.exe` || l[1].Timed {
		t.Fatalf("%+v bad %d open %d", l, s.bad, len(s.open))
	}
	e, f := newFake(t)
	now := time.Now()
	e.Tick(now)
	p := `C:\Users\Alex\a.js`
	f.chk = []Check{{PID: 101, Proc: `C:\Program Files\Go\bin\go.exe`, Path: p, Dur: 700}, {PID: 101, Proc: `C:\Program Files\Go\bin\go.exe`, Path: p, Dur: 300}, {PID: 90, Proc: simEngine, Path: `C:\x.dll`, Dur: 5}, {PID: 104, Path: `script_17`, Dur: 1}}
	f.acc = []Access{{PID: 90, Path: p, Opens: 1, RB: 50, Reads: 1}}
	e.Tick(now.Add(time.Second))
	r := e.rows[strings.ToLower(p)]
	if r == nil || r.Checks != 2 || r.Dur != 1000 || r.Est || r.By != `c:\program files\go\bin\go.exe` || r.Bytes != 50 {
		t.Fatalf("%+v", r)
	}
	if e.rows[`c:\x.dll`].By != ownKey || e.rows["script_17"].Place.Name != "Scripts and memory" || e.rows["script_17"].By != `c:\windows\explorer.exe` {
		t.Error("Zuordnung")
	}
}
