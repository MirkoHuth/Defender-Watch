//go:build windows

package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"
	"unsafe"

	webview2 "github.com/jchv/go-webview2"
	"github.com/jchv/go-webview2/webviewloader"
	"golang.org/x/sys/windows"
)

func msgBox(text string, flags uint32) int32 {
	t, _ := windows.UTF16PtrFromString(text)
	c, _ := windows.UTF16PtrFromString(windowTitle)
	r, _ := windows.MessageBox(0, t, c, flags)
	return r
}

func main() {
	runtime.LockOSThread()
	demo, hiddenStart, check := false, false, ""
	for _, a := range os.Args[1:] {
		switch {
		case a == "--demo":
			demo = true
		case a == "--tray":
			hiddenStart = true
		case strings.HasPrefix(a, "--selbsttest="):
			check = strings.TrimPrefix(a, "--selbsttest=")
		}
	}
	base, err := os.UserCacheDir() // %LOCALAPPDATA%
	if err != nil {
		base = os.TempDir()
	}
	dir := filepath.Join(base, "DefenderWatch")
	if demo {
		dir = filepath.Join(base, "DefenderWatch-Demo")
	}
	_ = os.MkdirAll(dir, 0o755)
	if fi, e := os.Stat(filepath.Join(dir, "defenderwatch.log")); e == nil && fi.Size() > 1<<20 {
		_ = os.Remove(filepath.Join(dir, "defenderwatch.log"))
	}
	if lf, e := os.OpenFile(filepath.Join(dir, "defenderwatch.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); e == nil {
		log.SetOutput(lf)
		_ = debug.SetCrashOutput(lf, debug.CrashOptions{})
	}
	if check != "" {
		selfTest(check)
		return
	}

	mn, _ := windows.UTF16PtrFromString(`Local\DefenderWatch-Einzelinstanz` + map[bool]string{true: "-Demo"}[demo])
	if _, e := windows.CreateMutex(nil, false, mn); e == windows.ERROR_ALREADY_EXISTS {
		cls, _ := windows.UTF16PtrFromString("webview")
		t, _ := windows.UTF16PtrFromString(windowTitle)
		if h, _, _ := pFindWindow.Call(uintptr(unsafe.Pointer(cls)), uintptr(unsafe.Pointer(t))); h != 0 {
			pPostMessage.Call(h, wmShowMe, 0, 0)
		}
		return
	}
	if v, e := webviewloader.GetInstalledVersion(); e != nil || v == "" {
		if msgBox("Defender Watch needs the Microsoft Edge WebView2 runtime to show its window. It is missing on this PC.\n\nOpen Microsoft's download page?", 0x4|0x30) == 6 {
			verb, _ := windows.UTF16PtrFromString("open")
			u, _ := windows.UTF16PtrFromString("https://developer.microsoft.com/microsoft-edge/webview2/")
			_ = windows.ShellExecute(0, verb, u, nil, nil, 1)
		}
		return
	}

	var plat Platform
	if demo {
		plat = NewSim()
	} else {
		plat = newWinPlatform()
	}
	eng := NewEngine(plat, dir)

	// Fenstergröße an Skalierung und Arbeitsfläche anpassen
	dpi := uintptr(96)
	if pDpiForSystem.Find() == nil {
		dpi, _, _ = pDpiForSystem.Call()
	}
	var area struct{ l, t, r, b int32 }
	pSysParams.Call(0x30, 0, uintptr(unsafe.Pointer(&area)), 0)
	ww, hh := int32(1380*int(dpi)/96), int32(880*int(dpi)/96)
	if aw := area.r - area.l; aw > 0 {
		ww, hh = min(ww, aw), min(hh, area.b-area.t)
	}
	wv := webview2.NewWithOptions(webview2.WebViewOptions{DataPath: filepath.Join(dir, "WebView"), AutoFocus: true,
		WindowOptions: webview2.WindowOptions{Title: windowTitle, Width: uint(ww), Height: uint(hh), IconId: 1, Center: true}})
	if wv == nil {
		msgBox("The window could not be opened. Details are in "+filepath.Join(dir, "defenderwatch.log"), 0x10)
		return
	}
	hwnd := uintptr(wv.Window())
	pSetWindowPos.Call(hwnd, 0, uintptr(area.l+(area.r-area.l-ww)/2), uintptr(area.t+(area.b-area.t-hh)/2), uintptr(ww), uintptr(hh), 0x14)
	wv.SetSize(980*int(dpi)/96, 620*int(dpi)/96, webview2.HintMin)

	quit := func() {}
	t := &tray{tip: windowTitle}
	t.HideOnClose = func() bool { eng.mu.Lock(); defer eng.mu.Unlock(); return eng.st.Settings.Tray }
	t.OnSecurity = func() { go func() { _ = plat.OpenSecurity() }() }
	t.OnEnd = eng.Stop
	t.OnBalloon = func() { wv.Eval("window.__goto&&__goto('alerts')") }
	quit = func() { t.remove(); wv.Terminate() }
	t.OnQuit = func() { quit() }
	t.attach(hwnd)
	if hiddenStart {
		pShowWindow.Call(hwnd, 0)
	}

	_ = wv.Bind("dwCall", func(id float64, method, params string) {
		if method == "ui.dark" {
			v := uint32(0)
			if params == "true" {
				v = 1
			}
			_ = windows.DwmSetWindowAttribute(windows.HWND(hwnd), 20, unsafe.Pointer(&v), 4)
			return
		}
		go func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("Call %s: %v\n%s", method, r, debug.Stack())
				}
			}()
			v, err := eng.Call(method, json.RawMessage(params))
			out := map[string]any{"v": v}
			if err != nil {
				out["e"] = err.Error()
			}
			b, _ := json.Marshal(out)
			js := fmt.Sprintf("__reply(%d,%s)", int64(id), b)
			wv.Dispatch(func() { wv.Eval(js) })
		}()
	})
	eng.OnTick = func(b []byte) {
		wv.Dispatch(func() {
			if t.visible() {
				wv.Eval("window.__tick&&__tick(" + string(b) + ")")
			}
		})
		tip := eng.Tip()
		wv.Dispatch(func() { t.setTip(tip) })
	}
	eng.OnAlert = func(a *Alert) { wv.Dispatch(func() { t.balloon(a.Title, a.Text, a.Sev) }) }

	eng.Start()
	for _, x := range eng.warnings {
		log.Println(x)
	}
	wv.SetHtml(page())
	wv.Run()
	t.remove()
	eng.Stop()
}

func human(n uint64) string {
	f := float64(n)
	for _, u := range []string{"B", "KB", "MB"} {
		if f < 1000 {
			if u == "B" || f >= 100 {
				return fmt.Sprintf("%.0f %s", f, u)
			}
			return fmt.Sprintf("%.1f %s", f, u)
		}
		f /= 1000
	}
	return fmt.Sprintf("%.1f GB", f)
}

// selfTest prüft lesend alle Windows-Schnittstellen und schreibt einen Bericht
// ohne Dateinamen.
func selfTest(file string) {
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\r\n", a...) }
	p("Defender Watch %s, Selbsttest %s", appVersion, time.Now().Format(time.DateTime))
	v, err := webviewloader.GetInstalledVersion()
	p("WebView2: %s %v", v, err)
	w := newWinPlatform()
	var mu sync.Mutex
	codes := map[int]int{}
	other := map[int]string{}
	warn := w.Start(func(l []RawEvent) {
		mu.Lock()
		defer mu.Unlock()
		for _, r := range l {
			codes[r.Code]++
			if _, ok := explain(r); !ok {
				other[r.Code] = firstLine(r.Msg)
			}
		}
	})
	p("Administrator: %v, Warnungen: %v", w.admin, warn)
	t0 := time.Now()
	s := w.Status()
	p("Status nach %v: ok %v %s, Modus %q, Echtzeit %v, Definitionen %d, Ausnahmen %d (lesbar %v), ASR %d", time.Since(t0).Round(time.Millisecond), s.OK, s.Why, s.Mode, s.RTP, s.SigTime, len(s.Excl), !s.ExclHidden, len(s.ASR))
	var old uint64
	base := map[uint32]uint64{}
	reasons, progs, noProc, noPath := map[uint32]int{}, map[string]int{}, 0, 0
	for _, x := range w.Load() {
		base[x.PID] = x.CPU
		p("Prozess %s: %.2f s Rechenzeit seit Start", x.Name, float64(x.CPU)/1e7)
	}
	tmp, _ := os.MkdirTemp("", "defenderwatch-selbsttest-")
	defer os.RemoveAll(tmp)
	for i := 0; i < 10; i++ {
		if i >= 3 && i < 7 { // Zufallsdaten schreiben und lesen, damit Defender etwas zu prüfen hat
			go func() {
				b := make([]byte, 200000)
				for k := 0; k < 150; k++ {
					_, _ = rand.Read(b)
					f := filepath.Join(tmp, fmt.Sprintf("%d-%d.js", i, k))
					_ = os.WriteFile(f, b, 0o600)
					_, _ = os.ReadFile(f)
				}
			}()
		}
		time.Sleep(time.Second)
		var cpu, mem uint64
		n := 0
		ids := map[uint32]bool{}
		for _, x := range w.Load() {
			cpu += x.CPU
			mem += x.Mem
			n++
			ids[x.PID] = true
		}
		seen, own, slow, us, timed := 0, 0, uint64(0), uint64(0), 0
		for _, c := range w.Checks() {
			seen++
			us += c.Dur
			slow = max(slow, c.Dur)
			if c.Timed {
				timed++
			}
			if strings.Contains(c.Path, "defenderwatch-selbsttest-") {
				own++
			}
			reasons[c.Reason]++
			if c.Proc == "" {
				noProc++
			}
			if noFile(c.Path) {
				noPath++
			}
			progs[strings.ToLower(baseName(c.Proc))]++
		}
		all, def, rb := 0, 0, uint64(0)
		for _, a := range w.Drain() {
			all++
			if ids[a.PID] {
				def++
				rb += a.RB
			}
		}
		d := cpu - old
		if old == 0 {
			d = 0
		}
		old = cpu
		p("Sekunde %d: %d Defender-Prozesse, CPU %.2f %%, Speicher %s; Dateizugriffe %d, davon Defender %d (%s gelesen); Engine: %d Prüfungen, davon Testdateien %d, mit Dauer %d, zusammen %.1f ms, längste %.1f ms", i+1, n, float64(d)/1e5/float64(w.CPUs()), human(mem), all, def, human(rb), seen, own, timed, float64(us)/1000, float64(slow)/1000)
	}
	for _, x := range w.Load() {
		p("Prozess %s: %.3f s Rechenzeit während des Tests", x.Name, float64(x.CPU-base[x.PID])/1e7)
	}
	p("Kerne: %d", w.CPUs())
	w.scans.mu.Lock()
	p("Engine: %d Prüfungen, %d unverständlich, %d noch offen, Gründe %v, ohne Programm %d, ohne Datei %d, Programme %v", w.scans.total, w.scans.bad, len(w.scans.open), reasons, noProc, noPath, progs)
	w.scans.mu.Unlock()
	mu.Lock()
	p("Protokolleinträge je Nummer: %v, ohne Erklärung: %v", codes, other)
	mu.Unlock()
	ev, lost := w.Stats()
	p("Ereignisse: %d, verloren: %d", ev, lost)
	r, err := w.Measure(10, os.TempDir())
	p("Messung (10 s): %d Dateien, %d Programme, %d Dateitypen, Fehler: %v", len(r.Files), len(r.Procs), len(r.Exts), err)
	w.Stop()
	_ = os.WriteFile(file, []byte(b.String()), 0o644)
}
