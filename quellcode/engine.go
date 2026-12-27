package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Row: eine Datei, die Defender geprüft hat.
type Row struct {
	Path     string
	low      string
	Place    Place
	By       string // Auslöser
	Est      bool   // Auslöser nur geschätzt
	Dur      uint64 // Prüfdauer in µs
	RT       uint64 // im letzten Takt
	Checks   uint32
	Bytes    uint64
	First    time.Time
	Last     time.Time
	lastTick time.Time
}

// App: ein Programm, dessen Dateizugriffe Prüfungen auslösen.
type App struct {
	Key, Name, Path string
	File            FileInfo
	fileDone        bool
	Files           uint64
	Bytes           uint64
	Dur             uint64
	RT              uint64
	n               uint64 // Prüfungen im Takt
	Spark           []uint64
	Last            time.Time
}

type procEntry struct {
	info ProcInfo
	at   time.Time
}

type touch struct {
	pid  uint32
	proc string
	at   time.Time
}

type scanState struct {
	ID    string `json:"-"`
	Kind  string `json:"kind"`
	Start int64  `json:"start"`
}

type sample struct {
	CPU  float64 // Prozent des ganzen PCs
	Read uint64  // Byte je Sekunde
}

func (s sample) MarshalJSON() ([]byte, error) {
	return []byte(fmt.Sprintf("[%.2f,%d]", s.CPU, s.Read)), nil
}

const (
	maxRows = 20000
	maxEvs  = 8000
	ownKey  = "#defender"
	scanKey = "#scan"
)

type Engine struct {
	plat  Platform
	store *Store

	mu       sync.Mutex
	st       *State
	rows     map[string]*Row
	apps     map[string]*App
	procs    map[uint32]procEntry
	places   map[string]Place
	ext      map[string]bool
	recent   map[string]touch // Datei → wer sie zuletzt angefasst hat
	series   []sample
	defs     map[uint32]DefProc
	defPath  map[uint32]string
	loadOK   bool
	mem      uint64
	cpu      float64
	cpuSum   float64
	evs      []*Ev
	recs     map[int64]bool
	evRev    int
	scan     *scanState
	status   Status
	statRev  int
	statGen  int
	statBusy bool
	statWant bool
	seenEv   int64
	alertRev int
	warnings []string
	dataLow  string
	exeLow   string
	lost     uint64
	lostNow  bool
	meas     struct {
		on    bool
		until int64
		err   string
	}

	fileQ chan string
	quit  chan struct{}
	once  sync.Once

	OnTick  func([]byte)
	OnAlert func(*Alert)
}

func NewEngine(p Platform, dir string) *Engine {
	exe, _ := os.Executable()
	e := &Engine{plat: p, store: &Store{dir: dir}, rows: map[string]*Row{}, apps: map[string]*App{}, procs: map[uint32]procEntry{}, places: map[string]Place{},
		ext: map[string]bool{}, recent: map[string]touch{}, defs: map[uint32]DefProc{}, defPath: map[uint32]string{}, recs: map[int64]bool{},
		fileQ: make(chan string, 1024), quit: make(chan struct{}), dataLow: strings.ToLower(dir), exeLow: strings.ToLower(exe)}
	e.st = e.store.Load()
	e.seenEv = e.st.LastEv
	return e
}

func (e *Engine) Start() {
	e.setDrives(e.plat.Drives())
	e.warnings = e.plat.Start(e.onEvents)
	go e.fileWorker()
	go e.RefreshStatus()
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for n := 1; ; n++ {
			select {
			case <-e.quit:
				return
			case <-t.C:
			}
			e.Tick(time.Now())
			if n%60 == 0 {
				e.Save()
			}
			if n%30 == 0 {
				d := e.plat.Drives()
				e.mu.Lock()
				e.setDrives(d)
				e.mu.Unlock()
			}
			e.mu.Lock()
			want := e.statWant && n%3 == 0 || n%600 == 0
			e.mu.Unlock()
			if want {
				go e.RefreshStatus()
			}
			if n == 15 || n == 60 || n%3600 == 0 {
				ev, lost := e.plat.Stats()
				e.mu.Lock()
				log.Printf("%d events, %d lost, %d files checked, %d programs, %d log entries, %d Defender processes, CPU %.1f %%", ev, lost, len(e.rows), len(e.apps), len(e.evs), len(e.defs), e.cpu)
				e.mu.Unlock()
			}
		}
	}()
}

func (e *Engine) setDrives(d []Drive) {
	m := map[string]bool{}
	for _, x := range d {
		if x.Kind != "fixed" {
			m[strings.ToUpper(x.Name)] = true
		}
	}
	if fmt.Sprint(m) != fmt.Sprint(e.ext) {
		e.ext, e.places = m, map[string]Place{}
	}
}

func (e *Engine) Stop() {
	e.once.Do(func() {
		close(e.quit)
		e.plat.Stop()
		e.Save()
	})
}

func (e *Engine) Save() {
	e.mu.Lock()
	cut := time.Now().Add(-time.Duration(max(1, e.st.Settings.KeepDays))*24*time.Hour).Unix() / 3600
	for h, u := range e.st.Hours {
		if h < cut {
			delete(e.st.Hours, h)
			continue
		}
		for _, x := range []Usage{u.Apps, u.Places} {
			if len(x) > 200 {
				trimUsage(x, 150)
			}
		}
	}
	b, err := json.Marshal(e.st)
	e.mu.Unlock()
	if err == nil {
		if err = e.store.Save(b); err != nil {
			log.Println("State not saved:", err)
		}
	}
}

func trimUsage(u Usage, keep int) {
	l := make([]string, 0, len(u))
	for k := range u {
		if k != "Other" {
			l = append(l, k)
		}
	}
	sort.Slice(l, func(i, j int) bool { return u[l[i]][0] > u[l[j]][0] })
	rest := u["Other"]
	for _, k := range l[min(keep, len(l)):] {
		rest[0] += u[k][0]
		rest[1] += u[k][1]
		rest[2] += u[k][2]
		delete(u, k)
	}
	u["Other"] = rest
}

func (e *Engine) fileWorker() {
	for {
		select {
		case <-e.quit:
			return
		case key := <-e.fileQ:
			e.mu.Lock()
			a := e.apps[key]
			path := ""
			if a != nil {
				path = a.Path
			}
			e.mu.Unlock()
			if path == "" {
				continue
			}
			fi := e.plat.File(path)
			e.mu.Lock()
			a.File, a.fileDone = fi, true
			if fi.Desc != "" {
				a.Name = fi.Desc
				if e.st.Names[key] != "" {
					e.st.Names[key] = fi.Desc
				}
			}
			e.mu.Unlock()
		}
	}
}

// ---- Status ----

// RefreshStatus fragt Defender. Läuft schon eine Abfrage, folgt danach eine
// weitere, damit keine Änderung verloren geht.
func (e *Engine) RefreshStatus() {
	e.mu.Lock()
	if e.statBusy {
		e.statWant = true
		e.mu.Unlock()
		return
	}
	e.statBusy, e.statWant = true, false
	e.mu.Unlock()
	s := e.plat.Status()
	s.At = time.Now().Unix()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.statBusy = false
	e.statGen++
	if !s.OK && e.status.OK && e.statGen%3 != 0 {
		return // einzelne Aussetzer nicht anzeigen
	}
	for i := range s.Excl {
		s.Excl[i].Risk = exclRisk(s.Excl[i].Kind, s.Excl[i].Value)
	}
	old := e.status
	e.status = s
	e.statRev++
	e.checkStatus(old, s)
}

// ---- Protokoll ----

func (e *Engine) onEvents(l []RawEvent) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, r := range l {
		if e.recs[r.Rec] {
			continue
		}
		e.recs[r.Rec] = true
		ev, _ := explain(r)
		p := &ev
		e.evs = append(e.evs, p)
		if ev.Cat == "scan" {
			e.onScan(p)
		}
		if ev.T > e.seenEv {
			e.checkEvent(p)
			e.st.LastEv = max(e.st.LastEv, ev.T)
			if ev.Cat != "scan" && !(ev.Minor && ev.Code != 5004) {
				e.statWant = true
			}
		}
	}
	sort.SliceStable(e.evs, func(i, j int) bool { return e.evs[i].T < e.evs[j].T })
	if len(e.evs) > maxEvs {
		for _, x := range e.evs[:len(e.evs)-maxEvs] {
			delete(e.recs, x.Rec)
		}
		e.evs = append([]*Ev{}, e.evs[len(e.evs)-maxEvs:]...)
	}
	e.evRev++
}

func (e *Engine) onScan(ev *Ev) {
	switch ev.Code {
	case 1000:
		e.scan = &scanState{ev.scan, strings.TrimSuffix(ev.Title, " started"), ev.T}
	case 1001, 1002, 1005:
		if e.scan != nil && (e.scan.ID == ev.scan || ev.scan == "") {
			e.scan = nil
		}
		// Der Start steckt schon in der Dauer, ein Eintrag je Scan genügt
		for i := len(e.evs) - 1; i >= 0 && len(e.evs)-i < 400; i-- {
			if x := e.evs[i]; x.Code == 1000 && x.scan == ev.scan && ev.scan != "" {
				x.Minor = true
				if ev.Dur == 0 && ev.T > x.T {
					ev.Dur = ev.T - x.T
					ev.Text = strings.TrimSpace("Took " + dur(ev.Dur) + ". " + ev.Text)
				}
				break
			}
		}
	}
}

// scanning: Startmeldungen ohne Ende gelten nach zwölf Stunden als erledigt.
func (e *Engine) scanning(now time.Time) *scanState {
	if e.scan != nil && now.Unix()-e.scan.Start < 12*3600 {
		return e.scan
	}
	return nil
}

// ---- Sekundentakt ----

func (e *Engine) proc(pid uint32, known string, now time.Time) ProcInfo {
	pe, ok := e.procs[pid]
	if !ok || now.Sub(pe.at) > 30*time.Second || known != "" && !strings.EqualFold(known, pe.info.Path) {
		pi := e.plat.Proc(pid)
		if known != "" && !strings.EqualFold(pi.Path, known) {
			pi = ProcInfo{Path: known, Name: baseName(known)}
		}
		if pi.Name != "" || !ok {
			pe.info = pi
		}
		pe.at = now
		e.procs[pid] = pe
	}
	pi := pe.info
	if pi.Name == "" {
		pi.Name = "Ended process"
	}
	return pi
}

func (e *Engine) special(key, name string) *App {
	a := e.apps[key]
	if a == nil {
		a = &App{Key: key, Name: name, fileDone: true, File: FileInfo{Signed: 1}}
		e.apps[key] = a
	}
	return a
}

func (e *Engine) app(pi ProcInfo) *App {
	key := strings.ToLower(pi.Path)
	if key == "" {
		key = "#" + strings.ToLower(pi.Name)
	}
	a := e.apps[key]
	if a == nil {
		a = &App{Key: key, Name: pi.Name, Path: pi.Path}
		if pi.Path == "" {
			a.fileDone = true
		} else {
			if n := e.st.Names[key]; n != "" {
				a.Name = n
			}
			select {
			case e.fileQ <- key:
			default:
			}
		}
		e.apps[key] = a
	}
	return a
}

func (e *Engine) place(p string) Place {
	d := dirName(p)
	if pl, ok := e.places[d]; ok && d != p {
		return pl
	}
	pl := placeOf(p, e.ext)
	if len(e.places) > 20000 {
		e.places = map[string]Place{}
	}
	// Dateien direkt im Laufwerk können je Name verschieden eingeordnet sein
	if strings.Count(p, `\`) > 1 {
		e.places[d] = pl
	}
	return pl
}

// defenderHome: der Ort, an dem Defender selbst und seine Datenbanken liegen.
func defenderHome(low string) bool {
	return strings.Contains(low, `:\programdata\microsoft\windows defender\`) || strings.Contains(low, `:\program files\windows defender\`) ||
		strings.Contains(low, `:\program files\windows defender advanced threat protection\`)
}

// measure liest die Zähler der Defender-Prozesse und bildet daraus die Last.
func (e *Engine) measure(now time.Time) sample {
	l := e.plat.Load()
	var cpu, rd uint64
	next := make(map[uint32]DefProc, len(l))
	e.mem = 0
	for _, p := range l {
		if _, ok := e.defPath[p.PID]; !ok {
			pi := e.proc(p.PID, "", now)
			e.defPath[p.PID] = pi.Path
			if pi.Path != "" && !defenderHome(strings.ToLower(pi.Path)) && !inWindows(pi.Path) {
				e.fakeEngine(p, pi)
			}
		}
		if low := strings.ToLower(e.defPath[p.PID]); low != "" && !defenderHome(low) && !inWindows(low) {
			continue // Nachahmer nicht als Defender mitzählen
		}
		next[p.PID] = p
		e.mem += p.Mem
		if o, ok := e.defs[p.PID]; ok && p.CPU >= o.CPU {
			cpu += p.CPU - o.CPU
			if p.Read >= o.Read {
				rd += p.Read - o.Read
			}
		}
	}
	for pid := range e.defPath {
		if _, ok := next[pid]; !ok && len(e.defPath) > 32 {
			delete(e.defPath, pid)
		}
	}
	e.defs, e.loadOK = next, len(next) > 0
	secs := float64(cpu) / 1e7
	e.hour(now).CPU += secs
	return sample{min(100, secs*100/float64(max(1, e.plat.CPUs()))), rd}
}

func (e *Engine) hour(now time.Time) *Hour {
	h := now.Unix() / 3600
	u := e.st.Hours[h]
	if u == nil {
		u = &Hour{}
		e.st.Hours[h] = u
	}
	if u.Apps == nil {
		u.Apps = Usage{}
	}
	if u.Places == nil {
		u.Places = Usage{}
	}
	return u
}

func (e *Engine) skip(x *Access, low string) bool {
	return x.PID == uint32(os.Getpid()) || under(low, e.dataLow) || low == e.exeLow
}

// trigger sucht das Programm, das die Datei unmittelbar vor Defender benutzt
// hat. Windows nennt den Auslöser nicht, es bleibt also eine Schätzung.
func (e *Engine) trigger(low string, now time.Time) *App {
	if t, ok := e.recent[low]; ok && now.Sub(t.at) <= 10*time.Second {
		return e.app(e.proc(t.pid, t.proc, now))
	}
	if s := e.scanning(now); s != nil {
		return e.special(scanKey, s.Kind)
	}
	return e.special(ownKey, "Defender on its own")
}

func (e *Engine) Tick(now time.Time) {
	acc, checks := e.plat.Drain(), e.plat.Checks()
	_, lost := e.plat.Stats()

	e.mu.Lock()
	smp := e.measure(now)
	e.cpu = smp.CPU
	e.lostNow = lost > e.lost
	e.lost = lost
	for _, r := range e.rows {
		r.RT = 0
	}
	for _, a := range e.apps {
		a.RT, a.n = 0, 0
	}
	lows := make([]string, len(acc))
	for i := range acc {
		x := &acc[i]
		if x.Path == "" || x.PID == 0 || x.PID == 0xffffffff || x.Flags&fDir != 0 || metaFile(x.Path) {
			continue
		}
		low := strings.ToLower(x.Path)
		if e.skip(x, low) {
			continue
		}
		lows[i] = low
		if _, def := e.defs[x.PID]; !def {
			if t, ok := e.recent[low]; ok && x.PID <= 4 && now.Sub(t.at) < 10*time.Second {
				continue // der Systemprozess schreibt nur nach, was ein Programm begonnen hat
			}
			e.recent[low] = touch{x.PID, x.Proc, now}
		}
	}
	h := e.hour(now)
	for i := range checks {
		e.onCheck(&checks[i], h, now)
	}
	for i := range acc {
		x, low := &acc[i], lows[i]
		if _, def := e.defs[x.PID]; !def || low == "" || defenderHome(low) || x.Opens == 0 && x.Reads == 0 && x.Flags&fMapped == 0 {
			continue
		}
		r := e.rows[low]
		if r == nil {
			r = &Row{Path: x.Path, low: low, First: now, Place: e.place(x.Path)}
			e.rows[low] = r
		}
		fresh := r.Checks == 0 || now.Sub(r.lastTick) > 2*time.Second
		if fresh {
			r.Checks++
			r.By, r.Est = e.trigger(low, now).Key, true
		}
		r.Last, r.lastTick = now, now
		r.Bytes += x.RB
		a := e.apps[r.By]
		if a == nil { // zwischenzeitlich aufgeräumt
			a = e.trigger(low, now)
			r.By = a.Key
		}
		a.Last = now
		a.Bytes += x.RB
		n := uint64(0)
		if fresh {
			n = 1
			a.Files++
			a.n++
			h.Files++
		}
		h.Bytes += x.RB
		v := h.Apps[a.Key]
		h.Apps[a.Key] = [3]uint64{v[0] + n, v[1] + x.RB, v[2]}
		v = h.Places[r.Place.Name]
		h.Places[r.Place.Name] = [3]uint64{v[0] + n, v[1] + x.RB, v[2]}
		if e.st.Names[a.Key] == "" {
			e.st.Names[a.Key] = a.Name
		}
	}
	e.prune(now)
	e.series = append(e.series, smp)
	if len(e.series) > 600 {
		e.series = e.series[len(e.series)-600:]
	}
	for _, a := range e.apps {
		a.Spark = append(a.Spark, a.n)
		if len(a.Spark) > 60 {
			a.Spark = a.Spark[1:]
		}
	}
	e.checkLoad(now)
	var msg []byte
	if e.OnTick != nil {
		msg, _ = json.Marshal(e.snapshot(now, smp))
	}
	e.mu.Unlock()
	if msg != nil {
		e.OnTick(msg)
	}
}

// onCheck verbucht eine Prüfung, die die Engine selbst gemeldet hat. Hier steht
// der Auslöser fest.
func (e *Engine) onCheck(c *Check, h *Hour, now time.Time) {
	if c.Path == "" || c.PID == uint32(os.Getpid()) {
		return
	}
	low := strings.ToLower(c.Path)
	if under(low, e.dataLow) {
		return
	}
	var a *App
	_, def := e.defs[c.PID]
	switch {
	case def || defenderHome(strings.ToLower(c.Proc)):
		if s := e.scanning(now); s != nil {
			a = e.special(scanKey, s.Kind)
		} else {
			a = e.special(ownKey, "Defender on its own")
		}
	case strings.Contains(c.Proc, `\`):
		a = e.app(ProcInfo{Path: c.Proc, Name: baseName(c.Proc)})
	case c.PID > 0:
		a = e.app(e.proc(c.PID, "", now))
	default:
		a = e.trigger(low, now)
	}
	r := e.rows[low]
	if r == nil {
		r = &Row{Path: c.Path, low: low, First: now}
		if noFile(c.Path) {
			r.Place = Place{"apps", "Scripts and memory", ""}
		} else {
			r.Place = e.place(c.Path)
		}
		e.rows[low] = r
	}
	r.By, r.Est = a.Key, false
	r.Checks++
	r.Last, r.lastTick = now, now
	r.Dur += c.Dur
	r.RT += max(1, c.Dur)
	a.Last = now
	a.Files++
	a.n++
	a.Dur += c.Dur
	a.RT += max(1, c.Dur)
	h.Files++
	h.Dur += c.Dur
	v := h.Apps[a.Key]
	h.Apps[a.Key] = [3]uint64{v[0] + 1, v[1], v[2] + c.Dur}
	v = h.Places[r.Place.Name]
	h.Places[r.Place.Name] = [3]uint64{v[0] + 1, v[1], v[2] + c.Dur}
	if e.st.Names[a.Key] == "" {
		e.st.Names[a.Key] = a.Name
	}
}

func (e *Engine) prune(now time.Time) {
	if now.Unix()%5 != 0 && len(e.rows) <= maxRows && len(e.recent) < 200000 {
		return
	}
	for k, t := range e.recent {
		if now.Sub(t.at) > 15*time.Second {
			delete(e.recent, k)
		}
	}
	if len(e.recent) >= 200000 {
		e.recent = map[string]touch{}
	}
	keep := time.Duration(max(1, e.st.Settings.ListMin)) * time.Minute
	for id, r := range e.rows {
		if now.Sub(r.Last) > keep {
			delete(e.rows, id)
		}
	}
	if over := len(e.rows) - maxRows*9/10; over > maxRows/10 {
		l := make([]*Row, 0, len(e.rows))
		for _, r := range e.rows {
			l = append(l, r)
		}
		sort.Slice(l, func(i, j int) bool { return l[i].Last.Before(l[j].Last) })
		for _, r := range l[:over] {
			delete(e.rows, r.low)
		}
	}
	if now.Unix()%30 == 0 {
		for pid, p := range e.procs {
			if now.Sub(p.at) > 5*time.Minute {
				delete(e.procs, pid)
			}
		}
	}
}

type linkOut struct {
	A  string `json:"a"`
	Z  string `json:"z"`
	P  string `json:"p"`
	RD uint64 `json:"rd"`
	N  int    `json:"n"`
	F  string `json:"f"`
	t  time.Time
}

type aOut struct {
	Key     string   `json:"key"`
	Name    string   `json:"name"`
	Path    string   `json:"path"`
	Exe     string   `json:"exe"`
	Company string   `json:"company,omitempty"`
	Signed  int      `json:"signed"`
	Files   uint64   `json:"files"`
	Bytes   uint64   `json:"bytes"`
	Dur     uint64   `json:"dur"`
	RD      uint64   `json:"rd"`
	Spark   []uint64 `json:"spark"`
	Icon    bool     `json:"icon,omitempty"`
}

func (e *Engine) snapshot(now time.Time, s sample) map[string]any {
	links := map[string]*linkOut{}
	for _, r := range e.rows {
		if now.Sub(r.Last) > 45*time.Second {
			continue
		}
		k := r.By + "\n" + r.Place.Name
		l := links[k]
		if l == nil {
			l = &linkOut{A: r.By, Z: r.Place.Zone, P: r.Place.Name}
			links[k] = l
		}
		l.RD += r.RT
		l.N++
		if r.Last.After(l.t) {
			l.t, l.F = r.Last, baseName(r.Path)
		}
	}
	ls := make([]*linkOut, 0, len(links))
	for _, l := range links {
		ls = append(ls, l)
	}
	sort.Slice(ls, func(i, j int) bool { return ls[i].A+ls[i].P < ls[j].A+ls[j].P })
	as := make([]aOut, 0, len(e.apps))
	for _, a := range e.apps {
		if a.Files == 0 {
			continue
		}
		o := aOut{Key: a.Key, Name: a.Name, Path: a.Path, Exe: baseName(a.Path), Company: a.File.Company, Signed: a.File.Signed, Files: a.Files, Bytes: a.Bytes, Dur: a.Dur, RD: a.RT, Spark: a.Spark, Icon: a.File.Icon != ""}
		if a.Path == "" {
			o.Exe = ""
		}
		as = append(as, o)
	}
	sort.Slice(as, func(i, j int) bool { return as[i].Key < as[j].Key })
	unread, worst := 0, -1
	for _, a := range e.st.Alerts {
		if !a.Read {
			unread++
			worst = max(worst, a.Sev)
		}
	}
	lv, txt := verdict(e.status, now)
	return map[string]any{"t": now.Unix(), "cpu": s.CPU, "rd": s.Read, "mem": e.mem, "cores": s.CPU * float64(e.plat.CPUs()) / 100, "loadOK": e.loadOK, "links": ls, "apps": as, "unread": unread, "worst": worst,
		"alertRev": e.alertRev, "evRev": e.evRev, "statRev": e.statRev, "state": lv, "stateText": txt, "rtp": e.status.OK && e.status.RTP, "known": e.statGen > 0,
		"files": len(e.rows), "lost": e.lostNow, "scan": e.scanning(now), "measuring": e.meas.on, "measEnd": e.meas.until, "hour": e.st.Hours[now.Unix()/3600].Files}
}

// Tip ist der Text am Symbol neben der Uhr.
func (e *Engine) Tip() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, txt := verdict(e.status, time.Now())
	if e.statGen == 0 {
		txt = "Reading status"
	}
	t := fmt.Sprintf("Defender Watch\n%s\nDefender uses %.1f %% CPU", txt, e.cpu)
	if e.scanning(time.Now()) != nil {
		t += "\nScan running"
	}
	return t
}
