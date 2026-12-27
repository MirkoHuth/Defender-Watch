package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const appVersion = "1.1.0"

// Call ist die einzige Schnittstelle der Oberfläche zum Kern.
func (e *Engine) Call(method string, raw json.RawMessage) (any, error) {
	var p struct {
		ID    int64    `json:"id"`
		On    bool     `json:"on"`
		Hours int      `json:"hours"`
		Kind  string   `json:"kind"`
		Path  string   `json:"path"`
		Secs  int      `json:"secs"`
		Keys  []string `json:"keys"`
		Filter
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, err
		}
	}
	switch method {
	case "init":
		info := e.plat.Info()
		e.mu.Lock()
		defer e.mu.Unlock()
		info["version"] = appVersion
		info["warnings"] = e.warnings
		info["settings"] = e.st.Settings
		info["series"] = append([]sample{}, e.series...)
		info["dataDir"] = e.store.dir
		return info, nil

	case "alerts":
		e.mu.Lock()
		defer e.mu.Unlock()
		out := make([]Alert, 0, len(e.st.Alerts))
		for _, a := range e.st.Alerts {
			out = append(out, *a)
		}
		sort.SliceStable(out, func(i, j int) bool { return out[i].Last > out[j].Last })
		return out, nil
	case "alerts.read":
		e.mu.Lock()
		defer e.mu.Unlock()
		for _, a := range e.st.Alerts {
			if p.ID == 0 || a.ID == p.ID {
				a.Read = true
			}
		}
		e.alertRev++
		return true, nil
	case "alerts.clear":
		e.mu.Lock()
		defer e.mu.Unlock()
		e.st.Alerts = nil
		e.alertRev++
		return true, nil

	case "icons":
		e.mu.Lock()
		defer e.mu.Unlock()
		out := map[string]string{}
		for _, k := range p.Keys {
			if a := e.apps[k]; a != nil && a.File.Icon != "" {
				out[k] = a.File.Icon
			}
		}
		return out, nil

	case "status":
		if p.On {
			e.RefreshStatus()
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.status, nil
	case "events":
		return e.events(p.Filter), nil
	case "event":
		e.mu.Lock()
		defer e.mu.Unlock()
		for _, x := range e.evs {
			if x.Rec == p.ID {
				return *x, nil
			}
		}
		return nil, fmt.Errorf("This entry is no longer in the Windows log")
	case "files":
		return e.files(p.Filter), nil
	case "groups":
		return e.groups(), nil

	case "measure":
		return true, e.startMeasure(p.Secs)
	case "report":
		e.mu.Lock()
		defer e.mu.Unlock()
		return map[string]any{"report": e.st.Meas, "on": e.meas.on, "until": e.meas.until, "err": e.meas.err}, nil
	case "usage":
		return e.usage(p.Hours), nil

	case "open":
		if p.Path == "" {
			p.Path = e.store.dir
			_ = os.MkdirAll(p.Path, 0o755)
		}
		return true, e.plat.OpenPath(p.Path)
	case "security":
		return true, e.plat.OpenSecurity()

	case "settings":
		e.mu.Lock()
		q := struct {
			Settings *Settings `json:"settings"`
		}{&Settings{}}
		*q.Settings = e.st.Settings
		if err := json.Unmarshal(raw, &q); err != nil || q.Settings == nil {
			e.mu.Unlock()
			return nil, fmt.Errorf("Invalid setting")
		}
		s := *q.Settings
		s.LoadCores = min(max(s.LoadCores, 0), 64)
		s.SigDays = min(max(s.SigDays, 1), 30)
		s.KeepDays = min(max(s.KeepDays, 1), 365)
		s.ListMin = min(max(s.ListMin, 1), 120)
		e.st.Settings = s
		e.mu.Unlock()
		e.Save()
		return s, nil
	case "autostart":
		return true, e.plat.SetAutostart(p.On)
	case "about":
		ev, lost := e.plat.Stats()
		return map[string]any{"autostart": e.plat.Autostart(), "events": ev, "lost": lost}, nil
	case "export":
		return e.export(p.Kind, p.Hours, p.Filter)
	case "wipe":
		e.mu.Lock()
		e.st.Hours, e.st.Meas = map[int64]*Hour{}, nil
		e.mu.Unlock()
		e.Save()
		return true, nil
	}
	return nil, fmt.Errorf("Unknown command %s", method)
}

type Filter struct {
	Text  string `json:"text"`
	Cat   string `json:"cat"`
	Minor bool   `json:"minor"`
	Days  int    `json:"days"`
	App   string `json:"app"`
	Place string `json:"place"`
	Group string `json:"group"`
	Sort  string `json:"sort"`
	Limit int    `json:"limit"`
}

// events liefert die Liste und dazu alle Punkte für die Zeitleiste.
func (e *Engine) events(f Filter) map[string]any {
	if f.Days <= 0 {
		f.Days = 30
	}
	if f.Limit <= 0 || f.Limit > maxEvs {
		f.Limit = 300
	}
	cut := time.Now().Unix() - int64(f.Days)*86400
	q := strings.ToLower(strings.TrimSpace(f.Text))
	e.mu.Lock()
	defer e.mu.Unlock()
	rows, dots, total, minor := []Ev{}, []Ev{}, 0, 0
	for i := len(e.evs) - 1; i >= 0; i-- {
		x := e.evs[i]
		if x.T < cut {
			continue
		}
		if x.Minor {
			minor++
			if !f.Minor {
				continue
			}
		}
		if q != "" && !strings.Contains(strings.ToLower(x.Title+" "+x.Text+" "+x.File+" "+x.App), q) {
			continue
		}
		y := *x
		y.Data = nil
		if len(dots) < 3000 {
			dots = append(dots, Ev{Rec: y.Rec, T: y.T, Cat: y.Cat, Sev: y.Sev, Title: y.Title, Dur: y.Dur})
		}
		if f.Cat != "" && f.Cat != x.Cat {
			continue
		}
		total++
		if len(rows) < f.Limit {
			rows = append(rows, y)
		}
	}
	first := int64(0)
	if len(e.evs) > 0 {
		first = e.evs[0].T
	}
	return map[string]any{"rows": rows, "dots": dots, "total": total, "minor": minor, "first": first}
}

type rOut struct {
	Path   string `json:"path"`
	By     string `json:"by"`
	Est    bool   `json:"est,omitempty"`
	Dur    uint64 `json:"dur"`
	Z      string `json:"z"`
	P      string `json:"p"`
	K      string `json:"k"`
	Checks uint32 `json:"checks"`
	Bytes  uint64 `json:"bytes"`
	L      int64  `json:"l"`
}

func kindName(p string) string {
	if k := kindOf(p); k != "" {
		return k
	}
	return "Other files"
}

func (e *Engine) files(f Filter) map[string]any {
	if f.Limit <= 0 || f.Limit > 5000 {
		f.Limit = 400
	}
	q := strings.ToLower(strings.Trim(f.Text, `" `))
	e.mu.Lock()
	defer e.mu.Unlock()
	name := func(k string) string {
		if a := e.apps[k]; a != nil {
			return a.Name
		}
		return k
	}
	key := func(r *Row) string {
		switch f.Group {
		case "place":
			return r.Place.Name
		case "kind":
			return kindName(r.Path)
		}
		return r.By
	}
	var l []*Row
	for _, r := range e.rows {
		if f.App != "" && f.App != r.By || f.Place != "" && f.Place != r.Place.Name {
			continue
		}
		if q != "" && !strings.Contains(r.low, q) && !strings.Contains(strings.ToLower(name(r.By)+"\n"+r.Place.Name+"\n"+kindName(r.Path)), q) {
			continue
		}
		l = append(l, r)
	}
	less := func(a, b *Row) bool { return a.Last.Unix() > b.Last.Unix() }
	switch f.Sort {
	case "file":
		less = func(a, b *Row) bool { return baseName(a.low) < baseName(b.low) }
	case "by":
		less = func(a, b *Row) bool { return strings.ToLower(name(a.By)) < strings.ToLower(name(b.By)) }
	case "kind":
		less = func(a, b *Row) bool { return kindName(a.Path) < kindName(b.Path) }
	case "checks":
		less = func(a, b *Row) bool { return a.Checks > b.Checks }
	case "dur":
		less = func(a, b *Row) bool { return a.Dur > b.Dur }
	}
	sort.Slice(l, func(i, j int) bool {
		if less(l[i], l[j]) {
			return true
		}
		if less(l[j], l[i]) {
			return false
		}
		return l[i].low < l[j].low
	})
	type group struct {
		K     string `json:"k"`
		N     int    `json:"n"`
		Bytes uint64 `json:"bytes"`
		c     int
	}
	gs, by := []*group{}, map[string]*group{}
	out := []rOut{}
	conv := func(r *Row) rOut {
		return rOut{r.Path, r.By, r.Est, r.Dur, r.Place.Zone, r.Place.Name, kindName(r.Path), r.Checks, r.Bytes, r.Last.Unix()}
	}
	if f.Group == "" {
		for _, r := range l[:min(len(l), f.Limit)] {
			out = append(out, conv(r))
		}
		return map[string]any{"rows": out, "total": len(l), "groups": gs}
	}
	for _, r := range l {
		g := by[key(r)]
		if g == nil {
			g = &group{K: key(r)}
			by[g.K] = g
			gs = append(gs, g)
		}
		g.N++
		g.Bytes += r.Bytes
	}
	// Je Gruppe nur die ersten Zeilen senden, damit keine Gruppe verschwindet
	per := max(8, f.Limit/max(1, len(gs)))
	for _, r := range l {
		if g := by[key(r)]; g.c < per && len(out) < f.Limit*2 {
			g.c++
			out = append(out, conv(r))
		}
	}
	return map[string]any{"rows": out, "total": len(l), "groups": gs}
}

type gRow struct {
	Key    string `json:"key"`
	Name   string `json:"name"`
	Checks uint64 `json:"checks"`
	Bytes  uint64 `json:"bytes"`
	Dur    uint64 `json:"dur"`
	N      int    `json:"n"`
	Root   string `json:"root,omitempty"`
}

// groups: wer und was in den letzten Minuten die meisten Prüfungen verursacht.
func (e *Engine) groups() map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	m := [3]map[string]*gRow{{}, {}, {}}
	add := func(i int, k, n, root string, r *Row) {
		g := m[i][k]
		if g == nil {
			g = &gRow{Key: k, Name: n, Root: root}
			m[i][k] = g
		}
		g.N++
		g.Checks += uint64(r.Checks)
		g.Bytes += r.Bytes
		g.Dur += r.Dur
	}
	for _, r := range e.rows {
		n := r.By
		if a := e.apps[r.By]; a != nil {
			n = a.Name
		}
		add(0, r.By, n, "", r)
		add(1, r.Place.Name, r.Place.Name, r.Place.Root, r)
		k := kindName(r.Path)
		add(2, k, k, "", r)
	}
	list := func(x map[string]*gRow) []*gRow {
		l := make([]*gRow, 0, len(x))
		for _, g := range x {
			l = append(l, g)
		}
		sort.Slice(l, func(i, j int) bool {
			if l[i].Dur != l[j].Dur {
				return l[i].Dur > l[j].Dur
			}
			if l[i].Checks != l[j].Checks {
				return l[i].Checks > l[j].Checks
			}
			return l[i].Key < l[j].Key
		})
		return l[:min(len(l), 40)]
	}
	return map[string]any{"apps": list(m[0]), "places": list(m[1]), "kinds": list(m[2]), "min": e.st.Settings.ListMin, "total": len(e.rows)}
}

func (e *Engine) startMeasure(secs int) error {
	if secs != 60 && secs != 300 && secs != 600 {
		secs = 60
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.meas.on {
		return fmt.Errorf("A measurement is already running")
	}
	e.meas.on, e.meas.err, e.meas.until = true, "", time.Now().Unix()+int64(secs)
	go func() {
		r, err := e.plat.Measure(secs, e.store.dir)
		e.mu.Lock()
		e.meas.on = false
		if err != nil {
			e.meas.err = err.Error()
		} else {
			r.Time, r.Secs = time.Now().Unix(), secs
			e.st.Meas = &r
		}
		e.mu.Unlock()
		e.Save()
	}()
	return nil
}

func (e *Engine) usage(hours int) map[string]any {
	if hours <= 0 {
		hours = 24
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	type bucket struct {
		T     int64   `json:"t"`
		CPU   float64 `json:"cpu"`
		Files uint64  `json:"files"`
		Bytes uint64  `json:"bytes"`
		Dur   uint64  `json:"dur"`
	}
	var bs []bucket
	start := now.Truncate(time.Hour).Add(-time.Duration(hours-1) * time.Hour)
	next := func(t time.Time) time.Time { return t.Add(time.Hour) }
	if hours > 48 {
		y, m, d := now.Date()
		start = time.Date(y, m, d-hours/24+1, 0, 0, 0, 0, now.Location())
		next = func(t time.Time) time.Time { return t.AddDate(0, 0, 1) }
	}
	for t := start; !t.After(now); t = next(t) {
		bs = append(bs, bucket{T: t.Unix()})
	}
	apps, places := Usage{}, Usage{}
	sum := func(to, from Usage) {
		for k, v := range from {
			x := to[k]
			to[k] = [3]uint64{x[0] + v[0], x[1] + v[1], x[2] + v[2]}
		}
	}
	for h, u := range e.st.Hours {
		t := h * 3600
		if t < start.Unix()-1800 {
			continue
		}
		if i := sort.Search(len(bs), func(i int) bool { return bs[i].T > t+1800 }) - 1; i >= 0 {
			bs[i].CPU += u.CPU
			bs[i].Files += u.Files
			bs[i].Bytes += u.Bytes
			bs[i].Dur += u.Dur
		}
		sum(apps, u.Apps)
		sum(places, u.Places)
	}
	list := func(u Usage, app bool) []gRow {
		out := make([]gRow, 0, len(u))
		for k, v := range u {
			n := k
			if app && e.st.Names[k] != "" {
				n = e.st.Names[k]
			}
			out = append(out, gRow{Key: k, Name: n, Checks: v[0], Bytes: v[1], Dur: v[2]})
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Dur != out[j].Dur {
				return out[i].Dur > out[j].Dur
			}
			if out[i].Checks != out[j].Checks {
				return out[i].Checks > out[j].Checks
			}
			return out[i].Key < out[j].Key
		})
		return out
	}
	return map[string]any{"buckets": bs, "apps": list(apps, true), "places": list(places, false), "daily": hours > 48}
}

func csvSafe(s string) string {
	// Verhindert, dass Tabellenprogramme fremde Namen als Formel ausführen
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func (e *Engine) export(kind string, hours int, f Filter) (any, error) {
	dir := filepath.Join(e.store.dir, "Export")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	rows := [][]string{}
	tf := func(t int64) string { return time.Unix(t, 0).Format("2006-01-02 15:04:05") }
	name := "CheckedFiles"
	switch kind {
	case "events":
		name = "Timeline"
		rows = append(rows, []string{"Time", "Category", "Severity", "Title", "Details", "File", "Program", "Event number"})
		f.Limit = maxEvs
		for _, x := range e.events(f)["rows"].([]Ev) {
			rows = append(rows, []string{tf(x.T), x.Cat, []string{"Info", "Notice", "Warning", "Critical"}[x.Sev], csvSafe(x.Title), csvSafe(x.Text), csvSafe(x.File), csvSafe(x.App), fmt.Sprint(x.Code)})
		}
	case "usage":
		name = "Load"
		rows = append(rows, []string{"Type", "Name", "Checks", "Checking time (ms)"})
		u := e.usage(hours)
		for _, x := range [][2]string{{"apps", "Program"}, {"places", "Folder"}} {
			for _, r := range u[x[0]].([]gRow) {
				rows = append(rows, []string{x[1], csvSafe(r.Name), fmt.Sprint(r.Checks), fmt.Sprint(r.Dur / 1000)})
			}
		}
	case "report":
		name = "Measurement"
		e.mu.Lock()
		m := e.st.Meas
		e.mu.Unlock()
		if m == nil {
			return nil, fmt.Errorf("There is no measurement yet")
		}
		rows = append(rows, []string{"Type", "Name", "Checks", "Total time (ms)", "Longest check (ms)"})
		for _, s := range []struct {
			n string
			l []MeasRow
		}{{"Program", m.Procs}, {"File", m.Files}, {"File type", m.Exts}} {
			for _, r := range s.l {
				rows = append(rows, []string{s.n, csvSafe(r.Name), fmt.Sprint(r.Count), fmt.Sprint(r.Total / 1000), fmt.Sprint(r.Max / 1000)})
			}
		}
	default:
		rows = append(rows, []string{"Last check", "File", "Because of", "Estimated", "Type", "Folder", "Checks", "Checking time (ms)"})
		f.Limit, f.Group = 5000, ""
		for _, r := range e.files(f)["rows"].([]rOut) {
			n := r.By
			e.mu.Lock()
			if a := e.apps[r.By]; a != nil {
				n = a.Name
			}
			e.mu.Unlock()
			rows = append(rows, []string{tf(r.L), csvSafe(r.Path), csvSafe(n), map[bool]string{true: "yes"}[r.Est], r.K, csvSafe(r.P), fmt.Sprint(r.Checks), fmt.Sprint(r.Dur / 1000)})
		}
	}
	file := filepath.Join(dir, name+"-"+time.Now().Format("2006-01-02_150405")+".csv")
	h, err := os.Create(file)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	_, _ = h.WriteString("\ufeff") // damit Excel die Umlaute erkennt
	w := csv.NewWriter(h)
	w.Comma = ';'
	if err := w.WriteAll(rows); err != nil {
		return nil, err
	}
	return file, nil
}
