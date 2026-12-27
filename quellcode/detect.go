package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

func inWindows(p string) bool {
	w := os.Getenv("SystemRoot")
	if w == "" {
		w = `C:\Windows`
	}
	return strings.HasPrefix(strings.ToLower(p), strings.ToLower(w)+`\`)
}

func (e *Engine) alert(a Alert) {
	now := time.Now().Unix()
	for _, o := range e.st.Alerts {
		if o.Dedup == a.Dedup && now-o.Time < 24*3600 {
			o.Count++
			if now-o.Last > 5 {
				e.alertRev++
			}
			o.Last = now
			return
		}
	}
	e.st.NextID++
	a.ID, a.Count = e.st.NextID, 1
	if a.Time == 0 {
		a.Time = now
	}
	a.Last = a.Time
	n := a
	e.st.Alerts = append([]*Alert{&n}, e.st.Alerts...)
	if len(e.st.Alerts) > 500 {
		e.st.Alerts = e.st.Alerts[:500]
	}
	e.alertRev++
	mode := e.st.Settings.Notify
	if e.OnAlert != nil && (mode == "alles" || mode == "wichtig" && a.Sev >= 2) {
		c := n
		go e.OnAlert(&c)
	}
}

// checkEvent meldet neue Protokolleinträge, auch solche, die entstanden sind,
// während Defender Watch nicht lief.
func (e *Engine) checkEvent(ev *Ev) {
	a := Alert{Sev: ev.Sev, Kind: ev.Cat, Title: ev.Title, Text: ev.Text, File: ev.File, Key: strings.ToLower(ev.App), Rec: ev.Rec, Time: ev.T}
	switch {
	case ev.excl != nil && ev.exclOn:
		if !e.st.Settings.ExclWarn {
			return
		}
		e.exclAlert(*ev.excl, ev.T, ev.Rec)
		return
	case ev.Sev == 0 || ev.Minor:
		return
	case ev.Cat == "threat":
		a.Dedup = fmt.Sprintf("threat|%d|%s|%s", ev.Code, ev.Threat, strings.ToLower(ev.File))
		switch ev.Code {
		case 1007, 1117:
			a.Advice = "Defender has already acted. Think about where the file came from, and delete the download or e-mail it arrived with."
			if ev.Sev >= 2 {
				a.Advice = "Open Windows Security, Protection history, and choose Remove or Quarantine."
			}
		case 1009:
			a.Advice = "Fine if you restored the file yourself. Otherwise quarantine it again in Windows Security."
		case 1008, 1118, 1119:
			a.Advice = "Open Windows Security and start an offline scan. It removes malware that hides while Windows is running."
		default:
			a.Advice = "Defender normally removes it within seconds, and a second entry then appears here. If it does not, open Windows Security, Protection history."
		}
	case ev.Cat == "block":
		a.Dedup = fmt.Sprintf("block|%d|%s|%s", ev.Code, a.Key, ev.Title)
		a.Advice = "If you know the program and it needs this, you can allow it in Windows Security. Otherwise there is nothing to do."
		if ev.Code == 5013 {
			a.Advice = "Harmless if you were just using a tuning or privacy tool. Otherwise run a full scan, because malware also tries this."
		}
	case ev.Cat == "setting":
		a.Dedup = fmt.Sprintf("setting|%d|%s", ev.Code, ev.Title)
		a.Advice = "If you did not do this yourself, turn it back on in Windows Security and run a full scan."
	case ev.Cat == "update":
		return // zählt erst, wenn die Definitionen dadurch veralten
	default:
		a.Dedup = fmt.Sprintf("%s|%d", ev.Cat, ev.Code)
		a.Advice = "If this happens again, restart the PC and install pending Windows updates."
	}
	e.alert(a)
}

func (e *Engine) exclAlert(x Excl, t, rec int64) {
	sev, text := 2, "Defender no longer checks this "+exclKind[x.Kind]+"."
	if x.Kind == "process" {
		text = "Defender no longer checks files that this program opens."
	}
	if x.Risk != "" {
		sev, text = 3, text+" "+x.Risk
	}
	file := ""
	if x.Kind == "path" {
		file = filePart(x.Value)
	}
	e.alert(Alert{Sev: sev, Kind: "excl", Title: "New exclusion: " + x.Value, Text: text, File: file, Time: t, Rec: rec, Dedup: "excl|" + x.Kind + "|" + strings.ToLower(x.Value),
		Advice: "Some programs add exclusions during installation, for example development tools and games. Malware does it too. If you do not recognize it, remove it in Windows Security and run a full scan."})
}

func (e *Engine) checkStatus(old, s Status) {
	now := time.Now().Unix()
	if !s.OK {
		return
	}
	if s.passive() {
		return
	}
	if old.OK && old.RTP && !s.RTP {
		e.alert(Alert{Sev: 3, Kind: "setting", Title: "Real-time protection turned off", Text: "New files and programs are not checked while it is off.", Dedup: "setting|5001|Real-time protection turned off",
			Advice: "If you did not do this yourself, turn it back on in Windows Security and run a full scan."})
	}
	if old.OK && old.Tamper && !s.Tamper {
		e.alert(Alert{Sev: 2, Kind: "setting", Title: "Tamper protection turned off", Text: "Programs with administrator rights can now switch Defender off.", Dedup: "tamper",
			Advice: "Turn it back on in Windows Security, Virus and threat protection settings."})
	}
	if d := (now - s.SigTime) / 86400; s.SigTime > 0 && d >= int64(max(1, e.st.Settings.SigDays)) {
		sev := 1
		if d >= 7 {
			sev = 2
		}
		e.alert(Alert{Sev: sev, Kind: "update", Title: "Virus definitions are out of date", Text: fmt.Sprintf("They are %d days old. Defender recognizes the newest malware less reliably.", d), Dedup: "sig",
			Advice: "Check the internet connection, then open Windows Security, Virus and threat protection, Check for updates."})
	}
	if old.OK && !old.ExclHidden && !s.ExclHidden && e.st.Settings.ExclWarn {
		had := map[string]bool{}
		for _, x := range old.Excl {
			had[x.Kind+strings.ToLower(x.Value)] = true
		}
		for _, x := range s.Excl {
			if k := "excl|" + x.Kind + "|" + strings.ToLower(x.Value); !had[x.Kind+strings.ToLower(x.Value)] && !e.alerted(k, now-600) {
				e.exclAlert(x, now, 0)
			}
		}
	}
}

func (e *Engine) alerted(dedup string, since int64) bool {
	for _, a := range e.st.Alerts {
		if a.Dedup == dedup && a.Last >= since {
			return true
		}
	}
	return false
}

func (e *Engine) fakeEngine(p DefProc, pi ProcInfo) {
	e.alert(Alert{Sev: 3, Kind: "fake", Title: p.Name + " is running from the wrong place", File: pi.Path, Key: strings.ToLower(pi.Path), Dedup: "fake|" + strings.ToLower(pi.Path),
		Text:   "A program named like Defender is stored at " + pi.Path + ". The original is always in Defender's own folders. Malware disguises itself this way.",
		Advice: "Run a full scan with Windows Security now, and an offline scan afterwards."})
}

// checkLoad meldet, wenn Defender fünf Minuten lang ohne Scan viel rechnet.
func (e *Engine) checkLoad(now time.Time) {
	if e.st.Settings.LoadCores <= 0 || len(e.series) < 300 || now.Unix()%10 != 0 || e.meas.on || e.scanning(now) != nil {
		return
	}
	sum := 0.0
	for _, s := range e.series[len(e.series)-300:] {
		sum += s.CPU
	}
	avg := sum / 300 * float64(e.plat.CPUs()) / 100 // in Kernen
	if avg < e.st.Settings.LoadCores || e.alerted("load", now.Unix()-3600) {
		return
	}
	var top *App
	files, took := map[string]int{}, map[string]uint64{}
	for _, r := range e.rows {
		if now.Sub(r.Last) < 5*time.Minute && r.By != ownKey {
			files[r.By]++
			took[r.By] += r.Dur
		}
	}
	for k, n := range files {
		if a := e.apps[k]; a != nil && (top == nil || took[k] > took[top.Key] || took[k] == took[top.Key] && n > files[top.Key]) {
			top = a
		}
	}
	text, key := fmt.Sprintf("On average %.1f processor cores during the last five minutes, without a scan running.", avg), ""
	if top != nil {
		text += fmt.Sprintf(" Most of the checking was for %s (%d files).", top.Name, files[top.Key])
		key = top.Key
	}
	e.alert(Alert{Sev: 1, Kind: "load", Title: "Defender is working hard", Text: text, Key: key, Dedup: "load",
		Advice: "Normal during installations, updates and when unpacking large archives. If it happens often, use Slowdowns, Precise measurement to find the cause."})
}

// passive: ein anderer Virenscanner hat übernommen.
func (s *Status) passive() bool {
	m := strings.ToLower(s.Mode)
	return strings.Contains(m, "passive") || strings.Contains(m, "edr") || strings.Contains(m, "not running")
}

// verdict fasst den Zustand in einem Satz zusammen: 0 gut, 1 Hinweis, 2 schlecht, 3 unbekannt.
func verdict(s Status, now time.Time) (int, string) {
	switch {
	case !s.OK:
		return 3, "Defender does not answer"
	case strings.Contains(strings.ToLower(s.Mode), "not running"):
		return 1, "Defender is not running"
	case s.passive():
		return 1, "Another virus scanner is active"
	case !s.RTP:
		return 2, "Real-time protection is off"
	case s.SigTime > 0 && now.Unix()-s.SigTime > 7*86400:
		return 1, "Definitions are out of date"
	case !s.Tamper:
		return 1, "Protected, tamper protection off"
	}
	return 0, "Defender is protecting you"
}
