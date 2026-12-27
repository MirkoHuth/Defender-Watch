package main

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"strings"
	"time"
)

// Auswertung dessen, was Windows liefert. Bewusst ohne Windows-Aufrufe, damit
// sich alles überall testen lässt.

func parseEvent(x string) (RawEvent, bool) {
	var ev struct {
		System struct {
			EventID       int
			EventRecordID int64
			TimeCreated   struct {
				SystemTime string `xml:"SystemTime,attr"`
			}
		}
		EventData struct {
			Data []struct {
				Name string `xml:"Name,attr"`
				V    string `xml:",chardata"`
			}
		}
	}
	if xml.Unmarshal([]byte(x), &ev) != nil || ev.System.EventID == 0 {
		return RawEvent{}, false
	}
	r := RawEvent{Rec: ev.System.EventRecordID, Code: ev.System.EventID, Time: time.Now().Unix()}
	if t, err := time.Parse(time.RFC3339Nano, ev.System.TimeCreated.SystemTime); err == nil {
		r.Time = t.Unix()
	}
	for _, d := range ev.EventData.Data {
		if v := strings.TrimSpace(d.V); v != "" && !strings.HasPrefix(d.Name, "Unused") {
			r.Data = append(r.Data, KV{d.Name, v})
		}
	}
	return r, true
}

// lines trennt Listen. Sie kommen als Text, weil PowerShell 5 Listen in JSON
// je nach Herkunft verschieden verpackt.
func lines(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == 10 || r == 13 })
}

func parseStatus(b []byte) (Status, error) {
	var p struct {
		Status
		AsrIDs   string `json:"asrIds"`
		AsrModes string `json:"asrModes"`
		ExPath   string `json:"exPath"`
		ExProc   string `json:"exProc"`
		ExExt    string `json:"exExt"`
		ExIP     string `json:"exIp"`
	}
	if err := json.Unmarshal(b, &p); err != nil {
		return Status{}, err
	}
	s := p.Status
	s.OK, s.ASR, s.Excl = true, []AsrRule{}, []Excl{}
	modes := lines(p.AsrModes)
	for i, id := range lines(p.AsrIDs) {
		m := 0
		if i < len(modes) {
			_, _ = fmt.Sscanf(modes[i], "m%d", &m)
		}
		s.ASR = append(s.ASR, AsrRule{id, m, asrName(id)})
	}
	for _, x := range []struct {
		k string
		l string
	}{{"path", p.ExPath}, {"process", p.ExProc}, {"extension", p.ExExt}, {"ip", p.ExIP}} {
		for _, v := range lines(x.l) {
			if strings.HasPrefix(v, "N/A") { // ohne Administratorrechte verborgen
				s.ExclHidden = true
				continue
			}
			s.Excl = append(s.Excl, newExcl(x.k, v))
		}
	}
	return s, nil
}

// parseReport liest den Bericht des Messwerkzeugs. Zeiten kommen als Vielfache
// von 100 Nanosekunden.
func parseReport(s string) (Report, error) {
	r := Report{Files: []MeasRow{}, Procs: []MeasRow{}, Exts: []MeasRow{}}
	i := strings.LastIndex(s, "JSON:")
	if i < 0 {
		return r, fmt.Errorf("The measuring tool returned nothing")
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(strings.TrimSpace(s[i+5:])), &m); err != nil {
		return r, fmt.Errorf("The result of the measuring tool cannot be read: %v", err)
	}
	list := func(key string, names ...string) []MeasRow {
		out := []MeasRow{}
		var l []map[string]any
		if json.Unmarshal(m[key], &l) != nil {
			var one map[string]any
			if json.Unmarshal(m[key], &one) != nil || one == nil {
				return out
			}
			if v, ok := one["value"].([]any); ok {
				for _, y := range v {
					if z, ok := y.(map[string]any); ok {
						l = append(l, z)
					}
				}
				one = nil
			}
			if one != nil {
				l = append(l, one)
			}
		}
		for _, x := range l {
			num := func(k string) int64 { f, _ := x[k].(float64); return int64(f) }
			y := MeasRow{Count: num("Count"), Total: num("TotalDuration") / 10, Max: num("MaxDuration") / 10}
			for _, n := range names {
				if v, ok := x[n].(string); ok && v != "" {
					y.Name = v
					break
				}
			}
			if y.Count > 0 {
				out = append(out, y)
			}
		}
		return out
	}
	r.Files = list("TopFiles", "Path", "File")
	r.Procs = list("TopProcesses", "ProcessPath", "Process", "ProcessName")
	r.Exts = list("TopExtensions", "Extension")
	return r, nil
}
